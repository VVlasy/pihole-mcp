package pihole

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeSSHServer accepts one public key and answers every exec request with
// output and exitCode, recording the command it was sent.
type fakeSSHServer struct {
	addr     string
	hostKey  ssh.Signer
	commands chan string
}

// extraHostKeys are offered in addition to the Ed25519 key that pin trusts.
func newFakeSSHServer(t *testing.T, authorized ssh.PublicKey, output string, exitCode uint32, extraHostKeys ...ssh.Signer) *fakeSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), authorized.Marshal()) {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(hostKey)
	for _, k := range extraHostKeys {
		cfg.AddHostKey(k)
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &fakeSSHServer{addr: ln.Addr().String(), hostKey: hostKey, commands: make(chan string, 1)}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						return
					}
					for req := range chReqs {
						if req.Type != "exec" {
							_ = req.Reply(false, nil)
							continue
						}
						var payload struct{ Command string }
						_ = ssh.Unmarshal(req.Payload, &payload)
						s.commands <- payload.Command
						_ = req.Reply(true, nil)
						_, _ = ch.Write([]byte(output))
						status := make([]byte, 4)
						binary.BigEndian.PutUint32(status, exitCode)
						_, _ = ch.SendRequest("exit-status", false, status)
						_ = ch.Close()
					}
				}
			}()
		}
	}()
	return s
}

// clientKeyFiles writes a fresh client key and a known_hosts file pinning
// hostKey for addr, returning the client's public key and both paths.
func clientKeyFiles(t *testing.T, addr string, hostKey ssh.PublicKey) (ssh.PublicKey, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, hostKey) //nolint:misspell // x/crypto API name
	if err := os.WriteFile(knownHosts, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey(), keyFile, knownHosts
}

func updateClient(addr, keyFile, knownHosts string) *Client {
	return New("http://127.0.0.1", "", withSSHTarget(addr, "pihole-update"), WithSSHCredentials(keyFile, knownHosts))
}

func TestRunUpdate(t *testing.T) {
	// The server needs the client key and the client needs the host key, so
	// start with a throwaway host-key placeholder and rewrite known_hosts
	// once the server exists.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpSigner, _ := ssh.NewSignerFromKey(priv)
	clientPub, keyFile, knownHosts := clientKeyFiles(t, "127.0.0.1:1", tmpSigner.PublicKey())

	t.Run("success streams output and sends the update command", func(t *testing.T) {
		srv := newFakeSSHServer(t, clientPub, "  [i] Everything is up to date!\n", 0)
		pin(t, knownHosts, srv)
		var out bytes.Buffer
		if err := updateClient(srv.addr, keyFile, knownHosts).RunUpdate(context.Background(), &out); err != nil {
			t.Fatalf("RunUpdate: %v", err)
		}
		if !strings.Contains(out.String(), "up to date") {
			t.Errorf("output not streamed: %q", out.String())
		}
		if got := <-srv.commands; got != updateCommand {
			t.Errorf("command = %q, want %q", got, updateCommand)
		}
	})

	t.Run("only the pinned key type is negotiated", func(t *testing.T) {
		// OpenSSH servers hold ECDSA, RSA and Ed25519 host keys. x/crypto/ssh
		// prefers ECDSA by default, so a known_hosts file that pins only the
		// Ed25519 key failed with "knownhosts: key mismatch".
		ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ecdsaKey, err := ssh.NewSignerFromKey(ecdsaPriv)
		if err != nil {
			t.Fatal(err)
		}
		srv := newFakeSSHServer(t, clientPub, "  [i] Everything is up to date!\n", 0, ecdsaKey)
		pin(t, knownHosts, srv)
		if err := updateClient(srv.addr, keyFile, knownHosts).RunUpdate(context.Background(), &bytes.Buffer{}); err != nil {
			t.Fatalf("RunUpdate: %v", err)
		}
		<-srv.commands
	})

	t.Run("non-zero exit is an error", func(t *testing.T) {
		srv := newFakeSSHServer(t, clientPub, "  [✗] Update failed\n", 1)
		pin(t, knownHosts, srv)
		var out bytes.Buffer
		err := updateClient(srv.addr, keyFile, knownHosts).RunUpdate(context.Background(), &out)
		if err == nil || !strings.Contains(err.Error(), "pihole -up failed") {
			t.Fatalf("err = %v, want pihole -up failed", err)
		}
		if !strings.Contains(out.String(), "Update failed") {
			t.Errorf("failure output not kept: %q", out.String())
		}
	})

	t.Run("unpinned host key is refused", func(t *testing.T) {
		srv := newFakeSSHServer(t, clientPub, "", 0)
		// An empty known_hosts pins nothing, so the server's key is unknown.
		empty := filepath.Join(t.TempDir(), "known_hosts")
		if werr := os.WriteFile(empty, nil, 0o600); werr != nil {
			t.Fatal(werr)
		}
		runErr := updateClient(srv.addr, keyFile, empty).RunUpdate(context.Background(), &bytes.Buffer{})
		if runErr == nil || !strings.Contains(runErr.Error(), "handshake") {
			t.Fatalf("err = %v, want a handshake failure", runErr)
		}
	})

	t.Run("no channel configured", func(t *testing.T) {
		c := New("http://127.0.0.1", "")
		if c.CanUpdate() {
			t.Fatal("CanUpdate without SSH settings")
		}
		if err := c.RunUpdate(context.Background(), &bytes.Buffer{}); err == nil {
			t.Fatal("RunUpdate without SSH settings succeeded")
		}
	})
}

// pin rewrites knownHosts to trust srv's host key.
func pin(t *testing.T, knownHosts string, srv *fakeSSHServer) {
	t.Helper()
	line := knownhosts.Line([]string{knownhosts.Normalize(srv.addr)}, srv.hostKey.PublicKey()) //nolint:misspell // x/crypto API name
	if err := os.WriteFile(knownHosts, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAlgorithmsForKeyType(t *testing.T) {
	cases := map[string][]string{
		ssh.KeyAlgoED25519:  {ssh.KeyAlgoED25519},
		ssh.KeyAlgoECDSA256: {ssh.KeyAlgoECDSA256},
		ssh.KeyAlgoRSA:      {ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
	}
	for keyType, want := range cases {
		if got := algorithmsForKeyType(keyType); !slices.Equal(got, want) {
			t.Errorf("algorithmsForKeyType(%q) = %v, want %v", keyType, got, want)
		}
	}
}

func TestWithSSHTargetDefaultsPort(t *testing.T) {
	c := New("http://pi", "", withSSHTarget("192.168.1.2", "u"), WithSSHCredentials("k", "h"))
	if c.ssh.addr != "192.168.1.2:22" {
		t.Errorf("addr = %q, want port 22 appended", c.ssh.addr)
	}
	host, err := c.dnsHost()
	if err != nil || host != "192.168.1.2" {
		t.Errorf("dnsHost = %q, %v; want the SSH host", host, err)
	}
}

func TestProbeDNS(t *testing.T) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	old := dnsPort
	dnsPort = port
	t.Cleanup(func() { dnsPort = old })

	queried := make(chan string, 4)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			queried <- q.Name.String()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, RCode: dnsmessage.RCodeNameError})
			_ = b.StartQuestions()
			_ = b.Question(q)
			resp, _ := b.Finish()
			_, _ = pc.WriteTo(resp, from)
		}
	}()

	c := New("http://127.0.0.1", "")
	if err := c.ProbeDNS(context.Background(), "pi.hole"); err != nil {
		t.Fatalf("an NXDOMAIN answer counts as serving, got %v", err)
	}
	if got := <-queried; got != "pi.hole." {
		t.Errorf("queried %q, want the absolute name pi.hole.", got)
	}

	_ = pc.Close()
	if err := c.ProbeDNS(context.Background(), "pi.hole"); err == nil {
		t.Fatal("probe succeeded with no resolver listening")
	}
}
