package pihole

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// The Pi-hole v6 API has no endpoint that updates Pi-hole itself: `pihole -up`
// only runs as root in a shell on the host. RunUpdate reaches it over SSH, and
// the design deliberately keeps the decision of what runs on the server side:
// the account's authorized_keys entry forces the command, so the key this
// server holds can do exactly one thing whatever a caller sends.
//
// Host keys are always verified against a pinned known_hosts file. Accepting
// an unknown host key would let anyone who can answer on the address collect
// a root-equivalent action on the network's resolver.

// sshTarget is the per-instance update channel.
type sshTarget struct {
	addr           string
	user           string
	keyFile        string
	knownHostsFile string
}

// withSSHTarget sets the SSH address and login for RunUpdate. An empty address
// leaves the instance without an update channel.
func withSSHTarget(addr, user string) Option {
	return func(c *Client) {
		if addr == "" {
			return
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "22")
		}
		c.ssh = &sshTarget{addr: addr, user: user}
	}
}

// WithSSHCredentials sets the private key and pinned known_hosts file used by
// RunUpdate. It has no effect on an instance without an SSH address.
func WithSSHCredentials(keyFile, knownHostsFile string) Option {
	return func(c *Client) {
		if c.ssh == nil {
			return
		}
		c.ssh.keyFile = keyFile
		c.ssh.knownHostsFile = knownHostsFile
	}
}

// CanUpdate reports whether this instance has an update channel configured.
func (c *Client) CanUpdate() bool {
	return c.ssh != nil && c.ssh.keyFile != "" && c.ssh.knownHostsFile != ""
}

// updateCommand is sent as the session command. The server-side forced
// command replaces it, so it is informational: it records intent in the
// host's auth log and makes a misconfigured, unrestricted key do the same
// thing a correctly restricted one does.
const updateCommand = "sudo -n /usr/local/bin/pihole -up"

// RunUpdate runs `pihole -up` on the instance's host and streams its combined
// output to out. It returns an error if the connection fails or the command
// exits non-zero. Cancelling ctx closes the connection.
func (c *Client) RunUpdate(ctx context.Context, out io.Writer) error {
	if !c.CanUpdate() {
		return errors.New("no SSH update channel is configured for this instance")
	}
	t := c.ssh

	keyPEM, err := os.ReadFile(t.keyFile)
	if err != nil {
		return fmt.Errorf("read SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return fmt.Errorf("parse SSH key: %w", err)
	}
	hostKeys, err := knownhosts.New(t.knownHostsFile)
	if err != nil {
		return fmt.Errorf("load SSH known hosts: %w", err)
	}

	cfg := &ssh.ClientConfig{
		User:            t.user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeys,
		Timeout:         15 * time.Second,
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", t.addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, t.addr, cfg)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("SSH handshake with %s: %w", t.addr, err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer func() { _ = client.Close() }()

	// Tie the connection's lifetime to ctx so a cancelled or timed-out call
	// does not leave the session hanging.
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("open SSH session: %w", err)
	}
	defer func() { _ = session.Close() }()
	// Stdout and stderr are copied by separate goroutines, so they must not
	// share an unsynchronised writer.
	w := &lockedWriter{w: out}
	session.Stdout = w
	session.Stderr = w

	if err := session.Run(updateCommand); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("update interrupted: %w", ctx.Err())
		}
		return fmt.Errorf("pihole -up failed: %w", err)
	}
	return nil
}

// dnsPort is the port ProbeDNS queries. A variable only so tests can point it
// at an unprivileged listener.
var dnsPort = "53"

// ProbeDNS sends one DNS query for name to port 53 on the instance's host and
// reports whether it was answered. Any answer, including NXDOMAIN, counts:
// the question is whether the resolver is serving, not what it says.
func (c *Client) ProbeDNS(ctx context.Context, name string) error {
	host, err := c.dnsHost()
	if err != nil {
		return err
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(host, dnsPort))
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// A trailing dot makes the name absolute, so the resolver does not walk
	// the pod's search domains and send several queries for one probe.
	if name != "" && name[len(name)-1] != '.' {
		name += "."
	}
	_, err = r.LookupHost(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil
	}
	if err != nil {
		return fmt.Errorf("DNS on %s did not answer: %w", host, err)
	}
	return nil
}

// dnsHost is the address DNS is probed on: the SSH host when set, since that
// is the machine being updated, otherwise the API URL's host.
func (c *Client) dnsHost() (string, error) {
	if c.ssh != nil {
		host, _, err := net.SplitHostPort(c.ssh.addr)
		if err == nil {
			return host, nil
		}
	}
	u, err := url.Parse(c.baseURL)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("cannot derive a DNS address from the instance URL")
	}
	return u.Hostname(), nil
}

// lockedWriter serialises writes from concurrent goroutines. It deliberately
// has no ReadFrom, so io.Copy goes through Write and the lock.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
