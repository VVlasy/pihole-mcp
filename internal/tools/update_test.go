package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/hexamatic/pihole-mcp/internal/pihole"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func sshRegistry(instances ...pihole.InstanceConfig) *pihole.Registry {
	return pihole.NewRegistry(instances, pihole.WithSSHCredentials("/key", "/known_hosts"))
}

func TestRegisterUpdate_OnlyWithSSHChannel(t *testing.T) {
	without := server.NewMCPServer("t", "0", server.WithToolCapabilities(true))
	RegisterUpdate(without, sshRegistry(pihole.InstanceConfig{Name: "a", URL: "http://192.0.2.1"}))
	if without.GetTool("pihole_action_update") != nil {
		t.Error("tool registered although no instance has an SSH address")
	}

	with := server.NewMCPServer("t", "0", server.WithToolCapabilities(true))
	RegisterUpdate(with, sshRegistry(pihole.InstanceConfig{Name: "a", URL: "http://192.0.2.1", SSHAddr: "192.0.2.1", SSHUser: "u"}))
	tool := with.GetTool("pihole_action_update")
	if tool == nil {
		t.Fatal("tool not registered although an instance has an SSH address")
	}
	// PIHOLE_READ_ONLY rests on this annotation; an update must never pass it.
	if IsReadOnly(tool.Tool) {
		t.Error("pihole_action_update is annotated read-only")
	}
}

func TestActionUpdate_RequiresConfirm(t *testing.T) {
	c := pihole.New("http://192.0.2.1", "")
	for _, args := range []map[string]any{nil, {"confirm": false}} {
		text := callToolExpectError(t, actionUpdateHandler, c, args)
		if !strings.Contains(text, "confirm=true") {
			t.Errorf("args %v: expected a confirm refusal, got: %s", args, text)
		}
	}
	// A value that is not true or false must be refused, not read as false or true.
	for _, v := range []any{"yes", 1} {
		text := callToolExpectError(t, actionUpdateHandler, c, map[string]any{"confirm": v})
		if !strings.Contains(text, "confirm") || strings.Contains(text, "no SSH update channel") {
			t.Errorf("confirm=%v: expected a refusal of the value, got: %s", v, text)
		}
	}
}

func TestActionUpdate_NoChannel(t *testing.T) {
	c := pihole.New("http://192.0.2.1", "")
	text := callToolExpectError(t, actionUpdateHandler, c, map[string]any{"confirm": true})
	if !strings.Contains(text, "no SSH update channel") {
		t.Errorf("expected a missing-channel refusal, got: %s", text)
	}
}

func TestActionUpdate_RefusesWhilePeerDNSDown(t *testing.T) {
	// 192.0.2.0/24 is TEST-NET-1: nothing answers DNS there, so the peer is
	// down and the update must not start.
	r := sshRegistry(
		pihole.InstanceConfig{Name: "primary", URL: "http://192.0.2.1", SSHAddr: "192.0.2.1", SSHUser: "u"},
		pihole.InstanceConfig{Name: "secondary", URL: "http://192.0.2.2", SSHAddr: "192.0.2.2", SSHUser: "u"},
	)
	req := mcp.CallToolRequest{}
	req.Params.Arguments = map[string]any{"confirm": true, "instance": "primary"}
	res, err := actionUpdateHandler(r)(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("update started although the other instance is not answering DNS")
	}
	text := res.Content[0].(mcp.TextContent).Text
	if !strings.Contains(text, `instance "secondary" is not answering DNS`) {
		t.Errorf("expected the refusal to name the down peer, got: %s", text)
	}
}

func TestActionUpdate_OneAtATime(t *testing.T) {
	updateMu.Lock()
	defer updateMu.Unlock()
	r := sshRegistry(pihole.InstanceConfig{Name: "a", URL: "http://192.0.2.1", SSHAddr: "192.0.2.1", SSHUser: "u"})
	req := mcp.CallToolRequest{}
	req.Params.Arguments = map[string]any{"confirm": true}
	res, err := actionUpdateHandler(r)(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].(mcp.TextContent).Text, "already running") {
		t.Fatalf("expected a concurrent-update refusal, got: %+v", res.Content)
	}
}
