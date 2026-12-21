package tools

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hexamatic/pihole-mcp/internal/pihole"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// updateProbeName is the name queried to decide whether a Pi-hole is serving
// DNS. pi.hole is answered by FTL itself, so the probe measures the resolver
// being updated rather than its upstreams or the internet connection.
const updateProbeName = "pi.hole"

// updateTimeout bounds one `pihole -up` run. An update that downloads and
// rebuilds FTL and gravity on a Pi can take several minutes.
const updateTimeout = 20 * time.Minute

// updateRecoveryWait is how long DNS may take to come back after the update
// finishes before the update is reported as having left DNS down.
const updateRecoveryWait = 90 * time.Second

// updateMu makes updates strictly one at a time across every instance. With
// the peer check below, it means the server never takes two resolvers down at
// once, whichever order a caller asks in.
var updateMu sync.Mutex

// RegisterUpdate registers pihole_action_update when at least one instance has
// an SSH update channel. Without one the tool could only fail, so it is not
// offered at all.
func RegisterUpdate(s *server.MCPServer, r *pihole.Registry) {
	enabled := false
	for _, c := range r.All() {
		if c.CanUpdate() {
			enabled = true
			break
		}
	}
	if !enabled {
		return
	}
	addTool(s, r, mcp.NewTool("pihole_action_update",
		mcp.WithTitleAnnotation("Update Pi-hole"),
		mcp.WithDescription("Run `pihole -up` on one Pi-hole host over SSH to update Pi-hole core, FTL and web. "+
			"DNS on that host is interrupted while FTL restarts, and a failed update can leave it down. "+
			"Refuses to start unless every other configured Pi-hole answers DNS, runs one update at a time, "+
			"and after the update waits for DNS to answer again before reporting success. "+
			"Update instances one by one; only start the next after this one reports DNS answering. "+
			"Requires confirm=true. Takes several minutes."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true. Acknowledges that DNS on the target is interrupted during the update.")),
		mcp.WithDestructiveHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
	), actionUpdateHandler(r))
}

func actionUpdateHandler(r *pihole.Registry) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		confirm, err := boolArg(req, "confirm", false)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		if !confirm {
			return mcp.NewToolResultError("pihole_action_update requires confirm=true: it interrupts DNS on the target while Pi-hole restarts"), nil
		}
		c, err := getInstance(req, r)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		if !c.CanUpdate() {
			return mcp.NewToolResultError(fmt.Sprintf("instance %q has no SSH update channel configured", c.Name())), nil
		}

		if !updateMu.TryLock() {
			return mcp.NewToolResultError("another Pi-hole update is already running; wait for it to finish"), nil
		}
		defer updateMu.Unlock()

		// Never take the last working resolver down: every other instance
		// must be answering before this one is touched.
		for _, peer := range r.All() {
			if peer == c {
				continue
			}
			if err := peer.ProbeDNS(ctx, updateProbeName); err != nil {
				return mcp.NewToolResultError(fmt.Sprintf(
					"refusing to update %q: instance %q is not answering DNS (%v). Fix it first so DNS stays available during the update.",
					c.Name(), peer.Name(), err)), nil
			}
		}

		before := versionLine(ctx, c)

		prog := newProgressReporter(ctx, req)
		prog.report(0, 100, "Running pihole -up")
		sendLog(ctx, mcp.LoggingLevelNotice, "update", map[string]any{"instance": c.Name(), "event": "update_start"})

		runCtx, cancel := context.WithTimeout(ctx, updateTimeout)
		defer cancel()
		out := &cappedBuffer{max: 64 * 1024}
		runErr := c.RunUpdate(runCtx, out)

		prog.report(80, 100, "Waiting for DNS to answer")
		dnsErr := waitForDNS(ctx, c)
		after := versionLine(ctx, c)

		var b strings.Builder
		switch {
		case runErr != nil:
			fmt.Fprintf(&b, "**Update failed:** %v\n", runErr)
		default:
			b.WriteString("**Update finished.**\n")
		}
		if dnsErr != nil {
			fmt.Fprintf(&b, "**DNS is NOT answering on %s:** %v. Do not update another instance until this is fixed.\n", c.Name(), dnsErr)
		} else {
			fmt.Fprintf(&b, "**DNS answering** on %s.\n", c.Name())
		}
		fmt.Fprintf(&b, "**Before:** %s\n**After:** %s\n", before, after)
		fmt.Fprintf(&b, "```\n%s\n```", strings.TrimSpace(out.String()))

		event := "update_complete"
		if runErr != nil || dnsErr != nil {
			event = "update_failed"
		}
		sendLog(ctx, mcp.LoggingLevelNotice, "update", map[string]any{"instance": c.Name(), "event": event})
		prog.report(100, 100, "Done")

		if runErr != nil || dnsErr != nil {
			return mcp.NewToolResultError(b.String()), nil
		}
		return mcp.NewToolResultText(b.String()), nil
	}
}

// waitForDNS polls the instance until it answers DNS or updateRecoveryWait
// passes.
func waitForDNS(ctx context.Context, c *pihole.Client) error {
	deadline := time.Now().Add(updateRecoveryWait)
	for {
		err := c.ProbeDNS(ctx, updateProbeName)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// versionLine reports the running component versions, or why they could not
// be read. The API restarts with FTL, so a failure here right after an update
// is expected for a few seconds and is not itself an error.
func versionLine(ctx context.Context, c *pihole.Client) string {
	var ver pihole.VersionInfo
	if err := c.Get(ctx, "/info/version", &ver); err != nil {
		return fmt.Sprintf("unavailable (%v)", err)
	}
	return fmt.Sprintf("Core %s, FTL %s, Web %s",
		ver.Version.Core.Local.Version, ver.Version.FTL.Local.Version, ver.Version.Web.Local.Version)
}

// cappedBuffer keeps the last max bytes written to it. `pihole -up` output is
// long; the tail is where a failure is reported.
type cappedBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = b.buf[over:]
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
