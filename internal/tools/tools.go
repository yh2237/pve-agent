// Package tools registers the pve-agent MCP tools.
//
// Proxmox-level operations (list, status, power, snapshots, guest agent exec)
// go through the Proxmox API; work inside guests (commands, systemd services,
// logs) goes over SSH as the agent user.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yh2237/pve-agent/internal/config"
	"github.com/yh2237/pve-agent/internal/guard"
	"github.com/yh2237/pve-agent/internal/pve"
	"github.com/yh2237/pve-agent/internal/remote"
)

type Deps struct {
	Version string
	Cfg     *config.Config
	// PVE maps a configured host name to its API client.
	PVE   map[string]*pve.Client
	Guard *guard.Guard
	// SSH is nil when no SSH key is configured; the SSH tools are then not
	// offered.
	SSH *remote.Runner
	Log *slog.Logger
}

func Register(s *mcp.Server, d *Deps) {
	registerInfo(s, d)
	registerGuests(s, d)
	registerSnapshots(s, d)
	registerAgentExec(s, d)
	registerLifecycle(s, d)
	if d.SSH != nil {
		registerSSH(s, d)
		registerUnits(s, d)
	}
}

// Names lists the tools Register adds, for the startup log.
func Names(sshEnabled bool) []string {
	n := []string{
		"pve_info", "pve_list_guests", "pve_guest_status",
		"pve_start_guest", "pve_shutdown_guest", "pve_stop_guest", "pve_reboot_guest",
		"pve_snapshot_list", "pve_snapshot_create", "pve_agent_exec",
		"pve_create_vm", "pve_delete_guest",
	}
	if sshEnabled {
		n = append(n, "ssh_exec", "unit_status", "unit_start", "unit_stop", "unit_restart", "unit_journal")
	}
	return n
}

func boolPtr(b bool) *bool { return &b }

var (
	readOnlyAnn    = &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false)}
	additiveAnn    = &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false)}
	destructiveAnn = &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(false)}
	execAnn        = &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)}
)

// handler returns the text shown to the model. Errors become tool errors
// (IsError) so the model can read and react to them.
type handler[In any] func(ctx context.Context, in In) (string, error)

// addTool registers a tool and writes one audit line per call to the log
// (journald on the management guest). audit must not return secrets.
func addTool[In any](s *mcp.Server, d *Deps, t *mcp.Tool, audit func(In) []any, h handler[In]) {
	mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		start := time.Now()
		text, err := h(ctx, in)
		attrs := []any{"tool", t.Name, "ok", err == nil, "duration_ms", time.Since(start).Milliseconds()}
		if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil {
			attrs = append(attrs, "client", req.Extra.TokenInfo.UserID)
		}
		attrs = append(attrs, audit(in)...)
		if err != nil {
			attrs = append(attrs, "error", err.Error())
			var denied *guard.DeniedError
			if errors.As(err, &denied) {
				d.Log.Warn("tool call refused", attrs...)
			} else {
				d.Log.Info("tool call", attrs...)
			}
			return nil, nil, err
		}
		d.Log.Info("tool call", attrs...)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	})
}

func jsonText(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

// --- guest lookup ---

type located struct {
	Host   string
	Client *pve.Client
	pve.Resource
}

// client returns the client for host, or the only one when host is empty.
func (d *Deps) client(host string) (string, *pve.Client, error) {
	if host != "" {
		c, ok := d.PVE[host]
		if !ok {
			return "", nil, fmt.Errorf("unknown host %q; configured hosts: %s", host, strings.Join(d.hostNames(), ", "))
		}
		return host, c, nil
	}
	if len(d.Cfg.Hosts) == 1 {
		h := d.Cfg.Hosts[0].Name
		return h, d.PVE[h], nil
	}
	return "", nil, nil
}

func (d *Deps) hostNames() []string {
	n := make([]string, len(d.Cfg.Hosts))
	for i, h := range d.Cfg.Hosts {
		n[i] = h.Name
	}
	return n
}

// locate finds a guest by VMID. Without host it searches every configured
// host and refuses to guess when the VMID exists on more than one.
func (d *Deps) locate(ctx context.Context, host string, vmid int) (*located, error) {
	if vmid < 100 {
		return nil, fmt.Errorf("invalid vmid %d", vmid)
	}
	name, c, err := d.client(host)
	if err != nil {
		return nil, err
	}
	if c != nil {
		r, err := c.Locate(ctx, vmid)
		if err != nil {
			return nil, fmt.Errorf("host %s: %w", name, err)
		}
		return &located{Host: name, Client: c, Resource: *r}, nil
	}
	var found []*located
	var errs []error
	for _, h := range d.hostNames() {
		r, err := d.PVE[h].Locate(ctx, vmid)
		if errors.Is(err, pve.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("host %s: %w", h, err))
			continue
		}
		found = append(found, &located{Host: h, Client: d.PVE[h], Resource: *r})
	}
	switch {
	case len(found) == 1 && len(errs) == 0:
		return found[0], nil
	case len(found) > 1:
		hosts := make([]string, len(found))
		for i, f := range found {
			hosts[i] = f.Host
		}
		return nil, fmt.Errorf("VMID %d exists on several hosts (%s); pass host", vmid, strings.Join(hosts, ", "))
	case len(errs) > 0:
		// A host that failed might hold the guest; do not act on a guess.
		return nil, fmt.Errorf("VMID %d: could not search every host: %w", vmid, errors.Join(errs...))
	}
	return nil, fmt.Errorf("VMID %d not found on any host (%s)", vmid, strings.Join(d.hostNames(), ", "))
}

func (d *Deps) taskTimeout() time.Duration {
	return time.Duration(d.Cfg.TaskTimeoutSec) * time.Second
}

// finishTask reports a started task, waiting for it unless noWait.
func (d *Deps) finishTask(ctx context.Context, g *located, what, upid string, noWait bool) (string, error) {
	if noWait {
		return fmt.Sprintf("%s started on %s/%d (%s, node %s)\ntask: %s", what, g.Host, g.VMID, g.Name, g.Node, upid), nil
	}
	wctx, cancel := context.WithTimeout(ctx, d.taskTimeout())
	defer cancel()
	st, err := g.Client.WaitTask(wctx, g.Node, upid)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Sprintf("%s on %s/%d is still running after %s\ntask: %s", what, g.Host, g.VMID, d.taskTimeout(), upid), nil
		}
		return "", fmt.Errorf("%s started (task %s) but waiting failed: %w", what, upid, err)
	}
	if st.ExitStatus != "OK" {
		return "", fmt.Errorf("%s on %s/%d failed: %s (task %s)", what, g.Host, g.VMID, st.ExitStatus, upid)
	}
	return fmt.Sprintf("%s on %s/%d (%s, node %s): OK\ntask: %s", what, g.Host, g.VMID, g.Name, g.Node, upid), nil
}
