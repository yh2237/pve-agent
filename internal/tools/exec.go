package tools

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yh2237/pve-agent/internal/guard"
	"github.com/yh2237/pve-agent/internal/pve"
	"github.com/yh2237/pve-agent/internal/remote"
)

// --- snapshots ---

type snapshotCreateInput struct {
	Host        string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; optional unless the VMID exists on several hosts"`
	VMID        int    `json:"vmid" jsonschema:"guest VMID"`
	Name        string `json:"name" jsonschema:"snapshot name: starts with a letter, then letters, digits, '-' or '_' (max 40)"`
	Description string `json:"description,omitempty" jsonschema:"free-text description"`
	VMState     bool   `json:"vmstate,omitempty" jsonschema:"also save RAM (VMs only; slower, uses disk space)"`
	NoWait      bool   `json:"no_wait,omitempty" jsonschema:"return as soon as the task starts instead of waiting for it"`
}

var snapNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,39}$`)

func registerSnapshots(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:        "pve_snapshot_list",
		Title:       "List snapshots",
		Description: "List the snapshots of a guest. The entry named \"current\" is the running state, with parent pointing at the latest snapshot.",
		Annotations: readOnlyAnn,
	}, func(in guestInput) []any { return guestAudit(in.Host, in.VMID) }, func(ctx context.Context, in guestInput) (string, error) {
		g, err := d.locate(ctx, in.Host, in.VMID)
		if err != nil {
			return "", err
		}
		list, err := g.Client.Snapshots(ctx, g.Node, g.Type, g.VMID)
		if err != nil {
			return "", err
		}
		type row struct {
			Name        string `json:"name"`
			Description string `json:"description,omitempty"`
			Parent      string `json:"parent,omitempty"`
			Time        string `json:"time,omitempty"`
			VMState     bool   `json:"vmstate,omitempty"`
		}
		rows := make([]row, 0, len(list))
		for _, sn := range list {
			r := row{Name: sn.Name, Description: strings.TrimSpace(sn.Description), Parent: sn.Parent, VMState: bool(sn.VMState)}
			if sn.SnapTime > 0 {
				r.Time = time.Unix(sn.SnapTime, 0).UTC().Format(time.RFC3339)
			}
			rows = append(rows, r)
		}
		return jsonText(map[string]any{"host": g.Host, "vmid": g.VMID, "name": g.Name, "snapshots": rows}), nil
	})

	addTool(s, d, &mcp.Tool{
		Name:        "pve_snapshot_create",
		Title:       "Create snapshot",
		Description: "Take a snapshot of a guest, e.g. before changing it. Allowed for protected guests too. Waits for the task unless no_wait.",
		Annotations: additiveAnn,
	}, func(in snapshotCreateInput) []any {
		return append(guestAudit(in.Host, in.VMID), "snapshot", in.Name, "vmstate", in.VMState)
	}, func(ctx context.Context, in snapshotCreateInput) (string, error) {
		if !snapNameRe.MatchString(in.Name) {
			return "", fmt.Errorf("invalid snapshot name %q: start with a letter, then letters, digits, '-' or '_', 2-40 characters", in.Name)
		}
		g, err := d.locate(ctx, in.Host, in.VMID)
		if err != nil {
			return "", err
		}
		if err := d.Guard.CheckGuest(g.Host, g.VMID, bool(g.Template), guard.OpSnapshotCreate); err != nil {
			return "", err
		}
		upid, err := g.Client.CreateSnapshot(ctx, g.Node, g.Type, g.VMID, in.Name, in.Description, in.VMState)
		if err != nil {
			return "", err
		}
		return d.finishTask(ctx, g, "snapshot "+in.Name, upid, in.NoWait)
	})
}

// --- guest agent exec (bootstrap / recovery) ---

type agentExecInput struct {
	Host       string   `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; optional unless the VMID exists on several hosts"`
	VMID       int      `json:"vmid" jsonschema:"VM VMID (QEMU only; containers have no API exec)"`
	Command    []string `json:"command" jsonschema:"program and arguments, e.g. [\"sh\", \"-c\", \"id agent || useradd -m agent\"]"`
	Input      string   `json:"input,omitempty" jsonschema:"data passed to the command's stdin"`
	TimeoutSec int      `json:"timeout_sec,omitempty" jsonschema:"seconds to wait for the command (default: the task timeout)"`
}

func registerAgentExec(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:  "pve_agent_exec",
		Title: "Run command via QEMU guest agent",
		Description: "Run a command inside a VM through the QEMU guest agent, as ROOT and without a tty. " +
			"Only for bootstrap (creating the agent user, installing its SSH key) and recovery when SSH is broken; use ssh_exec for everything else. " +
			"Requires qemu-guest-agent in the VM. Refused for protected guests. Wrap with [\"runuser\", \"-u\", \"agent\", \"--\", ...] to drop privileges.",
		Annotations: execAnn,
	}, func(in agentExecInput) []any {
		return append(guestAudit(in.Host, in.VMID), "command", in.Command)
	}, func(ctx context.Context, in agentExecInput) (string, error) {
		if len(in.Command) == 0 || in.Command[0] == "" {
			return "", errors.New("command must not be empty")
		}
		g, err := d.locate(ctx, in.Host, in.VMID)
		if err != nil {
			return "", err
		}
		if g.Type != pve.KindQEMU {
			return "", fmt.Errorf("VMID %d is a %s; the Proxmox API has no exec for containers. Bootstrap it by hand on the host with: pct exec %d -- <command>", g.VMID, g.Type, g.VMID)
		}
		if err := d.Guard.CheckGuest(g.Host, g.VMID, bool(g.Template), guard.OpAgentExec); err != nil {
			return "", err
		}
		timeout := d.taskTimeout()
		if in.TimeoutSec > 0 {
			timeout = time.Duration(in.TimeoutSec) * time.Second
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res, err := g.Client.AgentExec(ctx, g.Node, g.VMID, in.Command, in.Input)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "host: %s  vmid: %d  pid: %d\nexit_code: %d\n", g.Host, g.VMID, res.PID, res.ExitCode)
		if res.Signal != 0 {
			fmt.Fprintf(&b, "signal: %d\n", res.Signal)
		}
		writeStream(&b, "stdout", res.OutData, bool(res.OutTruncated))
		writeStream(&b, "stderr", res.ErrData, bool(res.ErrTruncated))
		return b.String(), nil
	})
}

func writeStream(b *strings.Builder, name, data string, truncated bool) {
	if data == "" && !truncated {
		return
	}
	fmt.Fprintf(b, "--- %s", name)
	if truncated {
		b.WriteString(" (truncated)")
	}
	b.WriteString(" ---\n")
	b.WriteString(data)
	if !strings.HasSuffix(data, "\n") {
		b.WriteString("\n")
	}
}

// --- SSH ---

type sshExecInput struct {
	Target     string `json:"target" jsonschema:"SSH target name from pve_info"`
	Command    string `json:"command" jsonschema:"shell command line run by the agent user's login shell (no tty)"`
	Stdin      string `json:"stdin,omitempty" jsonschema:"data passed to the command's stdin"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"seconds before the command is abandoned (default from config)"`
}

func (d *Deps) target(name string) (addr, user string, err error) {
	t, ok := d.Cfg.Target(name)
	if !ok {
		names := make([]string, len(d.Cfg.SSH.Targets))
		for i, t := range d.Cfg.SSH.Targets {
			names[i] = t.Name
		}
		return "", "", fmt.Errorf("unknown SSH target %q; configured targets: %s", name, strings.Join(names, ", "))
	}
	user = t.User
	if user == "" {
		user = d.Cfg.SSH.User
	}
	return t.Address, user, nil
}

func (d *Deps) runSSH(ctx context.Context, target, command, stdin string, timeoutSec int) (*remote.Result, string, error) {
	addr, user, err := d.target(target)
	if err != nil {
		return nil, "", err
	}
	res, err := d.SSH.Run(ctx, addr, user, command, stdin, time.Duration(timeoutSec)*time.Second)
	return res, user + "@" + addr, err
}

func formatResult(where string, r *remote.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\nexit_code: %d\n", where, r.ExitCode)
	if r.Signal != "" {
		fmt.Fprintf(&b, "signal: %s\n", r.Signal)
	}
	writeStream(&b, "stdout", r.Stdout, r.StdoutTruncated)
	writeStream(&b, "stderr", r.Stderr, r.StderrTruncated)
	return b.String()
}

func registerSSH(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:  "ssh_exec",
		Title: "Run command over SSH",
		Description: "Run a shell command on a guest over SSH as the agent user (the normal path for work inside guests: deploys, inspection, logs). " +
			"No tty: for interactive programs use tmux (tmux new -d, send-keys, capture-pane) or script -qec. A non-zero exit code is reported, not an error.",
		Annotations: execAnn,
	}, func(in sshExecInput) []any { return []any{"target", in.Target, "command", in.Command} },
		func(ctx context.Context, in sshExecInput) (string, error) {
			if strings.TrimSpace(in.Command) == "" {
				return "", errors.New("command must not be empty")
			}
			res, where, err := d.runSSH(ctx, in.Target, in.Command, in.Stdin, in.TimeoutSec)
			if err != nil {
				if res != nil {
					return "", fmt.Errorf("%w\n%s", err, formatResult(where, res))
				}
				return "", err
			}
			return formatResult(where, res), nil
		})
}

// --- systemd units (systemctl/journalctl over SSH) ---

type unitInput struct {
	Target string `json:"target" jsonschema:"SSH target name from pve_info"`
	Unit   string `json:"unit" jsonschema:"systemd unit name, e.g. \"nginx\" or \"nginx.service\"; must match the target's unit_pattern in pve_info"`
}

type unitStatusInput struct {
	Target string `json:"target" jsonschema:"SSH target name from pve_info"`
	Unit   string `json:"unit" jsonschema:"systemd unit name, e.g. \"nginx\" or \"nginx.service\"; must match the target's unit_pattern in pve_info"`
	Lines  int    `json:"lines,omitempty" jsonschema:"recent log lines to include (default 50)"`
}

type unitJournalInput struct {
	Target string `json:"target" jsonschema:"SSH target name from pve_info"`
	Unit   string `json:"unit" jsonschema:"systemd unit name, e.g. \"nginx\" or \"nginx.service\"; must match the target's unit_pattern in pve_info"`
	Lines  int    `json:"lines,omitempty" jsonschema:"number of most recent lines (default 50, max 2000)"`
	Since  string `json:"since,omitempty" jsonschema:"journalctl --since value, e.g. \"-1h\", \"today\" or \"2026-01-02 03:04:05\""`
}

func registerUnits(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:        "unit_status",
		Title:       "Unit status",
		Description: "Show systemctl status of a unit on a guest (via SSH and the guest's sudoers rule). Exit code 3 means the unit is not running.",
		Annotations: readOnlyAnn,
	}, func(in unitStatusInput) []any { return []any{"target", in.Target, "unit", in.Unit} },
		func(ctx context.Context, in unitStatusInput) (string, error) {
			cmd, err := d.units(in.Target).SystemctlCommand(remote.UnitStatus, in.Unit, in.Lines)
			if err != nil {
				return "", err
			}
			return d.unitRun(ctx, in.Target, cmd, false)
		})

	action := func(name, title, desc string, act remote.UnitAction, ann *mcp.ToolAnnotations) {
		addTool(s, d, &mcp.Tool{Name: name, Title: title, Description: desc, Annotations: ann},
			func(in unitInput) []any { return []any{"target", in.Target, "unit", in.Unit} },
			func(ctx context.Context, in unitInput) (string, error) {
				cmd, err := d.units(in.Target).SystemctlCommand(act, in.Unit, 0)
				if err != nil {
					return "", err
				}
				return d.unitRun(ctx, in.Target, cmd, true)
			})
	}
	action("unit_start", "Start unit", "Start a systemd unit on a guest.", remote.UnitStart, additiveAnn)
	action("unit_stop", "Stop unit", "Stop a systemd unit on a guest.", remote.UnitStop, destructiveAnn)
	action("unit_restart", "Restart unit", "Restart a systemd unit on a guest, e.g. after a deploy. Check unit_status or a health endpoint afterwards.", remote.UnitRestart, destructiveAnn)

	addTool(s, d, &mcp.Tool{
		Name:        "unit_journal",
		Title:       "Unit journal",
		Description: "Read the journald log of a unit on a guest (journalctl -u, newest lines last).",
		Annotations: readOnlyAnn,
	}, func(in unitJournalInput) []any {
		return []any{"target", in.Target, "unit", in.Unit, "lines", in.Lines, "since", in.Since}
	}, func(ctx context.Context, in unitJournalInput) (string, error) {
		cmd, err := d.units(in.Target).JournalCommand(in.Unit, in.Lines, in.Since)
		if err != nil {
			return "", err
		}
		return d.unitRun(ctx, in.Target, cmd, true)
	})
}

// unitRun runs a unit command. With failOnExit a non-zero exit is a tool
// error (start/stop failed); status reports it as data.
func (d *Deps) unitRun(ctx context.Context, target, cmd string, failOnExit bool) (string, error) {
	res, where, err := d.runSSH(ctx, target, cmd, "", 0)
	if err != nil {
		return "", err
	}
	out := "command: " + cmd + "\n" + formatResult(where, res)
	if failOnExit && res.ExitCode != 0 {
		if strings.Contains(res.Stderr, "a password is required") || strings.Contains(res.Stderr, "not allowed to execute") {
			out += "hint: the guest's sudoers rules do not allow this command for the SSH user\n"
		}
		return "", errors.New(out)
	}
	return out, nil
}

// units returns the unit restriction for an SSH target.
func (d *Deps) units(target string) remote.Units {
	return remote.NewUnits(d.Cfg.UnitPattern(target))
}
