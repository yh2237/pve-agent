package tools

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yh2237/pve-agent/internal/guard"
	"github.com/yh2237/pve-agent/internal/pve"
)

type noInput struct{}

type hostInput struct {
	Host string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; omit to cover every host"`
}

type guestInput struct {
	Host string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; optional unless the VMID exists on several hosts"`
	VMID int    `json:"vmid" jsonschema:"guest VMID"`
}

type powerInput struct {
	Host   string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; optional unless the VMID exists on several hosts"`
	VMID   int    `json:"vmid" jsonschema:"guest VMID"`
	NoWait bool   `json:"no_wait,omitempty" jsonschema:"return as soon as the task starts instead of waiting for it"`
}

type shutdownInput struct {
	Host       string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; optional unless the VMID exists on several hosts"`
	VMID       int    `json:"vmid" jsonschema:"guest VMID"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"seconds Proxmox waits for a clean shutdown"`
	ForceStop  bool   `json:"force_stop,omitempty" jsonschema:"hard-stop the guest if it has not shut down within timeout_sec"`
	NoWait     bool   `json:"no_wait,omitempty" jsonschema:"return as soon as the task starts instead of waiting for it"`
}

func guestAudit(host string, vmid int) []any { return []any{"host", host, "vmid", vmid} }

func registerInfo(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:        "pve_info",
		Title:       "pve-agent info",
		Description: "Describe what this server manages: the Proxmox hosts, which VMIDs are protected from disruptive operations, and the SSH targets. Call this first.",
		Annotations: readOnlyAnn,
	}, func(noInput) []any { return nil }, func(context.Context, noInput) (string, error) {
		type hostInfo struct {
			Name      string `json:"name"`
			URL       string `json:"url"`
			TokenID   string `json:"token_id"`
			TLS       string `json:"tls"`
			Protected []int  `json:"protected_vmids"`
			Create    any    `json:"create_vm"`
		}
		type targetInfo struct {
			Name        string `json:"name"`
			Address     string `json:"address"`
			User        string `json:"user"`
			UnitPattern string `json:"unit_pattern"`
			Host        string `json:"host,omitempty"`
			VMID        int    `json:"vmid,omitempty"`
		}
		out := struct {
			Version string       `json:"version"`
			Hosts   []hostInfo   `json:"hosts"`
			SSH     bool         `json:"ssh_enabled"`
			Targets []targetInfo `json:"ssh_targets,omitempty"`
			Notes   []string     `json:"notes"`
		}{Version: d.Version, SSH: d.SSH != nil}
		for _, h := range d.Cfg.Hosts {
			tls := "system roots"
			switch {
			case h.InsecureSkipVerify:
				tls = "NOT VERIFIED (insecure_skip_verify)"
			case h.CAFile != "":
				tls = "pinned CA " + h.CAFile
			}
			p := d.Guard.Protected(h.Name)
			if p == nil {
				p = []int{}
			}
			vm := h.VM
			create := map[string]any{
				"template_vmid": vm.TemplateVMID, "full_clone": *vm.FullClone, "storage": vm.Storage,
				"cpu_type": vm.CPUType, "allow_host_cpu": *vm.AllowHostCPU, "disk": vm.Disk, "default_disk_gb": vm.DefaultDiskGB, "ciuser": vm.CIUser,
				"network": map[string]any{
					"mode": vm.Network.Mode, "addressing": vm.Network.Describe(), "base": vm.Network.Base, "prefix": vm.Network.Prefix,
					"gateway": vm.Network.Gateway, "bridge": vm.Network.Bridge,
				},
				"max_cores": vm.MaxCores, "max_memory_mib": vm.MaxMemoryMiB, "max_disk_gb": vm.MaxDiskGB,
			}
			out.Hosts = append(out.Hosts, hostInfo{Name: h.Name, URL: h.URL, TokenID: h.TokenID, TLS: tls, Protected: p, Create: create})
		}
		for _, t := range d.Cfg.SSH.Targets {
			u := t.User
			if u == "" {
				u = d.Cfg.SSH.User
			}
			out.Targets = append(out.Targets, targetInfo{Name: t.Name, Address: t.Address, User: u, UnitPattern: d.Cfg.UnitPattern(t.Name), Host: t.Host, VMID: t.VMID})
		}
		out.Notes = []string{
			"Proxmox operations (list/status/power/snapshots/guest agent) use the API; work inside guests uses ssh_exec and unit_* as the target's SSH user.",
			"Protected VMIDs cannot be stopped, shut down, rebooted, deleted, reused by pve_create_vm or targeted by pve_agent_exec. Starting them and taking snapshots is allowed.",
			"Templates (create_vm.template_vmid and any guest Proxmox marks as a template) are only cloned from: never started, changed or deleted.",
			"pve_create_vm clones the template and sets cloud-init; the address follows create_vm.network (dhcp, explicit: ip required, or vmid_offset: base + VMID) unless ip is given.",
			"pve_agent_exec runs as root without a tty: use it only to bootstrap or recover a guest whose SSH does not work.",
			"unit_* tools take a full unit name and only accept units matching the target's unit_pattern above (empty pattern: unit tools disabled).",
		}
		return jsonText(out), nil
	})
}

type guestRow struct {
	Host      string   `json:"host"`
	VMID      int      `json:"vmid"`
	Name      string   `json:"name"`
	Type      pve.Kind `json:"type"`
	Node      string   `json:"node"`
	Status    string   `json:"status"`
	Protected bool     `json:"protected,omitempty"`
	Template  bool     `json:"template,omitempty"`
	Tags      string   `json:"tags,omitempty"`
	Lock      string   `json:"lock,omitempty"`
	UptimeSec int64    `json:"uptime_sec,omitempty"`
	CPU       float64  `json:"cpu,omitempty"`
	MemMiB    int64    `json:"mem_mib,omitempty"`
	MaxMemMiB int64    `json:"maxmem_mib,omitempty"`
}

func registerGuests(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:        "pve_list_guests",
		Title:       "List guests",
		Description: "List VMs and LXC containers with their state (status, node, tags, uptime, memory) on one or all Proxmox hosts. protected=true marks guests that disruptive tools refuse to touch.",
		Annotations: readOnlyAnn,
	}, func(in hostInput) []any { return []any{"host", in.Host} }, func(ctx context.Context, in hostInput) (string, error) {
		hosts := d.hostNames()
		if in.Host != "" {
			if _, ok := d.PVE[in.Host]; !ok {
				return "", fmt.Errorf("unknown host %q; configured hosts: %s", in.Host, strings.Join(hosts, ", "))
			}
			hosts = []string{in.Host}
		}
		var rows []guestRow
		var errs []string
		for _, h := range hosts {
			list, err := d.PVE[h].Guests(ctx)
			if err != nil {
				errs = append(errs, fmt.Sprintf("host %s: %v", h, err))
				continue
			}
			for _, r := range list {
				rows = append(rows, guestRow{
					Host: h, VMID: r.VMID, Name: r.Name, Type: r.Type, Node: r.Node, Status: r.Status,
					Protected: d.Guard.IsProtected(h, r.VMID), Template: bool(r.Template),
					Tags: r.Tags, Lock: r.Lock, UptimeSec: r.Uptime, CPU: r.CPU,
					MemMiB: r.Mem >> 20, MaxMemMiB: r.MaxMem >> 20,
				})
			}
		}
		if len(errs) > 0 && len(rows) == 0 {
			return "", errors.New(strings.Join(errs, "\n"))
		}
		slices.SortFunc(rows, func(a, b guestRow) int {
			if c := strings.Compare(a.Host, b.Host); c != 0 {
				return c
			}
			return a.VMID - b.VMID
		})
		out := map[string]any{"guests": rows}
		if len(errs) > 0 {
			out["errors"] = errs
		}
		if rows == nil {
			out["guests"] = []guestRow{}
		}
		return jsonText(out), nil
	})

	addTool(s, d, &mcp.Tool{
		Name:        "pve_guest_status",
		Title:       "Guest status",
		Description: "Get the current status of one guest (status/current from the Proxmox API: state, uptime, CPU, memory, disk and network counters, QEMU guest agent flag).",
		Annotations: readOnlyAnn,
	}, func(in guestInput) []any { return guestAudit(in.Host, in.VMID) }, func(ctx context.Context, in guestInput) (string, error) {
		g, err := d.locate(ctx, in.Host, in.VMID)
		if err != nil {
			return "", err
		}
		st, err := g.Client.Status(ctx, g.Node, g.Type, g.VMID)
		if err != nil {
			return "", err
		}
		return jsonText(map[string]any{
			"host": g.Host, "vmid": g.VMID, "type": g.Type, "node": g.Node,
			"protected": d.Guard.IsProtected(g.Host, g.VMID), "status": st,
		}), nil
	})

	power := func(name, title, desc string, op guard.Op, action pve.PowerAction, ann *mcp.ToolAnnotations) {
		addTool(s, d, &mcp.Tool{Name: name, Title: title, Description: desc, Annotations: ann},
			func(in powerInput) []any { return guestAudit(in.Host, in.VMID) },
			func(ctx context.Context, in powerInput) (string, error) {
				g, err := d.locate(ctx, in.Host, in.VMID)
				if err != nil {
					return "", err
				}
				if err := d.Guard.CheckGuest(g.Host, g.VMID, bool(g.Template), op); err != nil {
					return "", err
				}
				upid, err := g.Client.Power(ctx, g.Node, g.Type, g.VMID, action, nil)
				if err != nil {
					return "", err
				}
				return d.finishTask(ctx, g, string(action), upid, in.NoWait)
			})
	}
	power("pve_start_guest", "Start guest",
		"Start a VM or container. Waits for the start task unless no_wait.",
		guard.OpStart, pve.ActionStart, additiveAnn)
	power("pve_stop_guest", "Stop guest (hard)",
		"Hard-stop a VM or container immediately, like pulling the plug. Prefer pve_shutdown_guest. Refused for protected guests.",
		guard.OpStop, pve.ActionStop, destructiveAnn)
	power("pve_reboot_guest", "Reboot guest",
		"Reboot a VM or container cleanly (shutdown then start). Refused for protected guests.",
		guard.OpReboot, pve.ActionReboot, destructiveAnn)

	addTool(s, d, &mcp.Tool{
		Name:        "pve_shutdown_guest",
		Title:       "Shut down guest",
		Description: "Shut down a VM (ACPI or guest agent) or container cleanly. With force_stop the guest is hard-stopped if it has not stopped after timeout_sec. Refused for protected guests.",
		Annotations: destructiveAnn,
	}, func(in shutdownInput) []any { return guestAudit(in.Host, in.VMID) }, func(ctx context.Context, in shutdownInput) (string, error) {
		g, err := d.locate(ctx, in.Host, in.VMID)
		if err != nil {
			return "", err
		}
		if err := d.Guard.CheckGuest(g.Host, g.VMID, bool(g.Template), guard.OpShutdown); err != nil {
			return "", err
		}
		params := url.Values{}
		if in.TimeoutSec > 0 {
			params.Set("timeout", strconv.Itoa(in.TimeoutSec))
		}
		if in.ForceStop {
			params.Set("forceStop", "1")
		}
		upid, err := g.Client.Power(ctx, g.Node, g.Type, g.VMID, pve.ActionShutdown, params)
		if err != nil {
			return "", err
		}
		return d.finishTask(ctx, g, "shutdown", upid, in.NoWait)
	})
}
