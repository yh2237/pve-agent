// Package guard refuses disruptive operations on protected guests (e.g. the
// guest running pve-agent and the tunnel or proxy in front of it), so an
// agent cannot cut off its own access path.
package guard

import (
	"fmt"
	"slices"
)

// Op names an operation on a guest.
type Op string

const (
	OpStart          Op = "start"
	OpStop           Op = "stop"
	OpShutdown       Op = "shutdown"
	OpReboot         Op = "reboot"
	OpDelete         Op = "delete"
	OpSnapshotCreate Op = "snapshot_create"
	OpSnapshotDelete Op = "snapshot_delete"
	OpRollback       Op = "snapshot_rollback"
	OpMigrate        Op = "migrate"
	OpAgentExec      Op = "agent_exec"
	OpConfig         Op = "config"
	// OpCreate targets the VMID a new guest would get.
	OpCreate Op = "create"
	// OpCloneSource reads a guest as the source of a clone.
	OpCloneSource Op = "clone_source"
)

// Disruptive reports whether op can stop, destroy or take over a guest.
// Starting it, snapshotting it and cloning from it are not disruptive;
// everything else is, including guest agent exec (root inside the guest) and
// creating a guest under its VMID.
func Disruptive(op Op) bool {
	switch op {
	case OpStart, OpSnapshotCreate, OpCloneSource:
		return false
	}
	return true
}

type Guard struct {
	protected map[string][]int // host name -> VMIDs
	templates map[string][]int // host name -> configured template VMIDs
}

// New returns a guard for the protected VMIDs and the configured clone
// templates of each host.
func New(protected, templates map[string][]int) *Guard {
	clone := func(in map[string][]int) map[string][]int {
		m := make(map[string][]int, len(in))
		for h, ids := range in {
			m[h] = slices.Clone(ids)
		}
		return m
	}
	return &Guard{protected: clone(protected), templates: clone(templates)}
}

// IsTemplate reports whether vmid is a configured clone template of host.
func (g *Guard) IsTemplate(host string, vmid int) bool {
	return slices.Contains(g.templates[host], vmid)
}

// CheckGuest is Check for an existing guest; isTemplate is the template flag
// Proxmox reports for it. Templates may only be cloned from: they are never
// started, changed, snapshotted or deleted through pve-agent.
func (g *Guard) CheckGuest(host string, vmid int, isTemplate bool, op Op) error {
	if (isTemplate || g.IsTemplate(host, vmid)) && op != OpCloneSource {
		return &TemplateError{Host: host, VMID: vmid, Op: op}
	}
	if Disruptive(op) && g.IsProtected(host, vmid) {
		return &DeniedError{Host: host, VMID: vmid, Op: op}
	}
	return nil
}

type TemplateError struct {
	Host string
	VMID int
	Op   Op
}

func (e *TemplateError) Error() string {
	return fmt.Sprintf("refused: VMID %d on host %q is a clone template; %s is not allowed through pve-agent (templates are only cloned from). Change templates by hand on the Proxmox host.", e.VMID, e.Host, e.Op)
}

// IsProtected reports whether vmid on host is protected.
func (g *Guard) IsProtected(host string, vmid int) bool {
	return slices.Contains(g.protected[host], vmid)
}

// Protected returns the protected VMIDs of host.
func (g *Guard) Protected(host string) []int {
	return slices.Clone(g.protected[host])
}

// Check returns an error when op is disruptive and the guest is protected,
// or when vmid is a configured template and op is anything but cloning.
func (g *Guard) Check(host string, vmid int, op Op) error {
	return g.CheckGuest(host, vmid, false, op)
}

type DeniedError struct {
	Host string
	VMID int
	Op   Op
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("refused: VMID %d on host %q is protected (protected_vmids); %s is not allowed through pve-agent. Do it by hand on the Proxmox host if it is really needed.", e.VMID, e.Host, e.Op)
}
