package guard

import (
	"errors"
	"testing"
)

func TestCheck(t *testing.T) {
	g := New(map[string][]int{"node1": {100, 101}, "node2": {}}, map[string][]int{"node1": {9000}})

	for _, op := range []Op{OpStop, OpShutdown, OpReboot, OpDelete, OpSnapshotDelete, OpRollback, OpMigrate, OpAgentExec, OpConfig} {
		err := g.Check("node1", 100, op)
		var denied *DeniedError
		if !errors.As(err, &denied) || denied.VMID != 100 || denied.Op != op {
			t.Errorf("%s on protected guest: want DeniedError, got %v", op, err)
		}
	}
	for _, op := range []Op{OpStart, OpSnapshotCreate} {
		if err := g.Check("node1", 100, op); err != nil {
			t.Errorf("%s on protected guest should be allowed: %v", op, err)
		}
	}
	if err := g.Check("node1", 200, OpStop); err != nil {
		t.Errorf("unprotected guest refused: %v", err)
	}
	// VMIDs are per host: 100 on node2 is another guest.
	if err := g.Check("node2", 100, OpStop); err != nil {
		t.Errorf("VMID protected on node1 refused on node2: %v", err)
	}
	if err := g.Check("unknown", 100, OpStop); err != nil {
		t.Errorf("unknown host: %v", err)
	}
}

func TestTemplatesAreOnlyCloned(t *testing.T) {
	g := New(map[string][]int{"node1": {100}}, map[string][]int{"node1": {9000}})
	for _, op := range []Op{OpStart, OpStop, OpDelete, OpConfig, OpSnapshotCreate, OpAgentExec, OpCreate} {
		var te *TemplateError
		if err := g.Check("node1", 9000, op); !errors.As(err, &te) {
			t.Errorf("%s on configured template: want TemplateError, got %v", op, err)
		}
		// A guest Proxmox reports as a template is refused even if it is
		// not the configured one.
		if err := g.CheckGuest("node1", 9001, true, op); !errors.As(err, &te) {
			t.Errorf("%s on template-flagged guest: want TemplateError, got %v", op, err)
		}
	}
	if err := g.Check("node1", 9000, OpCloneSource); err != nil {
		t.Errorf("cloning from the template refused: %v", err)
	}
	// Creating a guest under a protected VMID is refused; elsewhere it is fine.
	var denied *DeniedError
	if err := g.Check("node1", 100, OpCreate); !errors.As(err, &denied) {
		t.Errorf("create over protected VMID: %v", err)
	}
	if err := g.Check("node1", 150, OpCreate); err != nil {
		t.Errorf("create on free VMID: %v", err)
	}
	// Templates are per host too.
	if err := g.Check("node2", 9000, OpStop); err != nil {
		t.Errorf("9000 on node2 is not a template: %v", err)
	}
}

func TestProtectedIsACopy(t *testing.T) {
	ids := []int{100}
	g := New(map[string][]int{"node1": ids}, nil)
	ids[0] = 999
	if !g.IsProtected("node1", 100) {
		t.Fatal("guard shares the caller's slice")
	}
	p := g.Protected("node1")
	p[0] = 999
	if !g.IsProtected("node1", 100) {
		t.Fatal("Protected returned the internal slice")
	}
}
