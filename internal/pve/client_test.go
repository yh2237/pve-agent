package pve_test

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yh2237/pve-agent/internal/pve"
	"github.com/yh2237/pve-agent/internal/pve/pvetest"
)

func fakeGuests() []pvetest.Guest {
	return []pvetest.Guest{
		{VMID: 100, Name: "control", Node: "node1", Type: pve.KindQEMU, Status: "running"},
		{VMID: 101, Name: "edge", Node: "node1", Type: pve.KindLXC, Status: "running"},
		{VMID: 200, Name: "app", Node: "node1", Type: pve.KindLXC, Status: "stopped"},
	}
}

func TestGuestsSendsTokenAndDecodes(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	c := f.Client(t)
	got, err := c.Guests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1].Name != "edge" || got[1].Type != pve.KindLXC || got[0].MaxMem != 2<<30 {
		t.Fatalf("unexpected guests: %+v", got)
	}
	calls := f.Calls()
	if calls[0].Path != "/cluster/resources" || calls[0].Form.Get("type") != "vm" {
		t.Fatalf("unexpected call: %+v", calls[0])
	}
}

func TestWrongTokenIsAPIError(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	c, err := pve.New(pve.Options{BaseURL: f.URL, TokenID: f.TokenID, TokenSecret: "wrong", CAFile: f.CAFile(t)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Guests(context.Background())
	var apiErr *pve.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("want 401 APIError, got %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error leaks the token secret: %v", err)
	}
}

func TestTLSVerification(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	ctx := context.Background()

	// System roots do not trust the self-signed Proxmox CA.
	sys, err := pve.New(pve.Options{BaseURL: f.URL, TokenID: f.TokenID, TokenSecret: f.Secret})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sys.Guests(ctx); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("want certificate error without the CA, got %v", err)
	}

	// The imported CA is trusted.
	if _, err := f.Client(t).Guests(ctx); err != nil {
		t.Fatalf("with CA file: %v", err)
	}

	// insecure skips verification only when asked.
	ins, err := pve.New(pve.Options{BaseURL: f.URL, TokenID: f.TokenID, TokenSecret: f.Secret, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ins.Guests(ctx); err != nil {
		t.Fatalf("insecure: %v", err)
	}

	if _, err := pve.New(pve.Options{BaseURL: f.URL, TokenID: f.TokenID, TokenSecret: f.Secret, CAFile: "does-not-exist.pem"}); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

func TestLocateAndStatus(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	c := f.Client(t)
	ctx := context.Background()
	r, err := c.Locate(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	if r.Node != "node1" || r.Type != pve.KindLXC {
		t.Fatalf("unexpected: %+v", r)
	}
	if _, err := c.Locate(ctx, 999); !errors.Is(err, pve.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	st, err := c.Status(ctx, r.Node, r.Type, r.VMID)
	if err != nil {
		t.Fatal(err)
	}
	if st["status"] != "stopped" {
		t.Fatalf("status: %v", st)
	}
	if _, err := c.Status(ctx, "../x", pve.KindLXC, 200); err == nil {
		t.Fatal("node with path characters accepted")
	}
}

func TestPowerAndWaitTask(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	f.TaskRunningPolls = 2
	c := f.Client(t)
	ctx := context.Background()
	upid, err := c.Power(ctx, "node1", pve.KindLXC, 200, pve.ActionStart, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(upid, "UPID:node1:") {
		t.Fatalf("upid: %q", upid)
	}
	st, err := c.WaitTask(ctx, "node1", upid)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "stopped" || st.ExitStatus != "OK" {
		t.Fatalf("task: %+v", st)
	}
	if g, _ := f.Guest(200); g.Status != "running" {
		t.Fatalf("guest not started: %+v", g)
	}
	posts := f.Posts()
	if len(posts) != 1 || posts[0].Path != "/nodes/node1/lxc/200/status/start" {
		t.Fatalf("posts: %+v", posts)
	}
	if _, err := c.Power(ctx, "node1", pve.KindLXC, 200, "destroy", nil); err == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestWaitTaskHonoursContext(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	f.TaskRunningPolls = 1 << 30
	c := f.Client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.WaitTask(ctx, "node1", "UPID:x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
}

func TestAPIErrorCarriesProxmoxMessage(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	f.Forbidden = true
	_, err := f.Client(t).Power(context.Background(), "node1", pve.KindQEMU, 100, pve.ActionStop, nil)
	var apiErr *pve.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 403 || !strings.Contains(err.Error(), "Permission check failed") {
		t.Fatalf("want 403 with message, got %v", err)
	}
}

func TestSnapshots(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	c := f.Client(t)
	ctx := context.Background()
	if _, err := c.CreateSnapshot(ctx, "node1", pve.KindLXC, 200, "pre-deploy", "before v2", false); err != nil {
		t.Fatal(err)
	}
	post := f.Posts()[0]
	if post.Form.Get("snapname") != "pre-deploy" || post.Form.Get("description") != "before v2" || post.Form.Has("vmstate") {
		t.Fatalf("form: %v", post.Form)
	}
	if _, err := c.CreateSnapshot(ctx, "node1", pve.KindLXC, 200, "x1", "", true); err == nil {
		t.Fatal("vmstate accepted for a container")
	}
	list, err := c.Snapshots(ctx, "node1", pve.KindLXC, 200)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, s := range list {
		names = append(names, s.Name)
	}
	if !slices.Equal(names, []string{"pre-deploy", "current"}) || list[1].Parent != "pre-deploy" {
		t.Fatalf("snapshots: %+v", list)
	}
}

func TestAgentExecPollsUntilExit(t *testing.T) {
	f := pvetest.New(t, fakeGuests()...)
	f.ExecRunningPolls = 2
	f.ExecResult = pve.ExecResult{ExitCode: 3, OutData: "hello\n", ErrData: "warn\n"}
	c := f.Client(t)
	res, err := c.AgentExec(context.Background(), "node1", 100, []string{"sh", "-c", "echo hello"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Exited || res.ExitCode != 3 || res.OutData != "hello\n" || res.PID != 4242 {
		t.Fatalf("result: %+v", res)
	}
	exec := f.Posts()[0]
	if exec.Path != "/nodes/node1/qemu/100/agent/exec" || !slices.Equal(exec.Form["command"], []string{"sh", "-c", "echo hello"}) {
		t.Fatalf("exec call: %+v", exec)
	}
	polls := 0
	for _, c := range f.Calls() {
		if strings.HasSuffix(c.Path, "/agent/exec-status") {
			polls++
		}
	}
	if polls != 3 {
		t.Fatalf("want 3 status polls, got %d", polls)
	}
	if _, err := c.AgentExec(context.Background(), "node1", 100, nil, ""); err == nil {
		t.Fatal("empty command accepted")
	}
}

func TestCloneResizeDelete(t *testing.T) {
	f := pvetest.New(t, append(fakeGuests(), pvetest.Guest{
		VMID: 9000, Name: "tmpl", Node: "node1", Type: pve.KindQEMU, Status: "stopped", Template: true,
		Config: map[string]any{"scsi0": "local-lvm:base-9000-disk-0,size=3G", "ide2": "local-lvm:vm-9000-cloudinit,media=cdrom"},
	})...)
	c := f.Client(t)
	ctx := context.Background()

	r, err := c.Locate(ctx, 9000)
	if err != nil || !bool(r.Template) {
		t.Fatalf("template flag: %+v %v", r, err)
	}
	cfg, err := c.Config(ctx, "node1", pve.KindQEMU, 9000)
	if err != nil || cfg["ide2"] != "local-lvm:vm-9000-cloudinit,media=cdrom" {
		t.Fatalf("config: %v %v", cfg, err)
	}

	if _, err := c.Clone(ctx, "node1", 9000, pve.CloneOptions{NewID: 150, Name: "web", Storage: "local-lvm"}); err == nil {
		t.Fatal("storage on a linked clone accepted")
	}
	upid, err := c.Clone(ctx, "node1", 9000, pve.CloneOptions{NewID: 150, Name: "web", Full: true, Storage: "local-lvm"})
	if err != nil || !strings.HasPrefix(upid, "UPID:") {
		t.Fatalf("clone: %q %v", upid, err)
	}
	form := f.Posts()[0].Form
	if form.Get("newid") != "150" || form.Get("full") != "1" || form.Get("storage") != "local-lvm" {
		t.Fatalf("clone form: %v", form)
	}
	if _, err := c.Clone(ctx, "node1", 9000, pve.CloneOptions{NewID: 150, Full: true}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("clone over existing VMID: %v", err)
	}

	if err := c.SetConfig(ctx, "node1", pve.KindQEMU, 150, url.Values{"cores": {"2"}}); err != nil {
		t.Fatal(err)
	}
	upid, err = c.Resize(ctx, "node1", 150, "scsi0", "20G")
	if err != nil || upid == "" {
		t.Fatalf("resize (task): %q %v", upid, err)
	}
	f.ResizeSync = true
	upid, err = c.Resize(ctx, "node1", 150, "scsi0", "21G")
	if err != nil || upid != "" {
		t.Fatalf("resize (sync): %q %v", upid, err)
	}

	if _, err := c.Delete(ctx, "node1", pve.KindQEMU, 150, true, false); err != nil {
		t.Fatal(err)
	}
	last := f.Calls()[len(f.Calls())-1]
	if last.Method != "DELETE" || last.Path != "/nodes/node1/qemu/150" || last.Form.Get("purge") != "1" || last.Form.Has("destroy-unreferenced-disks") {
		t.Fatalf("delete: %+v", last)
	}
	if _, ok := f.Guest(150); ok {
		t.Fatal("not deleted")
	}
}

func TestBoolDecoding(t *testing.T) {
	for in, want := range map[string]bool{`1`: true, `0`: false, `true`: true, `false`: false, `"1"`: true, `null`: false} {
		var b pve.Bool
		if err := b.UnmarshalJSON([]byte(in)); err != nil || bool(b) != want {
			t.Errorf("%s: got %v, %v", in, b, err)
		}
	}
	var b pve.Bool
	if err := b.UnmarshalJSON([]byte(`"yes"`)); err == nil {
		t.Error("accepted \"yes\"")
	}
}
