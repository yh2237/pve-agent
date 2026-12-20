package server

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/yh2237/pve-agent/internal/pve/pvetest"
)

func callSummary(calls []pvetest.Call) []string {
	var out []string
	for _, c := range calls {
		out = append(out, c.Method+" "+c.Path)
	}
	return out
}

func TestCreateVMClonesConfiguresAndStarts(t *testing.T) {
	e := newEnv(t, "")
	text := e.mustCall(t, "pve_create_vm", map[string]any{
		"host": "node1", "vmid": 150, "name": "web", "cores": 4, "memory_mib": 4096,
		"disk_gb": 20, "onboot": true, "start": true,
	})
	for _, want := range []string{"created VM 150 \"web\" on node1", "ip=10.0.0.150/22,gw=10.0.0.1", "started: yes", "cpu: x86-64-v3"} {
		if !strings.Contains(text, want) {
			t.Errorf("result lacks %q:\n%s", want, text)
		}
	}

	writes := e.node1.Writes()
	got := callSummary(writes)
	want := []string{
		"POST /nodes/node1/qemu/9000/clone",
		"PUT /nodes/node1/qemu/150/config",
		"PUT /nodes/node1/qemu/150/resize",
		"POST /nodes/node1/qemu/150/status/start",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("write calls:\n got %q\nwant %q", got, want)
	}

	clone := writes[0].Form
	if clone.Get("newid") != "150" || clone.Get("name") != "web" || clone.Get("full") != "1" || clone.Get("storage") != "local-lvm" {
		t.Errorf("clone form: %v", clone)
	}

	cfg := writes[1].Form
	for k, v := range map[string]string{
		"cpu": "x86-64-v3", "agent": "enabled=1", "onboot": "1", "cores": "4", "memory": "4096",
		"ciuser": "agent", "ipconfig0": "ip=10.0.0.150/22,gw=10.0.0.1",
	} {
		if cfg.Get(k) != v {
			t.Errorf("config %s = %q, want %q", k, cfg.Get(k), v)
		}
	}
	if cfg.Has("net0") {
		t.Error("net0 replaced although no bridge is configured")
	}
	// sshkeys arrives URL-encoded (spaces as %20, no '+') and decodes to the
	// management public key.
	enc := cfg.Get("sshkeys")
	if strings.ContainsAny(enc, " +") {
		t.Errorf("sshkeys not percent-encoded: %q", enc)
	}
	dec, err := url.PathUnescape(enc)
	pub, _ := os.ReadFile(e.ssh.KeyFile + ".pub")
	if err != nil || dec != strings.TrimSpace(string(pub)) {
		t.Errorf("sshkeys decodes to %q, want %q (%v)", dec, strings.TrimSpace(string(pub)), err)
	}

	resize := writes[2].Form
	if resize.Get("disk") != "scsi0" || resize.Get("size") != "20G" {
		t.Errorf("resize form: %v", resize)
	}
	g, ok := e.node1.Guest(150)
	if !ok || g.Status != "running" || g.Name != "web" {
		t.Fatalf("guest 150: %+v %v", g, ok)
	}
	if g.Config["scsi0"] != "local-lvm:vm-150-disk-0,discard=on,iothread=1,size=20G" {
		t.Errorf("disk after resize: %v", g.Config["scsi0"])
	}
	// The template itself was only read.
	tmpl, _ := e.node1.Guest(9000)
	if tmpl.Config["scsi0"] != "local-lvm:base-9000-disk-0,discard=on,iothread=1,size=3G" || tmpl.Status != "stopped" {
		t.Errorf("template changed: %+v", tmpl)
	}
}

func TestCreateVMDefaultsKeepTemplateAndStayStopped(t *testing.T) {
	e := newEnv(t, "")
	e.node1.ResizeSync = true
	text := e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 151, "name": "small", "ip": "dhcp"})
	if !strings.Contains(text, "started: no") || !strings.Contains(text, "ip=dhcp") {
		t.Fatalf("result: %s", text)
	}
	got := callSummary(e.node1.Writes())
	if len(got) != 2 || got[0] != "POST /nodes/node1/qemu/9000/clone" || got[1] != "PUT /nodes/node1/qemu/151/config" {
		t.Fatalf("writes: %q", got)
	}
	cfg := e.node1.Writes()[1].Form
	if cfg.Has("cores") || cfg.Has("memory") || cfg.Get("onboot") != "0" {
		t.Errorf("defaults should keep the template's cores/memory and set onboot=0: %v", cfg)
	}
	if g, _ := e.node1.Guest(151); g.Status != "stopped" {
		t.Errorf("VM started without start=true: %+v", g)
	}
}

func TestCreateVMRefusals(t *testing.T) {
	e := newEnv(t, "")
	// VMID 160 on node2 would get the same derived address as 160 on node1.
	e.node2.AddGuest(pvetest.Guest{VMID: 160, Name: "other160", Node: "node2", Type: "qemu", Status: "running"})
	cases := []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"host": "node1", "vmid": 100, "name": "x"}, "protected"},
		{map[string]any{"host": "node1", "vmid": 101, "name": "x"}, "protected"},
		{map[string]any{"host": "node1", "vmid": 200, "name": "x"}, "already exists on node1"},
		{map[string]any{"host": "node1", "vmid": 9000, "name": "x"}, "clone template"},
		{map[string]any{"host": "node1", "vmid": 160, "name": "x"}, "already exists on host node2"},
		{map[string]any{"host": "node1", "vmid": 2000, "name": "x"}, "maps to 10.0.7.208, outside 10.0.0.0/22"},
		{map[string]any{"host": "node1", "vmid": 152, "name": "x", "ip": "192.0.2.5/24"}, "outside the configured network"},
		{map[string]any{"host": "node1", "vmid": 152, "name": "x", "disk_gb": 2}, "cannot shrink"},
		{map[string]any{"host": "node1", "vmid": 152, "name": "Bad_Name"}, "invalid name"},
		{map[string]any{"host": "node1", "vmid": 152, "name": "x", "cores": 64}, "max_cores"},
		{map[string]any{"host": "node1", "vmid": 152, "name": "x", "memory_mib": 64}, "memory_mib"},
		{map[string]any{"host": "node1", "vmid": 152, "name": "x", "ip": "10.0.0.0/24"}, "network or broadcast"},
		{map[string]any{"vmid": 152, "name": "x"}, "pass host"},
		{map[string]any{"host": "node2", "vmid": 152, "name": "x"}, "template VMID 9000 not found on node2"},
	}
	for _, tc := range cases {
		e.mustFail(t, "pve_create_vm", tc.args, tc.want)
	}
	for _, f := range []*pvetest.Server{e.node1, e.node2} {
		if w := f.Writes(); len(w) != 0 {
			t.Fatalf("refused creates still wrote: %q", callSummary(w))
		}
	}
	// An explicit address avoids the clash, and lets VMIDs outside the
	// network (2000 -> 10.0.7.208) be created; a bare address takes the prefix.
	e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 160, "name": "web160", "ip": "10.0.0.60/22"})
	text := e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 2000, "name": "moved-db", "ip": "10.0.2.30"})
	if !strings.Contains(text, "ip=10.0.2.30/22,gw=10.0.0.1") {
		t.Fatalf("explicit ip: %s", text)
	}
	// The offset crosses octet boundaries: 10.0.0.0 + 310 = 10.0.1.54.
	text = e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 310, "name": "dev310"})
	if !strings.Contains(text, "ip=10.0.1.54/22,gw=10.0.0.1") {
		t.Fatalf("offset across octets: %s", text)
	}
}

func TestCreateVMNetworkModes(t *testing.T) {
	// explicit: no address without ip.
	e := newEnvWithHostCreate(t, "", `{"network": {"mode": "explicit"}}`)
	e.mustFail(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 152, "name": "x"}, "pass ip")
	// node2 has VMID 300, but with explicit addresses that is no clash.
	e.node1.ResizeSync = true
	text := e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 300, "name": "db", "ip": "10.0.3.3"})
	if !strings.Contains(text, "ip=10.0.3.3/22,gw=10.0.0.1") {
		t.Fatalf("explicit: %s", text)
	}

	// dhcp with a bridge override: ipconfig0 is dhcp, net0 is replaced.
	e = newEnvWithHostCreate(t, "", `{"network": {"mode": "dhcp", "bridge": "vmbr1", "nameserver": "10.0.0.53", "searchdomain": "lan.example"}}`)
	e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 300, "name": "db"})
	cfg := e.node1.Writes()[1].Form
	for k, v := range map[string]string{"ipconfig0": "ip=dhcp", "net0": "virtio,bridge=vmbr1", "nameserver": "10.0.0.53", "searchdomain": "lan.example"} {
		if cfg.Get(k) != v {
			t.Errorf("config %s = %q, want %q", k, cfg.Get(k), v)
		}
	}
}

func TestCreateVMDefaultDiskSize(t *testing.T) {
	resizes := func(e *env) []string {
		var out []string
		for _, w := range e.node1.Writes() {
			if strings.HasSuffix(w.Path, "/resize") {
				out = append(out, w.Form.Get("size"))
			}
		}
		return out
	}
	e := newEnvWithHostCreate(t, "", `{"default_disk_gb": 20}`)
	e.node1.ResizeSync = true
	text := e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 150, "name": "a"})
	if !strings.Contains(text, "scsi0: 20G (default_disk_gb)") {
		t.Errorf("summary: %s", text)
	}
	// disk_gb wins over the default, in either direction above the template.
	e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 151, "name": "b", "disk_gb": 8})
	e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 152, "name": "c", "disk_gb": 64})
	if got := resizes(e); strings.Join(got, ",") != "20G,8G,64G" {
		t.Fatalf("resizes: %q", got)
	}
	e.mustFail(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 153, "name": "d", "disk_gb": 2}, "cannot shrink")

	// A default below the template size keeps the template disk.
	e = newEnvWithHostCreate(t, "", `{"default_disk_gb": 2}`)
	text = e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 150, "name": "a"})
	if got := resizes(e); len(got) != 0 || !strings.Contains(text, "scsi0: template size") {
		t.Fatalf("resized below the template: %q\n%s", got, text)
	}
}

func TestCreateVMRefusesNonTemplateSource(t *testing.T) {
	// The host override points the template at an ordinary running VM.
	e := newEnvWithHostCreate(t, "", `{"template_vmid": 210}`)
	e.mustFail(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 152, "name": "x"}, "is not a VM template")
	if w := e.node1.Writes(); len(w) != 0 {
		t.Fatalf("wrote: %q", callSummary(w))
	}
}

func TestCloneFailureIsReported(t *testing.T) {
	e := newEnv(t, "")
	e.node1.TaskExit = "clone failed: no space left on device"
	e.mustFail(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 153, "name": "x"}, "no space left")
	if got := callSummary(e.node1.Writes()); len(got) != 1 {
		t.Fatalf("continued after a failed clone: %q", got)
	}
}

func TestTemplatesAreRefusedEverywhereButClone(t *testing.T) {
	e := newEnv(t, "")
	e.mustFail(t, "pve_start_guest", map[string]any{"vmid": 9000}, "clone template")
	e.mustFail(t, "pve_snapshot_create", map[string]any{"vmid": 9000, "name": "x1"}, "clone template")
	e.mustFail(t, "pve_agent_exec", map[string]any{"vmid": 9000, "command": []string{"id"}}, "clone template")
	e.mustFail(t, "pve_delete_guest", map[string]any{"vmid": 9000, "confirm_name": "cloudinit-template"}, "clone template")
	if w := e.node1.Writes(); len(w) != 0 {
		t.Fatalf("template touched: %q", callSummary(w))
	}
}

func TestDeleteGuest(t *testing.T) {
	e := newEnv(t, "")
	e.mustFail(t, "pve_delete_guest", map[string]any{"vmid": 101, "confirm_name": "edge"}, "protected")
	e.mustFail(t, "pve_delete_guest", map[string]any{"vmid": 200, "confirm_name": "app"}, "shut it down")
	e.mustFail(t, "pve_delete_guest", map[string]any{"vmid": 200, "confirm_name": "web"}, "does not match")
	if w := e.node1.Writes(); len(w) != 0 {
		t.Fatalf("refused deletes wrote: %q", callSummary(w))
	}

	e.mustCall(t, "pve_shutdown_guest", map[string]any{"vmid": 200})
	text := e.mustCall(t, "pve_delete_guest", map[string]any{"vmid": 200, "confirm_name": "app", "purge": true, "destroy_unreferenced_disks": true})
	if !strings.Contains(text, "delete on node1/200") || !strings.Contains(text, "OK") {
		t.Fatalf("delete: %s", text)
	}
	del := e.node1.Writes()[1]
	if del.Method != http.MethodDelete || del.Path != "/nodes/node1/lxc/200" || del.Form.Get("purge") != "1" || del.Form.Get("destroy-unreferenced-disks") != "1" {
		t.Fatalf("delete call: %+v", del)
	}
	if _, ok := e.node1.Guest(200); ok {
		t.Fatal("guest 200 still exists")
	}
	// Without purge the flags are not sent.
	e.mustCall(t, "pve_create_vm", map[string]any{"host": "node1", "vmid": 154, "name": "tmp"})
	e.mustCall(t, "pve_delete_guest", map[string]any{"host": "node1", "vmid": 154, "confirm_name": "tmp"})
	last := e.node1.Writes()[len(e.node1.Writes())-1]
	if last.Method != http.MethodDelete || len(last.Form) != 0 {
		t.Fatalf("delete without options: %+v", last)
	}
}
