package tools

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yh2237/pve-agent/internal/guard"
	"github.com/yh2237/pve-agent/internal/pve"
)

type createVMInput struct {
	Host        string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; required when several hosts are configured"`
	VMID        int    `json:"vmid" jsonschema:"VMID of the new VM; must be free. With create_vm.network mode vmid_offset its address is base + VMID (see pve_info)"`
	Name        string `json:"name" jsonschema:"VM name and hostname: lowercase letters, digits and '-'"`
	Cores       int    `json:"cores,omitempty" jsonschema:"vCPU cores (default: the template's)"`
	MemoryMiB   int    `json:"memory_mib,omitempty" jsonschema:"memory in MiB (default: the template's)"`
	DiskGB      int    `json:"disk_gb,omitempty" jsonschema:"grow the boot disk to this size in GiB (default: create_vm.default_disk_gb in pve_info, or the template's size when that is 0; shrinking is impossible)"`
	IP          string `json:"ip,omitempty" jsonschema:"override the configured addressing: IPv4 CIDR (e.g. 192.0.2.50/24), a bare IPv4 address when create_vm.network.prefix is set, or dhcp. Required when the network mode is explicit"`
	Onboot      bool   `json:"onboot,omitempty" jsonschema:"start the VM when the host boots"`
	Start       bool   `json:"start,omitempty" jsonschema:"start the VM once it is configured"`
	Description string `json:"description,omitempty" jsonschema:"free-text notes shown in the Proxmox UI"`
}

type deleteInput struct {
	Host                     string `json:"host,omitempty" jsonschema:"Proxmox host name from pve_info; optional unless the VMID exists on several hosts"`
	VMID                     int    `json:"vmid" jsonschema:"VMID of the guest to delete"`
	ConfirmName              string `json:"confirm_name" jsonschema:"the guest's current name, exactly as pve_list_guests shows it, to confirm the target"`
	Purge                    bool   `json:"purge,omitempty" jsonschema:"also remove the guest from backup jobs, replication and HA"`
	DestroyUnreferencedDisks bool   `json:"destroy_unreferenced_disks,omitempty" jsonschema:"also delete disks carrying this VMID that are not in its config"`
	NoWait                   bool   `json:"no_wait,omitempty" jsonschema:"return as soon as the task starts instead of waiting for it"`
}

var vmNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func registerLifecycle(s *mcp.Server, d *Deps) {
	addTool(s, d, &mcp.Tool{
		Name:  "pve_create_vm",
		Title: "Create VM from template",
		Description: "Create a VM by cloning the host's cloud-init template, then set cores, memory, disk size, CPU type, QEMU guest agent, onboot, " +
			"and cloud-init (ciuser, the management SSH key, and ipconfig0 from create_vm.network unless ip is given; see create_vm in pve_info). Optionally start it. " +
			"Refuses existing, protected and template VMIDs. The VM is left stopped unless start is true.",
		Annotations: additiveAnn,
	}, func(in createVMInput) []any {
		return []any{"host", in.Host, "vmid", in.VMID, "name", in.Name, "cores", in.Cores, "memory_mib", in.MemoryMiB,
			"disk_gb", in.DiskGB, "ip", in.IP, "onboot", in.Onboot, "start", in.Start}
	}, func(ctx context.Context, in createVMInput) (string, error) {
		return d.createVM(ctx, in)
	})

	addTool(s, d, &mcp.Tool{
		Name:  "pve_delete_guest",
		Title: "Delete guest",
		Description: "Permanently delete a stopped VM or container and its disks (e.g. the old LXC after moving a service to a VM). " +
			"Shut it down first. confirm_name must equal the guest's name. Refused for protected guests and templates. Take a backup first if in doubt: this cannot be undone.",
		Annotations: destructiveAnn,
	}, func(in deleteInput) []any {
		return append(guestAudit(in.Host, in.VMID), "confirm_name", in.ConfirmName, "purge", in.Purge,
			"destroy_unreferenced_disks", in.DestroyUnreferencedDisks)
	}, func(ctx context.Context, in deleteInput) (string, error) {
		g, err := d.locate(ctx, in.Host, in.VMID)
		if err != nil {
			return "", err
		}
		if err := d.Guard.CheckGuest(g.Host, g.VMID, bool(g.Template), guard.OpDelete); err != nil {
			return "", err
		}
		if in.ConfirmName != g.Name {
			return "", fmt.Errorf("confirm_name %q does not match the name of %s/%d (%q); check the target with pve_list_guests", in.ConfirmName, g.Host, g.VMID, g.Name)
		}
		// Ask for the live state rather than trusting the resource list.
		st, err := g.Client.Status(ctx, g.Node, g.Type, g.VMID)
		if err != nil {
			return "", err
		}
		if status, _ := st["status"].(string); status != "stopped" {
			return "", fmt.Errorf("%s/%d (%s) is %q; shut it down with pve_shutdown_guest first", g.Host, g.VMID, g.Name, status)
		}
		upid, err := g.Client.Delete(ctx, g.Node, g.Type, g.VMID, in.Purge, in.DestroyUnreferencedDisks)
		if err != nil {
			return "", err
		}
		return d.finishTask(ctx, g, "delete", upid, in.NoWait)
	})
}

// waitOK waits for a task and fails unless it ends with exit status OK.
func waitOK(ctx context.Context, c *pve.Client, node, upid string, timeout time.Duration) error {
	if upid == "" {
		return nil // synchronous call
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := c.WaitTask(wctx, node, upid)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Errorf("task %s still running after %s", upid, timeout)
		}
		return fmt.Errorf("task %s: %w", upid, err)
	}
	if st.ExitStatus != "OK" {
		return fmt.Errorf("task %s failed: %s", upid, st.ExitStatus)
	}
	return nil
}

func (d *Deps) createVM(ctx context.Context, in createVMInput) (string, error) {
	hostName, c, err := d.client(in.Host)
	if err != nil {
		return "", err
	}
	if c == nil {
		return "", fmt.Errorf("several hosts are configured (%s); pass host", strings.Join(d.hostNames(), ", "))
	}
	hc, _ := d.Cfg.HostByName(hostName)
	vm := hc.VM

	// --- validate the request before touching anything ---
	if in.VMID < 100 || in.VMID > 999999999 {
		return "", fmt.Errorf("invalid vmid %d", in.VMID)
	}
	if !vmNameRe.MatchString(in.Name) {
		return "", fmt.Errorf("invalid name %q: use lowercase letters, digits and '-' (a DNS label)", in.Name)
	}
	if in.Cores < 0 || in.Cores > vm.MaxCores {
		return "", fmt.Errorf("cores must be between 1 and %d (max_cores)", vm.MaxCores)
	}
	if in.MemoryMiB != 0 && (in.MemoryMiB < 256 || in.MemoryMiB > vm.MaxMemoryMiB) {
		return "", fmt.Errorf("memory_mib must be between 256 and %d (max_memory_mib)", vm.MaxMemoryMiB)
	}
	if in.DiskGB < 0 || in.DiskGB > vm.MaxDiskGB {
		return "", fmt.Errorf("disk_gb must be between 1 and %d (max_disk_gb)", vm.MaxDiskGB)
	}
	if err := d.Guard.Check(hostName, in.VMID, guard.OpCreate); err != nil {
		return "", err
	}
	ipconfig, err := vm.IPConfig(in.VMID, in.IP)
	if err != nil {
		return "", err
	}
	sshKeys, nKeys, err := readPublicKeys(vm.SSHPublicKeyFile)
	if err != nil {
		return "", err
	}

	// --- check the host: the VMID is free and the template is usable ---
	guests, err := c.Guests(ctx)
	if err != nil {
		return "", err
	}
	var tmpl *pve.Resource
	for i := range guests {
		switch guests[i].VMID {
		case in.VMID:
			return "", fmt.Errorf("VMID %d already exists on %s (%s %q); pick a free VMID", in.VMID, hostName, guests[i].Type, guests[i].Name)
		case vm.TemplateVMID:
			tmpl = &guests[i]
		}
	}
	if tmpl == nil {
		return "", fmt.Errorf("template VMID %d not found on %s; create it first (README: VM template)", vm.TemplateVMID, hostName)
	}
	if tmpl.Type != pve.KindQEMU || !bool(tmpl.Template) {
		return "", fmt.Errorf("VMID %d on %s is not a VM template (type %s, template=%v); run qm template on it first", vm.TemplateVMID, hostName, tmpl.Type, bool(tmpl.Template))
	}
	if err := d.Guard.CheckGuest(hostName, tmpl.VMID, true, guard.OpCloneSource); err != nil {
		return "", err
	}
	tcfg, err := c.Config(ctx, tmpl.Node, pve.KindQEMU, tmpl.VMID)
	if err != nil {
		return "", err
	}
	if !hasCloudInitDrive(tcfg) {
		return "", fmt.Errorf("template %d has no cloud-init drive; add one (qm set %d --ide2 <storage>:cloudinit)", tmpl.VMID, tmpl.VMID)
	}
	diskVal, _ := tcfg[vm.Disk].(string)
	if diskVal == "" {
		return "", fmt.Errorf("template %d has no %s disk (set create.disk to its boot disk)", tmpl.VMID, vm.Disk)
	}
	// disk_gb must not shrink the disk; create.default_disk_gb only grows a
	// smaller template disk and keeps a larger one.
	resize, diskNote := "", ""
	if gb := in.DiskGB; gb > 0 || vm.DefaultDiskGB > 0 {
		if gb == 0 {
			gb, diskNote = vm.DefaultDiskGB, " (default_disk_gb)"
		}
		cur, ok := diskSizeBytes(diskVal)
		want := int64(gb) << 30
		switch {
		case ok && want < cur && in.DiskGB > 0:
			return "", fmt.Errorf("disk_gb %d is smaller than the template disk (%s); disks cannot shrink", in.DiskGB, humanSize(cur))
		case !ok || want > cur:
			resize = strconv.Itoa(gb) + "G"
		}
	}
	// With addresses derived from the VMID, the same VMID on another
	// standalone host would mean the same IP address.
	var warnings []string
	if in.IP == "" && vm.Network.Derived() {
		for _, other := range d.hostNames() {
			if other == hostName {
				continue
			}
			if _, err := d.PVE[other].Locate(ctx, in.VMID); err == nil {
				return "", fmt.Errorf("VMID %d already exists on host %s, so its derived address would clash; pick another VMID or pass ip", in.VMID, other)
			} else if !errors.Is(err, pve.ErrNotFound) {
				warnings = append(warnings, fmt.Sprintf("could not check host %s for an address clash: %v", other, err))
			}
		}
	}

	// --- clone ---
	node := tmpl.Node
	desc := in.Description
	if desc == "" {
		desc = fmt.Sprintf("created by pve-agent from template %d", tmpl.VMID)
	}
	upid, err := c.Clone(ctx, node, tmpl.VMID, pve.CloneOptions{
		NewID: in.VMID, Name: in.Name, Full: *vm.FullClone, Storage: vm.Storage, Description: desc,
	})
	if err != nil {
		return "", fmt.Errorf("clone template %d: %w", tmpl.VMID, err)
	}
	if err := waitOK(ctx, c, node, upid, time.Duration(vm.CloneTimeoutSec)*time.Second); err != nil {
		return "", fmt.Errorf("clone template %d to %d: %w (VM %d may exist partially; check pve_list_guests)", tmpl.VMID, in.VMID, err, in.VMID)
	}
	created := fmt.Sprintf("VM %d was cloned on %s but ", in.VMID, hostName)
	cleanup := fmt.Sprintf(". It is stopped: fix it, or remove it with pve_delete_guest (vmid %d, confirm_name %q).", in.VMID, in.Name)

	// --- configure ---
	params := url.Values{
		"cpu":       {vm.CPUType},
		"agent":     {"enabled=1"},
		"onboot":    {boolFlag(in.Onboot)},
		"ciuser":    {vm.CIUser},
		"sshkeys":   {encodeSSHKeys(sshKeys)},
		"ipconfig0": {ipconfig},
	}
	if in.Cores > 0 {
		params.Set("cores", strconv.Itoa(in.Cores))
	}
	if in.MemoryMiB > 0 {
		params.Set("memory", strconv.Itoa(in.MemoryMiB))
	}
	if n := vm.Network; n.Nameserver != "" {
		params.Set("nameserver", n.Nameserver)
	}
	if n := vm.Network; n.SearchDomain != "" {
		params.Set("searchdomain", n.SearchDomain)
	}
	if n := vm.Network; n.Bridge != "" {
		params.Set("net0", "virtio,bridge="+n.Bridge)
	}
	if err := c.SetConfig(ctx, node, pve.KindQEMU, in.VMID, params); err != nil {
		return "", errors.New(created + "configuring it failed: " + err.Error() + cleanup)
	}
	if resize != "" {
		rupid, err := c.Resize(ctx, node, in.VMID, vm.Disk, resize)
		if err == nil {
			err = waitOK(ctx, c, node, rupid, d.taskTimeout())
		}
		if err != nil {
			return "", errors.New(created + "resizing " + vm.Disk + " failed: " + err.Error() + cleanup)
		}
	}

	// --- start ---
	started := "no (start it with pve_start_guest)"
	if in.Start {
		supid, err := c.Power(ctx, node, pve.KindQEMU, in.VMID, pve.ActionStart, nil)
		if err == nil {
			err = waitOK(ctx, c, node, supid, d.taskTimeout())
		}
		if err != nil {
			return "", fmt.Errorf("VM %d was created and configured on %s but starting it failed: %v", in.VMID, hostName, err)
		}
		started = "yes"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "created VM %d %q on %s (node %s) from template %d\n", in.VMID, in.Name, hostName, node, tmpl.VMID)
	cores, memory := "template", "template"
	if in.Cores > 0 {
		cores = strconv.Itoa(in.Cores)
	}
	if in.MemoryMiB > 0 {
		memory = strconv.Itoa(in.MemoryMiB) + " MiB"
	}
	disk := "template size"
	if resize != "" {
		disk = resize + diskNote
	}
	fmt.Fprintf(&b, "cores: %s  memory: %s  %s: %s  cpu: %s  guest agent: enabled  onboot: %v\n", cores, memory, vm.Disk, disk, vm.CPUType, in.Onboot)
	fmt.Fprintf(&b, "cloud-init: user %s, %d SSH key(s), ipconfig0 %s\n", vm.CIUser, nKeys, ipconfig)
	fmt.Fprintf(&b, "started: %s\n", started)
	for _, w := range warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	b.WriteString("next: cloud-init needs a minute on first boot. To use ssh_exec/unit_* on it, add it to ssh.targets and its host key to known_hosts (README).\n")
	return b.String(), nil
}

func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// readPublicKeys returns the OpenSSH public keys in path, one per line.
func readPublicKeys(path string) (string, int, error) {
	if path == "" {
		return "", 0, errors.New("no SSH public key for cloud-init: set create.ssh_public_key_file (or ssh.key_file, whose .pub is used)")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0, fmt.Errorf("ssh public key: %w", err)
	}
	var keys []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "PRIVATE KEY") {
			return "", 0, fmt.Errorf("%s contains a private key; point create.ssh_public_key_file at the .pub file", path)
		}
		if !strings.HasPrefix(line, "ssh-") && !strings.HasPrefix(line, "ecdsa-") && !strings.HasPrefix(line, "sk-") {
			return "", 0, fmt.Errorf("%s: %q is not an OpenSSH public key", path, truncate(line, 20))
		}
		keys = append(keys, line)
	}
	if len(keys) == 0 {
		return "", 0, fmt.Errorf("%s has no public keys", path)
	}
	return strings.Join(keys, "\n"), len(keys), nil
}

// encodeSSHKeys percent-encodes the sshkeys value: the Proxmox API expects it
// URL-encoded on top of the form encoding, with spaces as %20.
func encodeSSHKeys(keys string) string {
	return strings.ReplaceAll(url.QueryEscape(keys), "+", "%20")
}

func hasCloudInitDrive(cfg map[string]any) bool {
	for _, v := range cfg {
		if s, ok := v.(string); ok && strings.Contains(s, "cloudinit") {
			return true
		}
	}
	return false
}

var sizeRe = regexp.MustCompile(`(?:^|,)size=([0-9]+(?:\.[0-9]+)?)([KMGT]?)(?:,|$)`)

// diskSizeBytes reads size=... from a disk config value such as
// "local-lvm:base-9000-disk-0,discard=on,size=3G".
func diskSizeBytes(v string) (int64, bool) {
	m := sizeRe.FindStringSubmatch(v)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	shift := map[string]uint{"": 0, "K": 10, "M": 20, "G": 30, "T": 40}[m[2]]
	return int64(n * float64(uint64(1)<<shift)), true
}

func humanSize(b int64) string {
	return strconv.FormatFloat(float64(b)/float64(1<<30), 'f', -1, 64) + "G"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
