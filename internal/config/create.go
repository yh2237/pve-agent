package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Defaults for pve_create_vm: opinionated but overridable, and none of them
// tied to a particular LAN (the default address mode is DHCP, see Network).
// ciuser defaults to ssh.user, so the management key works for the new VM.
const (
	DefaultTemplateVMID = 9000
	DefaultCPUType      = "x86-64-v3"
	DefaultDisk         = "scsi0"
	DefaultCloneTimeout = 900
	DefaultMaxCores     = 16
	DefaultMaxMemoryMiB = 65536
	DefaultMaxDiskGB    = 1024
)

// Create configures how pve_create_vm builds a VM from a cloud-init template.
type Create struct {
	// TemplateVMID is the cloud-init template to clone (default 9000). It is
	// never started, changed or deleted through pve-agent.
	TemplateVMID int `json:"template_vmid,omitempty"`
	// Storage is the target storage of a full clone (e.g. local-lvm). Empty
	// keeps the template's storage.
	Storage string `json:"storage,omitempty"`
	// FullClone makes independent copies (default true). A linked clone
	// depends on the template's base disk.
	FullClone *bool `json:"full_clone,omitempty"`
	// CPUType is the QEMU CPU model (default x86-64-v3). "host" and "max"
	// block live migration to hosts with a different CPU, so they need
	// AllowHostCPU.
	CPUType string `json:"cpu_type,omitempty"`
	// AllowHostCPU permits cpu_type host/max (logged as a warning).
	AllowHostCPU *bool `json:"allow_host_cpu,omitempty"`
	// Disk is the boot disk that disk_gb resizes (default scsi0).
	Disk string `json:"disk,omitempty"`
	// DefaultDiskGB grows the boot disk to at least this size when the call
	// gives no disk_gb (0: keep the template's size). A template disk that is
	// already larger is kept.
	DefaultDiskGB int `json:"default_disk_gb,omitempty"`
	// CIUser is the cloud-init user (default: ssh.user).
	CIUser string `json:"ciuser,omitempty"`
	// SSHPublicKeyFile holds the keys injected with cloud-init (default:
	// ssh.key_file + ".pub").
	SSHPublicKeyFile string `json:"ssh_public_key_file,omitempty"`
	// Network sets how the VM is addressed (default DHCP).
	Network Network `json:"network"`

	CloneTimeoutSec int `json:"clone_timeout_sec,omitempty"`
	MaxCores        int `json:"max_cores,omitempty"`
	MaxMemoryMiB    int `json:"max_memory_mib,omitempty"`
	MaxDiskGB       int `json:"max_disk_gb,omitempty"`
}

var (
	storageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,62}$`)
	diskRe    = regexp.MustCompile(`^(scsi|virtio|sata|ide)[0-9]{1,2}$`)
	bridgeRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	cpuRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
)

// merged returns top-level settings overridden by o, with defaults applied
// and validated.
func (c Create) merged(o *Create, sshKeyFile, sshUser string) (Create, error) {
	m := c
	if o != nil {
		if o.TemplateVMID != 0 {
			m.TemplateVMID = o.TemplateVMID
		}
		if o.FullClone != nil {
			m.FullClone = o.FullClone
		}
		if o.AllowHostCPU != nil {
			m.AllowHostCPU = o.AllowHostCPU
		}
		for _, p := range []struct {
			dst *string
			src string
		}{
			{&m.Storage, o.Storage}, {&m.CPUType, o.CPUType}, {&m.Disk, o.Disk}, {&m.CIUser, o.CIUser},
			{&m.SSHPublicKeyFile, o.SSHPublicKeyFile},
		} {
			if p.src != "" {
				*p.dst = p.src
			}
		}
		for _, p := range []struct {
			dst *int
			src int
		}{
			{&m.CloneTimeoutSec, o.CloneTimeoutSec}, {&m.MaxCores, o.MaxCores},
			{&m.MaxMemoryMiB, o.MaxMemoryMiB}, {&m.MaxDiskGB, o.MaxDiskGB}, {&m.DefaultDiskGB, o.DefaultDiskGB},
		} {
			if p.src != 0 {
				*p.dst = p.src
			}
		}
		m.Network = m.Network.merged(o.Network)
	} else {
		m.Network = m.Network.merged(Network{})
	}
	if m.TemplateVMID == 0 {
		m.TemplateVMID = DefaultTemplateVMID
	}
	if m.FullClone == nil {
		t := true
		m.FullClone = &t
	}
	if m.AllowHostCPU == nil {
		f := false
		m.AllowHostCPU = &f
	}
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	def(&m.CPUType, DefaultCPUType)
	def(&m.Disk, DefaultDisk)
	def(&m.CIUser, sshUser)
	if m.SSHPublicKeyFile == "" && sshKeyFile != "" {
		m.SSHPublicKeyFile = sshKeyFile + ".pub"
	}
	if m.CloneTimeoutSec <= 0 {
		m.CloneTimeoutSec = DefaultCloneTimeout
	}
	if m.MaxCores <= 0 {
		m.MaxCores = DefaultMaxCores
	}
	if m.MaxMemoryMiB <= 0 {
		m.MaxMemoryMiB = DefaultMaxMemoryMiB
	}
	if m.MaxDiskGB <= 0 {
		m.MaxDiskGB = DefaultMaxDiskGB
	}
	return m, m.validate()
}

func (m Create) validate() error {
	if m.TemplateVMID < 100 {
		return fmt.Errorf("template_vmid %d is not a valid VMID", m.TemplateVMID)
	}
	if m.isHostCPU() && !*m.AllowHostCPU {
		return fmt.Errorf("cpu_type %q prevents live migration between hosts with different CPUs; use x86-64-v3 or similar, or set allow_host_cpu to true", m.CPUType)
	}
	if !cpuRe.MatchString(m.CPUType) {
		return fmt.Errorf("invalid cpu_type %q", m.CPUType)
	}
	if m.Storage != "" && !storageRe.MatchString(m.Storage) {
		return fmt.Errorf("invalid storage %q", m.Storage)
	}
	if !*m.FullClone && m.Storage != "" {
		return errors.New("storage only applies to full clones; remove it or set full_clone to true")
	}
	if !diskRe.MatchString(m.Disk) {
		return fmt.Errorf("invalid disk %q (e.g. scsi0)", m.Disk)
	}
	if !userNameRe.MatchString(m.CIUser) {
		return fmt.Errorf("invalid ciuser %q", m.CIUser)
	}
	if m.DefaultDiskGB < 0 || m.DefaultDiskGB > m.MaxDiskGB {
		return fmt.Errorf("default_disk_gb %d must be between 0 (keep the template's size) and max_disk_gb %d", m.DefaultDiskGB, m.MaxDiskGB)
	}
	return m.Network.validate()
}

func (m Create) isHostCPU() bool {
	return strings.EqualFold(m.CPUType, "host") || strings.EqualFold(m.CPUType, "max")
}

// HostCPU reports whether VMs get a host-specific CPU model (allowed by
// allow_host_cpu), which blocks live migration.
func (m Create) HostCPU() bool { return m.isHostCPU() && m.AllowHostCPU != nil && *m.AllowHostCPU }

// IPConfig returns the cloud-init ipconfig0 value for vmid; see
// Network.IPConfig.
func (m Create) IPConfig(vmid int, override string) (string, error) {
	return m.Network.IPConfig(vmid, override)
}
