package config

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strings"
)

// Address modes for pve_create_vm (create.network.mode).
const (
	// NetDHCP lets the guest ask DHCP (the default: works on any LAN).
	NetDHCP = "dhcp"
	// NetExplicit requires the ip argument on every pve_create_vm call.
	NetExplicit = "explicit"
	// NetVMIDOffset derives the address as base + VMID inside base/prefix,
	// e.g. base 10.0.0.0, prefix 22: VMID 310 -> 10.0.1.54/22.
	NetVMIDOffset = "vmid_offset"
)

// Network describes how a new VM is addressed through cloud-init. Nothing in
// it has a site-specific default: without configuration VMs use DHCP.
type Network struct {
	Mode string `json:"mode,omitempty"`
	// Base is the address the VMID is added to (vmid_offset). It may be the
	// network address itself.
	Base string `json:"base,omitempty"`
	// Prefix is the LAN prefix length (e.g. 22). Required for vmid_offset;
	// with explicit it lets ip be given without "/len".
	Prefix int `json:"prefix,omitempty"`
	// Gateway is the default gateway; empty for none ("none" clears one
	// inherited from the top-level create block). Ignored with dhcp.
	Gateway string `json:"gateway,omitempty"`
	// Bridge, when set, replaces net0 with virtio on this bridge (new MAC).
	// Empty keeps the template's NIC.
	Bridge       string `json:"bridge,omitempty"`
	Nameserver   string `json:"nameserver,omitempty"`
	SearchDomain string `json:"searchdomain,omitempty"`
}

// merged overrides n with the non-empty fields of o.
func (n Network) merged(o Network) Network {
	for _, p := range []struct {
		dst *string
		src string
	}{
		{&n.Mode, o.Mode}, {&n.Base, o.Base}, {&n.Gateway, o.Gateway},
		{&n.Bridge, o.Bridge}, {&n.Nameserver, o.Nameserver}, {&n.SearchDomain, o.SearchDomain},
	} {
		if p.src != "" {
			*p.dst = p.src
		}
	}
	if o.Prefix != 0 {
		n.Prefix = o.Prefix
	}
	if n.Mode == "" {
		n.Mode = NetDHCP
	}
	return n
}

// lan returns the configured network (base masked by prefix), or nil when
// base or prefix is not set.
func (n Network) lan() *net.IPNet {
	ip := net.ParseIP(n.Base).To4()
	if ip == nil || n.Prefix == 0 {
		return nil
	}
	mask := net.CIDRMask(n.Prefix, 32)
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}
}

func (n Network) validate() error {
	switch n.Mode {
	case NetDHCP, NetExplicit, NetVMIDOffset:
	default:
		return fmt.Errorf("network.mode %q: use %s, %s or %s", n.Mode, NetDHCP, NetExplicit, NetVMIDOffset)
	}
	if n.Prefix != 0 && (n.Prefix < 8 || n.Prefix > 30) {
		return fmt.Errorf("network.prefix %d: use 8 to 30", n.Prefix)
	}
	if n.Base != "" && net.ParseIP(n.Base).To4() == nil {
		return fmt.Errorf("network.base %q is not an IPv4 address", n.Base)
	}
	if n.Mode == NetVMIDOffset && (n.Base == "" || n.Prefix == 0) {
		return fmt.Errorf("network.mode %s needs network.base and network.prefix", NetVMIDOffset)
	}
	if n.gateway() != "" {
		gw := net.ParseIP(n.Gateway).To4()
		if gw == nil {
			return fmt.Errorf("network.gateway %q is not an IPv4 address", n.Gateway)
		}
		if lan := n.lan(); lan != nil && !lan.Contains(gw) {
			return fmt.Errorf("network.gateway %s is not in %s", gw, lan)
		}
	}
	if n.Bridge != "" && !bridgeRe.MatchString(n.Bridge) {
		return fmt.Errorf("invalid network.bridge %q", n.Bridge)
	}
	for ns := range strings.FieldsSeq(n.Nameserver) {
		if net.ParseIP(ns) == nil {
			return fmt.Errorf("invalid network.nameserver %q", ns)
		}
	}
	if strings.ContainsAny(n.SearchDomain, ",=") {
		return fmt.Errorf("invalid network.searchdomain %q", n.SearchDomain)
	}
	return nil
}

// gateway returns the gateway address, or "" for none.
func (n Network) gateway() string {
	if n.Gateway == "none" {
		return ""
	}
	return n.Gateway
}

// Derived reports whether addresses come from the VMID, so the same VMID on
// two hosts would mean the same address.
func (n Network) Derived() bool { return n.Mode == NetVMIDOffset }

// Describe is a one-line summary for tool output.
func (n Network) Describe() string {
	switch n.Mode {
	case NetVMIDOffset:
		return fmt.Sprintf("vmid_offset: %s + VMID in %s", n.Base, n.lan())
	case NetExplicit:
		return "explicit: pass ip"
	}
	return "dhcp"
}

// IPConfig returns the cloud-init ipconfig0 value for vmid. override, when
// not empty, wins over the mode: "dhcp", an IPv4 CIDR, or a bare IPv4
// address when network.prefix is set.
func (n Network) IPConfig(vmid int, override string) (string, error) {
	if override != "" {
		if override == NetDHCP {
			return "ip=dhcp", nil
		}
		cidr := override
		if !strings.Contains(cidr, "/") {
			if n.Prefix == 0 {
				return "", fmt.Errorf("ip %q needs a prefix length (e.g. %s/24) because network.prefix is not set", override, override)
			}
			cidr = fmt.Sprintf("%s/%d", override, n.Prefix)
		}
		if lan := n.lan(); lan != nil {
			ip, _, err := net.ParseCIDR(cidr)
			if err == nil && ip.To4() != nil && !lan.Contains(ip) {
				return "", fmt.Errorf("ip %s is outside the configured network %s", ip, lan)
			}
		}
		return ParseIPConfig(cidr, n.gateway())
	}
	switch n.Mode {
	case NetExplicit:
		return "", fmt.Errorf("network.mode is %s: pass ip (e.g. 192.0.2.10/24, or dhcp)", NetExplicit)
	case NetVMIDOffset:
		ip, err := n.OffsetAddress(vmid)
		if err != nil {
			return "", err
		}
		return ParseIPConfig(fmt.Sprintf("%s/%d", ip, n.Prefix), n.gateway())
	}
	return "ip=dhcp", nil
}

// OffsetAddress returns base + vmid and checks that it is a usable host
// address in the network.
func (n Network) OffsetAddress(vmid int) (net.IP, error) {
	lan := n.lan()
	if lan == nil || n.Mode != NetVMIDOffset {
		return nil, fmt.Errorf("network.mode is not %s", NetVMIDOffset)
	}
	base := uint64(binary.BigEndian.Uint32(net.ParseIP(n.Base).To4()))
	sum := base + uint64(vmid)
	if vmid < 0 || sum > math.MaxUint32 {
		return nil, fmt.Errorf("VMID %d does not fit network %s; pass ip", vmid, lan)
	}
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, uint32(sum))
	if !lan.Contains(ip) {
		return nil, fmt.Errorf("VMID %d maps to %s, outside %s; pass ip (or pick a VMID inside the range)", vmid, ip, lan)
	}
	return ip, nil
}

// ParseIPConfig validates an IPv4 CIDR host address and a gateway (empty for
// none) and returns ipconfig "ip=<cidr>[,gw=<gw>]".
func ParseIPConfig(cidr, gateway string) (string, error) {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("%q is not an IPv4 address in CIDR form", cidr)
	}
	ones, _ := n.Mask.Size()
	if ones < 31 {
		bcast := make(net.IP, 4)
		for i := range 4 {
			bcast[i] = n.IP.To4()[i] | ^n.Mask[i]
		}
		if ip.Equal(n.IP) || ip.Equal(bcast) {
			return "", fmt.Errorf("%s is the network or broadcast address of %s", ip, n)
		}
	}
	out := "ip=" + cidr
	if gateway != "" {
		gw := net.ParseIP(gateway)
		if gw == nil || gw.To4() == nil {
			return "", fmt.Errorf("invalid gateway %q", gateway)
		}
		if !n.Contains(gw) {
			return "", fmt.Errorf("gateway %s is not in %s", gw, n)
		}
		if gw.Equal(ip) {
			return "", fmt.Errorf("address %s is the gateway", ip)
		}
		out += ",gw=" + gateway
	}
	return out, nil
}
