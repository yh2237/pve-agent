package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const validToken = "0123456789abcdef0123456789abcdef"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func baseEnv() map[string]string {
	return map[string]string{
		"PVE_AGENT_AUTH_TOKEN": validToken,
		"NODE1_SECRET":         "11111111-2222-3333-4444-555555555555",
		"NODE2_SECRET":         "66666666-7777-8888-9999-000000000000",
	}
}

const twoHosts = `{
  "hosts": [
    {"name": "node1", "url": "https://192.0.2.10:8006/", "token_id": "agent@pve!mgmt", "token_secret_env": "NODE1_SECRET", "ca_file": "ca.pem", "protected_vmids": [100, 101]},
    {"name": "node2", "url": "https://192.0.2.11:8006", "token_id": "agent@pve!mgmt", "token_secret_env": "NODE2_SECRET"}
  ]
}`

func TestParseDefaultsAndSecrets(t *testing.T) {
	c, err := Parse([]byte(twoHosts), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != DefaultListen || c.SSH.User != "agent" || c.SSH.TimeoutSec != DefaultSSHTimeout || c.TaskTimeoutSec != DefaultTaskTimeout {
		t.Fatalf("defaults not applied: %+v", c)
	}
	if c.AuthToken != validToken {
		t.Fatal("auth token not resolved")
	}
	if c.Hosts[0].TokenSecret != "11111111-2222-3333-4444-555555555555" || c.Hosts[1].TokenSecret == "" {
		t.Fatal("token secrets not resolved")
	}
	if c.Hosts[0].URL != "https://192.0.2.10:8006" {
		t.Fatalf("trailing slash kept: %s", c.Hosts[0].URL)
	}
	if c.Public != nil || c.SSHEnabled() {
		t.Fatal("oauth/ssh enabled without config")
	}
}

func TestCredentialsInConfigAreRejected(t *testing.T) {
	for _, body := range []string{
		`{"hosts":[{"name":"node1","url":"https://h:8006","token_id":"a@pve!t","token_secret":"abc"}]}`,
		`{"auth_token":"abcdefabcdefabcdef","hosts":[]}`,
		`{"hosts":[],"ssh":{"private_key":"-----BEGIN"}}`,
	} {
		_, err := Parse([]byte(body), env(baseEnv()))
		if err == nil || !strings.Contains(err.Error(), "must not be written in the config file") {
			t.Errorf("%s: want credential error, got %v", body, err)
		}
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	_, err := Parse([]byte(`{"hostz":[]}`), env(baseEnv()))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want unknown field error, got %v", err)
	}
}

func TestSecretFromFile(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "auth")
	sec := filepath.Join(dir, "node1")
	os.WriteFile(tok, []byte(validToken+"\n"), 0o600)
	os.WriteFile(sec, []byte("  s3cr3t-value \n"), 0o600)
	body := `{"auth_token_env":"", "auth_token_file":` + quote(tok) + `,
	  "hosts":[{"name":"node1","url":"https://h:8006","token_id":"a@pve!t","token_secret_file":` + quote(sec) + `}]}`
	c, err := Parse([]byte(body), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthToken != validToken || c.Hosts[0].TokenSecret != "s3cr3t-value" {
		t.Fatalf("secrets: %q %q", c.AuthToken, c.Hosts[0].TokenSecret)
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func TestValidationErrors(t *testing.T) {
	cases := map[string]struct {
		body string
		env  map[string]string
		want string
	}{
		"no hosts":       {`{"hosts":[]}`, baseEnv(), "at least one"},
		"missing secret": {`{"hosts":[{"name":"node1","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NOPE"}]}`, baseEnv(), "NOPE is not set"},
		"no source":      {`{"hosts":[{"name":"node1","url":"https://h:8006","token_id":"a@pve!t"}]}`, baseEnv(), "set an *_env or *_file"},
		"http url":       {`{"hosts":[{"name":"node1","url":"http://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}]}`, baseEnv(), "must be https"},
		"bad token id":   {`{"hosts":[{"name":"node1","url":"https://h:8006","token_id":"agent","token_secret_env":"NODE1_SECRET"}]}`, baseEnv(), "user@realm!tokenname"},
		"dup host":       {`{"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"},{"name":"a","url":"https://i:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}]}`, baseEnv(), "duplicate"},
		"ca+insecure":    {`{"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET","ca_file":"x","insecure_skip_verify":true}]}`, baseEnv(), "not both"},
		"short token":    {twoHosts, map[string]string{"PVE_AGENT_AUTH_TOKEN": "short", "NODE1_SECRET": "x", "NODE2_SECRET": "y"}, "at least 16"},
		"ssh no known":   {`{"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}],"ssh":{"key_file":"k"}}`, baseEnv(), "known_hosts_file is required"},
		"target host":    {`{"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}],"ssh":{"targets":[{"name":"app","address":"10.0.0.5","host":"zzz"}]}}`, baseEnv(), "not in hosts"},
		"public http":    {`{"public_url":"http://x","hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}]}`, baseEnv(), "public_url"},
		"low vmid":       {`{"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET","protected_vmids":[5]}]}`, baseEnv(), "not a valid VMID"},
	}
	for name, tc := range cases {
		_, err := Parse([]byte(tc.body), env(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", name, tc.want, err)
		}
	}
}

func TestInsecureWarns(t *testing.T) {
	c, err := Parse([]byte(`{"public_url":"https://pve-mcp.example.com","hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET","insecure_skip_verify":true}]}`), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(c.Warnings, func(w string) bool { return strings.Contains(w, "NOT checked") }) {
		t.Fatalf("no warning: %v", c.Warnings)
	}
	if c.Public == nil || c.Public.String() != "https://pve-mcp.example.com" {
		t.Fatalf("public url: %v", c.Public)
	}
}

func TestCreateDefaultsAreGeneric(t *testing.T) {
	c, err := Parse([]byte(twoHosts), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	n := c.Hosts[0].VM.Network
	if n != (Network{Mode: NetDHCP}) {
		t.Fatalf("default network is not plain DHCP: %+v", n)
	}
	for _, vmid := range []int{100, 310, 99999} {
		if got, err := c.Hosts[0].VM.IPConfig(vmid, ""); err != nil || got != "ip=dhcp" {
			t.Errorf("IPConfig(%d) = %q, %v", vmid, got, err)
		}
	}
}

func TestCreateDefaultsAndHostOverride(t *testing.T) {
	body := `{
	  "create": {"storage": "local-lvm",
	             "network": {"mode": "vmid_offset", "base": "10.10.0.0", "prefix": 22, "gateway": "10.10.0.1", "nameserver": "10.10.0.1"}},
	  "hosts": [
	    {"name": "node1", "url": "https://h:8006", "token_id": "a@pve!t", "token_secret_env": "NODE1_SECRET"},
	    {"name": "node2", "url": "https://i:8006", "token_id": "a@pve!t", "token_secret_env": "NODE2_SECRET",
	     "create": {"template_vmid": 9100, "network": {"base": "10.20.0.0", "prefix": 24, "gateway": "none"}, "full_clone": false, "storage": ""}}
	  ],
	  "ssh": {"key_file": "/etc/pve-agent/ssh/id_ed25519", "known_hosts_file": "/etc/pve-agent/ssh/known_hosts"}
	}`
	_, err := Parse([]byte(body), env(baseEnv()))
	if err == nil || !strings.Contains(err.Error(), "storage only applies to full clones") {
		// "storage": "" in the override does not clear the inherited value.
		t.Fatalf("want full-clone/storage conflict, got %v", err)
	}
	body = strings.Replace(body, `"full_clone": false, "storage": ""`, `"max_cores": 4`, 1)
	c, err := Parse([]byte(body), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	a, b := c.Hosts[0].VM, c.Hosts[1].VM
	if a.TemplateVMID != 9000 || a.CPUType != "x86-64-v3" || a.Disk != "scsi0" || a.CIUser != "agent" || !*a.FullClone ||
		a.Storage != "local-lvm" || a.CloneTimeoutSec != DefaultCloneTimeout ||
		a.Network != (Network{Mode: NetVMIDOffset, Base: "10.10.0.0", Prefix: 22, Gateway: "10.10.0.1", Nameserver: "10.10.0.1"}) {
		t.Fatalf("node1 defaults: %+v", a)
	}
	if a.SSHPublicKeyFile != "/etc/pve-agent/ssh/id_ed25519.pub" {
		t.Fatalf("public key default: %q", a.SSHPublicKeyFile)
	}
	// Network fields merge one by one: mode and nameserver are inherited.
	if b.TemplateVMID != 9100 || b.Storage != "local-lvm" || b.MaxCores != 4 || a.MaxCores != DefaultMaxCores ||
		b.Network != (Network{Mode: NetVMIDOffset, Base: "10.20.0.0", Prefix: 24, Gateway: "none", Nameserver: "10.10.0.1"}) {
		t.Fatalf("node2 override: %+v", b)
	}
	if ip, err := a.IPConfig(310, ""); err != nil || ip != "ip=10.10.1.54/22,gw=10.10.0.1" {
		t.Fatalf("node1 ipconfig: %q %v", ip, err)
	}
	if ip, err := b.IPConfig(150, ""); err != nil || ip != "ip=10.20.0.150/24" {
		t.Fatalf("node2 ipconfig (gateway none): %q %v", ip, err)
	}
}

func TestCreateValidation(t *testing.T) {
	host := func(create string) string {
		return `{"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET","protected_vmids":[100],"create":` + create + `}]}`
	}
	for create, want := range map[string]string{
		`{"cpu_type":"host"}`:                                              "prevents live migration",
		`{"cpu_type":"HOST"}`:                                              "prevents live migration",
		`{"network":{"mode":"static"}}`:                                    "network.mode",
		`{"network":{"mode":"vmid_offset"}}`:                               "needs network.base and network.prefix",
		`{"network":{"mode":"vmid_offset","base":"10.0.0.0"}}`:             "needs network.base and network.prefix",
		`{"network":{"mode":"vmid_offset","base":"10.0.0","prefix":24}}`:   "not an IPv4 address",
		`{"network":{"mode":"vmid_offset","base":"::1","prefix":24}}`:      "not an IPv4 address",
		`{"network":{"base":"10.0.0.0","prefix":31}}`:                      "network.prefix",
		`{"network":{"base":"10.0.0.0","prefix":4}}`:                       "network.prefix",
		`{"network":{"base":"10.0.0.0","prefix":24,"gateway":"10.0.1.1"}}`: "is not in",
		`{"network":{"gateway":"gw.example"}}`:                             "not an IPv4 address",
		`{"network":{"bridge":"vmbr0;x"}}`:                                 "invalid network.bridge",
		`{"network":{"nameserver":"dns.example"}}`:                         "invalid network.nameserver",
		`{"network":{"searchdomain":"a,b"}}`:                               "invalid network.searchdomain",
		`{"ip_template":"10.0.0.{vmid}/24"}`:                               "unknown field",
		`{"template_vmid":100}`:                                            "must not also be a protected VMID",
		`{"disk":"scsi0;rm"}`:                                              "invalid disk",
		`{"ciuser":"Agent"}`:                                               "invalid ciuser",
		`{"full_clone":false,"storage":"local-lvm"}`:                       "storage only applies",
		`{"template_vmid":5}`:                                              "not a valid VMID",
		`{"cpu_type":"max"}`:                                               "allow_host_cpu",
		`{"cpu_type":"host","allow_host_cpu":false}`:                       "allow_host_cpu",
		`{"default_disk_gb":-1}`:                                           "default_disk_gb",
		`{"default_disk_gb":2000}`:                                         "max_disk_gb 1024",
		`{"default_disk_gb":40,"max_disk_gb":32}`:                          "max_disk_gb 32",
	} {
		_, err := Parse([]byte(host(create)), env(baseEnv()))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", create, want, err)
		}
	}
	for _, ok := range []string{
		`{"network":{"mode":"explicit"}}`,
		`{"network":{"mode":"explicit","prefix":24,"gateway":"10.0.0.1"}}`,
		`{"network":{"mode":"dhcp","bridge":"vmbr1"}}`,
		`{"default_disk_gb":20}`,
	} {
		if _, err := Parse([]byte(host(ok)), env(baseEnv())); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

func TestHostCPUCanBeAllowed(t *testing.T) {
	body := `{"create":{"cpu_type":"host","allow_host_cpu":true},"hosts":[
	  {"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"},
	  {"name":"b","url":"https://i:8006","token_id":"a@pve!t","token_secret_env":"NODE2_SECRET","create":{"cpu_type":"x86-64-v2-AES"}},
	  {"name":"c","url":"https://j:8006","token_id":"a@pve!t","token_secret_env":"NODE2_SECRET","create":{"allow_host_cpu":false}}]}`
	_, err := Parse([]byte(body), env(baseEnv()))
	if err == nil || !strings.Contains(err.Error(), "hosts[c]") {
		t.Fatalf("host c turns allow_host_cpu off but inherits cpu_type host: %v", err)
	}
	body = strings.Replace(body, `"create":{"allow_host_cpu":false}`, `"create":{"default_disk_gb":8}`, 1)
	c, err := Parse([]byte(body), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Hosts[0].VM.HostCPU() || c.Hosts[1].VM.HostCPU() || c.Hosts[1].VM.CPUType != "x86-64-v2-AES" {
		t.Fatalf("HostCPU: %+v / %+v", c.Hosts[0].VM, c.Hosts[1].VM)
	}
	var warned []string
	for _, w := range c.Warnings {
		if strings.Contains(w, "live-migrate") {
			warned = append(warned, w)
		}
	}
	if len(warned) != 2 || !strings.Contains(warned[0], "hosts[a]") || !strings.Contains(warned[1], "hosts[c]") {
		t.Fatalf("want a live-migration warning for hosts a and c, got %q", c.Warnings)
	}
	if c.Hosts[2].VM.DefaultDiskGB != 8 || c.Hosts[0].VM.DefaultDiskGB != 0 {
		t.Fatalf("default_disk_gb: %d %d", c.Hosts[2].VM.DefaultDiskGB, c.Hosts[0].VM.DefaultDiskGB)
	}
}

func TestUsersAndUnitPattern(t *testing.T) {
	parse := func(ssh string) (*Config, error) {
		return Parse([]byte(`{"hosts":[{"name":"node1","url":"https://192.0.2.10:8006","token_id":"agent@pve!mgmt","token_secret_env":"NODE1_SECRET"}],"ssh":`+ssh+`}`), env(baseEnv()))
	}
	c, err := parse(`{"targets":[{"name":"x","address":"10.0.0.5"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	// Defaults: agent everywhere, no unit pattern (unit tools disabled).
	if c.SSH.User != "agent" || c.Hosts[0].VM.CIUser != "agent" || c.UnitPattern("x") != "" {
		t.Fatalf("defaults: user %q ciuser %q pattern %q", c.SSH.User, c.Hosts[0].VM.CIUser, c.UnitPattern("x"))
	}

	c, err = parse(`{"user":"ops.bot","unit_pattern":"app-[a-z-]+","targets":[
		{"name":"x","address":"10.0.0.5"},
		{"name":"y","address":"10.0.0.6","unit_pattern":"-"},
		{"name":"z","address":"10.0.0.7","user":"deploy","unit_pattern":"worker@.+"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Hosts[0].VM.CIUser != "ops.bot" {
		t.Fatalf("ciuser did not follow ssh.user: %q", c.Hosts[0].VM.CIUser)
	}
	for target, want := range map[string]string{"x": "app-[a-z-]+", "y": "", "z": "worker@.+", "nope": "app-[a-z-]+"} {
		if got := c.UnitPattern(target); got != want {
			t.Errorf("UnitPattern(%s) = %q, want %q", target, got, want)
		}
	}
	for cfg, want := range map[string]string{
		`{"unit_pattern":"[unclosed"}`:                                "ssh.unit_pattern",
		`{"targets":[{"name":"x","address":"h","unit_pattern":"("}]}`: "ssh.targets[x].unit_pattern",
	} {
		if _, err := parse(cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("parse(%s) = %v, want error mentioning %s", cfg, err, want)
		}
	}
}

func network(t *testing.T, n Network) Network {
	t.Helper()
	m := Network{}.merged(n)
	if err := m.validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestVMIDOffset uses a /22 LAN with base = network address, so VMIDs map
// past the first octet boundary (one example of a site convention).
func TestVMIDOffset(t *testing.T) {
	n := network(t, Network{Mode: NetVMIDOffset, Base: "10.20.0.0", Prefix: 22, Gateway: "10.20.0.1"})
	for vmid, want := range map[int]string{
		100:  "ip=10.20.0.100/22,gw=10.20.0.1",
		220:  "ip=10.20.0.220/22,gw=10.20.0.1",
		310:  "ip=10.20.1.54/22,gw=10.20.0.1",
		1022: "ip=10.20.3.254/22,gw=10.20.0.1",
	} {
		if got, err := n.IPConfig(vmid, ""); err != nil || got != want {
			t.Errorf("IPConfig(%d) = %q, %v; want %q", vmid, got, err, want)
		}
	}
	for vmid, want := range map[int]string{
		1:    "is the gateway",       // base + 1 = the gateway
		1023: "network or broadcast", // 10.20.3.255
		1024: "outside 10.20.0.0/22", // past the LAN
		9000: "pass ip",
	} {
		if _, err := n.IPConfig(vmid, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("IPConfig(%d): want %q, got %v", vmid, want, err)
		}
	}

	// A base that is not the network address offsets from there.
	n = network(t, Network{Mode: NetVMIDOffset, Base: "10.0.0.100", Prefix: 24})
	if got, err := n.IPConfig(50, ""); err != nil || got != "ip=10.0.0.150/24" {
		t.Errorf("offset base: %q %v", got, err)
	}
	if _, err := n.IPConfig(200, ""); err == nil {
		t.Error("10.0.1.44 accepted for 10.0.0.0/24")
	}
	// The sum must not wrap around.
	n = network(t, Network{Mode: NetVMIDOffset, Base: "255.255.255.0", Prefix: 8})
	if _, err := n.IPConfig(999999999, ""); err == nil || !strings.Contains(err.Error(), "does not fit") {
		t.Errorf("overflow: %v", err)
	}
}

func TestIPOverride(t *testing.T) {
	offset := network(t, Network{Mode: NetVMIDOffset, Base: "10.20.0.0", Prefix: 22, Gateway: "10.20.0.1"})
	cases := []struct {
		n        Network
		vmid     int
		ip, want string
		err      string
	}{
		// The override wins over the VMID, even one outside the LAN.
		{offset, 9500, "10.20.2.7/22", "ip=10.20.2.7/22,gw=10.20.0.1", ""},
		{offset, 9500, "10.20.2.7", "ip=10.20.2.7/22,gw=10.20.0.1", ""}, // bare address takes the prefix
		{offset, 220, "dhcp", "ip=dhcp", ""},
		{offset, 220, "10.20.0.1/22", "", "is the gateway"},
		{offset, 220, "10.20.0.0/22", "", "network or broadcast"},
		{offset, 220, "10.1.1.5/24", "", "outside the configured network"},
		{offset, 220, "10.20.0.5/33", "", "CIDR"},
		{offset, 220, "fd00::5/64", "", "CIDR"},
		{network(t, Network{Mode: NetExplicit}), 220, "", "", "pass ip"},
		{network(t, Network{Mode: NetExplicit}), 220, "198.51.100.9/24", "ip=198.51.100.9/24", ""},
		{network(t, Network{Mode: NetExplicit}), 220, "198.51.100.9", "", "needs a prefix length"},
		{network(t, Network{Mode: NetExplicit, Prefix: 24, Gateway: "198.51.100.1"}), 220, "198.51.100.9", "ip=198.51.100.9/24,gw=198.51.100.1", ""},
		{network(t, Network{Mode: NetExplicit, Gateway: "198.51.100.1"}), 220, "203.0.113.9/24", "", "gateway 198.51.100.1 is not in"},
		{network(t, Network{}), 220, "203.0.113.9/24", "ip=203.0.113.9/24", ""},
	}
	for _, tc := range cases {
		got, err := tc.n.IPConfig(tc.vmid, tc.ip)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s IPConfig(%d, %q): want error %q, got %q %v", tc.n.Mode, tc.vmid, tc.ip, tc.err, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s IPConfig(%d, %q) = %q, %v; want %q", tc.n.Mode, tc.vmid, tc.ip, got, err, tc.want)
		}
	}
}

func TestStateFileAndStaticToken(t *testing.T) {
	host := `"hosts":[{"name":"a","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}]`
	hasWarning := func(c *Config) bool {
		return slices.ContainsFunc(c.Warnings, func(w string) bool { return strings.Contains(w, "state_file is not set") })
	}

	// Unset: disabled with a warning; nothing in the working directory.
	c, err := Parse([]byte(`{`+host+`}`), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if c.StateFile != "" || !hasWarning(c) || !*c.AllowStaticTokenMCP {
		t.Fatalf("defaults: state %q warning %v static %v", c.StateFile, hasWarning(c), *c.AllowStaticTokenMCP)
	}

	// systemd StateDirectory (first of several).
	e := baseEnv()
	e["STATE_DIRECTORY"] = "/var/lib/pve-agent:/var/lib/other"
	c, err = Parse([]byte(`{`+host+`}`), env(e))
	if err != nil {
		t.Fatal(err)
	}
	if c.StateFile != filepath.Join("/var/lib/pve-agent", "state.json") || hasWarning(c) {
		t.Fatalf("STATE_DIRECTORY: %q %v", c.StateFile, c.Warnings)
	}

	// An explicit path wins.
	c, err = Parse([]byte(`{"state_file":"/srv/pva/state.json",`+host+`}`), env(e))
	if err != nil || c.StateFile != "/srv/pva/state.json" {
		t.Fatalf("explicit: %q %v", c.StateFile, err)
	}

	// Turning the static token off needs another way in.
	_, err = Parse([]byte(`{"allow_static_token_mcp":false,`+host+`}`), env(baseEnv()))
	if err == nil || !strings.Contains(err.Error(), "nothing could authenticate") {
		t.Fatalf("want lock-out error, got %v", err)
	}
	for _, ok := range []string{
		`{"allow_static_token_mcp":false,"state_file":"/srv/pva/state.json",` + host + `}`,
		`{"allow_static_token_mcp":false,"public_url":"https://pve-mcp.example.com",` + host + `}`,
	} {
		c, err := Parse([]byte(ok), env(baseEnv()))
		if err != nil || *c.AllowStaticTokenMCP {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

func TestExampleConfigParses(t *testing.T) {
	data, err := os.ReadFile("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	e := baseEnv()
	e["PVE_AGENT_NODE1_TOKEN_SECRET"] = "x"
	e["PVE_AGENT_NODE2_TOKEN_SECRET"] = "y"
	e["PVE_AGENT_RELAY_EXAMPLE_TOKEN"] = "z"
	if _, err := Parse(data, env(e)); err != nil {
		t.Fatalf("config.example.json: %v", err)
	}
}

func TestMCPRelayConfig(t *testing.T) {
	e := baseEnv()
	e["RELAY_TOKEN"] = "relay-upstream-token"
	body := `{
	  "hosts": [{"name": "node1", "url": "https://h:8006", "token_id": "a@pve!t", "token_secret_env": "NODE1_SECRET"}],
	  "ssh": {"key_file": "k", "known_hosts_file": "kh", "targets": [{"name": "app", "address": "10.0.0.200"}]},
	  "mcp_relays": [{
	    "name": "demo",
	    "ssh_target": "app",
	    "upstream_address": "127.0.0.1:8080",
	    "upstream_token_env": "RELAY_TOKEN",
	    "tool_allowlist": ["read_*", "ping"]
	  }]
	}`
	c, err := Parse([]byte(body), env(e))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.MCPRelays) != 1 {
		t.Fatalf("relays: %+v", c.MCPRelays)
	}
	r := c.MCPRelays[0]
	if r.UpstreamPath != MCPPath || r.UpstreamToken != "relay-upstream-token" {
		t.Fatalf("resolved relay: %+v", r)
	}
	if !slices.Equal(r.ToolAllowlist, []string{"read_*", "ping"}) || RelayPath("demo") != "/relay/demo/mcp" {
		t.Fatalf("allowlist/path: %+v %q", r.ToolAllowlist, RelayPath("demo"))
	}

	// Token file and explicit upstream path.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "relay-token")
	if err := os.WriteFile(tokFile, []byte("file-relay-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body2 := `{
	  "hosts": [{"name": "node1", "url": "https://h:8006", "token_id": "a@pve!t", "token_secret_env": "NODE1_SECRET"}],
	  "ssh": {"key_file": "k", "known_hosts_file": "kh", "targets": [{"name": "app", "address": "10.0.0.200"}]},
	  "mcp_relays": [{
	    "name": "demo",
	    "ssh_target": "app",
	    "upstream_address": "[::1]:8080",
	    "upstream_path": "/custom/mcp",
	    "upstream_token_file": ` + quote(tokFile) + `
	  }]
	}`
	c, err = Parse([]byte(body2), env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	r = c.MCPRelays[0]
	if r.UpstreamPath != "/custom/mcp" || r.UpstreamToken != "file-relay-token" || len(r.ToolAllowlist) != 0 {
		t.Fatalf("file relay: %+v", r)
	}
}

func TestMCPRelayValidation(t *testing.T) {
	const host = `"hosts":[{"name":"node1","url":"https://h:8006","token_id":"a@pve!t","token_secret_env":"NODE1_SECRET"}]`
	const ssh = `"ssh":{"key_file":"k","known_hosts_file":"kh","targets":[{"name":"app","address":"10.0.0.200"}]}`
	const valid = `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN"}`
	wrap := func(sshPart, relay string) string {
		return `{` + host + `,` + sshPart + `,"mcp_relays":[` + relay + `]}`
	}
	e := baseEnv()
	e["RELAY_TOKEN"] = "token"

	cases := []struct {
		name string
		body string
		env  map[string]string
		want string
	}{
		{"direct secret key", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN","upstream_token":"abc"}`), e, "must not be written"},
		{"direct bearer token key", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN","bearer_token":"abc"}`), e, "must not be written"},
		{"bad name", wrap(ssh, `{"name":"bad/name","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN"}`), e, "use letters"},
		{"duplicate name", wrap(ssh, valid+","+valid), e, "duplicate name"},
		{"unknown target", wrap(ssh, `{"name":"demo","ssh_target":"nope","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN"}`), e, "not in ssh.targets"},
		{"requires ssh key", wrap(`"ssh":{"targets":[{"name":"app","address":"10.0.0.200"}]}`, valid), e, "ssh.key_file is required"},
		{"non-loopback address", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"10.0.0.200:8080","upstream_token_env":"RELAY_TOKEN"}`), e, "loopback"},
		{"address without port", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1","upstream_token_env":"RELAY_TOKEN"}`), e, "host:port"},
		{"bad path", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_path":"mcp","upstream_token_env":"RELAY_TOKEN"}`), e, "must be a path"},
		{"path with query", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_path":"/mcp?x=1","upstream_token_env":"RELAY_TOKEN"}`), e, "must be a path"},
		{"no token source", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080"}`), e, "set an *_env or *_file"},
		{"unset token env", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"NOPE"}`), e, "NOPE is not set"},
		{"star in middle", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN","tool_allowlist":["foo*bar"]}`), e, "trailing * wildcard"},
		{"double star", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN","tool_allowlist":["**"]}`), e, "trailing * wildcard"},
		{"empty pattern", wrap(ssh, `{"name":"demo","ssh_target":"app","upstream_address":"127.0.0.1:8080","upstream_token_env":"RELAY_TOKEN","tool_allowlist":[""]}`), e, "must not be empty"},
	}
	for _, tc := range cases {
		_, err := Parse([]byte(tc.body), env(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}
