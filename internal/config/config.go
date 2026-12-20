// Package config loads the pve-agent configuration file.
//
// The file holds no credentials. Every secret (the MCP auth token, Proxmox API
// token secrets) is read from an environment variable or a separate file named
// in the config, so the config itself can live in git.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

const (
	// MCPPath is where the MCP endpoint is served.
	MCPPath = "/mcp"

	DefaultListen       = "127.0.0.1:8787"
	DefaultAuthTokenEnv = "PVE_AGENT_AUTH_TOKEN"
	DefaultSSHUser      = "agent"
	DefaultSSHTimeout   = 60
	DefaultTaskTimeout  = 120
	// DefaultStateFileName is the state file name under STATE_DIRECTORY.
	DefaultStateFileName = "state.json"

	minAuthTokenLen = 16
)

type Config struct {
	// Listen is the address the HTTP server binds to. Keep it on loopback or
	// the LAN, and publish it through a tunnel or reverse proxy, never directly.
	Listen string `json:"listen,omitempty"`
	// PublicURL is the external base URL (e.g. https://pve-mcp.example.com).
	// Setting it enables OAuth and restricts the Host header to it.
	PublicURL string `json:"public_url,omitempty"`
	// AuthTokenEnv / AuthTokenFile name where the MCP bearer token (also the
	// OAuth consent password) is read from. Env wins when both are set.
	AuthTokenEnv  string `json:"auth_token_env,omitempty"`
	AuthTokenFile string `json:"auth_token_file,omitempty"`
	// TaskTimeoutSec bounds how long a tool waits for a Proxmox task (start,
	// shutdown, snapshot, ...) when asked to wait.
	TaskTimeoutSec int `json:"task_timeout_sec,omitempty"`
	// StateFile holds named MCP tokens and OAuth grants (hashes and
	// metadata, no plaintext secrets). Empty means $STATE_DIRECTORY/state.json
	// when systemd provides StateDirectory, otherwise disabled.
	StateFile string `json:"state_file,omitempty"`
	// AllowStaticTokenMCP lets the owner auth token itself authenticate to
	// /mcp (default true). Set it to false once clients use named tokens or
	// OAuth; the owner token still opens the admin page and OAuth consent.
	AllowStaticTokenMCP *bool `json:"allow_static_token_mcp,omitempty"`

	// Create holds the defaults for pve_create_vm; hosts[].create overrides
	// them field by field.
	Create Create `json:"create"`

	Hosts []Host `json:"hosts"`
	SSH   SSH    `json:"ssh"`
	// MCPRelays expose upstream Streamable HTTP MCP servers through
	// /relay/<name>/mcp over SSH direct-tcpip.
	MCPRelays []MCPRelay `json:"mcp_relays,omitempty"`

	// Resolved values, never read from the file.
	AuthToken string   `json:"-"`
	Public    *url.URL `json:"-"`
	// Warnings are non-fatal problems found while loading (e.g. a secret
	// file readable by others), for the caller to log.
	Warnings []string `json:"-"`
}

// Host is one Proxmox API endpoint. A cluster needs one entry (any node
// answers for the whole cluster); two standalone hosts need two entries, each
// with its own token.
type Host struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	TokenID string `json:"token_id"` // e.g. agent@pve!mgmt (not secret)

	TokenSecretEnv  string `json:"token_secret_env,omitempty"`
	TokenSecretFile string `json:"token_secret_file,omitempty"`

	// CAFile is the PEM CA to trust (copy of /etc/pve/pve-root-ca.pem).
	// Empty means the system roots, for hosts with a publicly trusted cert.
	CAFile string `json:"ca_file,omitempty"`
	// InsecureSkipVerify disables TLS verification. Only for experiments;
	// it must be set explicitly and is logged at startup.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`

	// ProtectedVMIDs are guests on this host that tools must never stop,
	// shut down, reboot, delete or inject commands into (e.g. the guest that
	// runs pve-agent and the tunnel or proxy in front of it). VMIDs are per
	// host because two standalone
	// hosts can reuse the same numbers.
	ProtectedVMIDs []int `json:"protected_vmids,omitempty"`

	// Create overrides the top-level create settings for this host (each
	// standalone host has its own template, storage and network).
	Create *Create `json:"create,omitempty"`

	TokenSecret string `json:"-"`
	// VM holds the resolved create settings (top level + override +
	// defaults).
	VM Create `json:"-"`
}

type SSH struct {
	// User is the login on every guest (the shared agent user).
	User string `json:"user,omitempty"`
	// KeyFile is the private key for the agent user. Empty disables the SSH
	// and service tools.
	KeyFile string `json:"key_file,omitempty"`
	// KnownHostsFile is required with KeyFile: host keys are always checked.
	KnownHostsFile string `json:"known_hosts_file,omitempty"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`
	// UnitPattern is a regular expression the unit names taken by the
	// unit_* tools must match in full (e.g. "^app-[a-z0-9_-]+$"). Empty
	// disables the unit_* tools: which units may be controlled is an
	// operator decision, so pve-agent ships no default naming rule. The
	// guest's sudoers rules remain the enforcing layer.
	UnitPattern string `json:"unit_pattern,omitempty"`
	// Targets is the fixed list of guests the SSH tools may reach.
	Targets []Target `json:"targets,omitempty"`
}

type Target struct {
	Name    string `json:"name"`
	Address string `json:"address"` // host or host:port
	User    string `json:"user,omitempty"`
	// UnitPattern overrides ssh.unit_pattern for this guest. "-" disables
	// the unit_* tools for this target even when ssh.unit_pattern is set.
	UnitPattern string `json:"unit_pattern,omitempty"`
	// Host and VMID tie the target to a guest, for reference only.
	Host string `json:"host,omitempty"`
	VMID int    `json:"vmid,omitempty"`
}

// UnitPattern returns the unit-name pattern for the SSH target (the
// ssh-level value when the target is unknown or has no override). "" means
// the unit_* tools refuse every unit for that target.
func (c *Config) UnitPattern(target string) string {
	if t, ok := c.Target(target); ok && t.UnitPattern != "" {
		if t.UnitPattern == "-" {
			return ""
		}
		return t.UnitPattern
	}
	return c.SSH.UnitPattern
}

// SSHEnabled reports whether the SSH-based tools are available.
func (c *Config) SSHEnabled() bool { return c.SSH.KeyFile != "" }

// Host returns the host entry with the given name.
func (c *Config) HostByName(name string) (*Host, bool) {
	for i := range c.Hosts {
		if c.Hosts[i].Name == name {
			return &c.Hosts[i], true
		}
	}
	return nil, false
}

// Target returns the SSH target with the given name.
func (c *Config) Target(name string) (*Target, bool) {
	for i := range c.SSH.Targets {
		if c.SSH.Targets[i].Name == name {
			return &c.SSH.Targets[i], true
		}
	}
	return nil, false
}

// RelayPath is the public MCP path for the relay with the given name.
func RelayPath(name string) string { return "/relay/" + name + "/mcp" }

// MCPRelay proxies one upstream Streamable HTTP MCP server that is reachable
// from an SSH target's loopback interface. The upstream bearer token is never
// written in the config file: it comes from UpstreamTokenEnv or
// UpstreamTokenFile. An empty ToolAllowlist denies every tool.
type MCPRelay struct {
	Name            string `json:"name"`
	SSHTarget       string `json:"ssh_target"`
	UpstreamAddress string `json:"upstream_address"` // loopback host:port
	UpstreamPath    string `json:"upstream_path,omitempty"`
	// Env wins when both token sources are set.
	UpstreamTokenEnv  string   `json:"upstream_token_env,omitempty"`
	UpstreamTokenFile string   `json:"upstream_token_file,omitempty"`
	ToolAllowlist     []string `json:"tool_allowlist,omitempty"`

	UpstreamToken string `json:"-"`
}

// Load reads the config file and resolves secrets from the environment and
// secret files.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, os.Getenv)
}

// forbiddenKeys are field names that would mean a credential was written into
// the config file itself.
var forbiddenKeys = []string{"token_secret", "secret", "auth_token", "password", "private_key", "token"}

func isForbiddenKey(key string) bool {
	key = strings.ToLower(key)
	if slices.Contains(forbiddenKeys, key) {
		return true
	}
	// Also catch direct credential fields such as upstream_token or
	// client_secret; the config only refers to *_env and *_file sources.
	return strings.HasSuffix(key, "_token") || strings.HasSuffix(key, "_secret") || strings.HasSuffix(key, "_password")
}

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	// userNameRe matches portable user names (ssh.user and create.ciuser).
	userNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
)

func checkUnitPattern(where, p string) error {
	if p == "" || p == "-" {
		return nil
	}
	if _, err := regexp.Compile(p); err != nil {
		return fmt.Errorf("%s %q is not a valid regular expression: %w", where, p, err)
	}
	return nil
}

// Parse parses config data. getenv is os.Getenv outside tests.
func Parse(data []byte, getenv func(string) string) (*Config, error) {
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if key := findForbiddenKey(raw); key != "" {
		return nil, fmt.Errorf("config: %q must not be written in the config file; use the *_env or *_file field so the credential stays out of it", key)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.resolve(getenv); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func findForbiddenKey(v any) string {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if isForbiddenKey(k) {
				return k
			}
			if f := findForbiddenKey(child); f != "" {
				return f
			}
		}
	case []any:
		for _, child := range t {
			if f := findForbiddenKey(child); f != "" {
				return f
			}
		}
	}
	return ""
}

func (c *Config) resolve(getenv func(string) string) error {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.TaskTimeoutSec <= 0 {
		c.TaskTimeoutSec = DefaultTaskTimeout
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("public_url must be an https origin like https://pve-mcp.example.com, got %q", c.PublicURL)
		}
		u.Path = ""
		c.Public = u
	}

	if c.StateFile == "" {
		// systemd's StateDirectory= sets STATE_DIRECTORY (colon-separated
		// when several are configured; the first is ours).
		if dir, _, _ := strings.Cut(getenv("STATE_DIRECTORY"), ":"); dir != "" {
			c.StateFile = filepath.Join(dir, DefaultStateFileName)
		}
	}
	if c.AllowStaticTokenMCP == nil {
		t := true
		c.AllowStaticTokenMCP = &t
	}
	if !*c.AllowStaticTokenMCP && c.StateFile == "" && c.PublicURL == "" {
		return errors.New("allow_static_token_mcp is false, but there is no state_file (named tokens) and no public_url (OAuth): nothing could authenticate to " + MCPPath)
	}
	if c.StateFile == "" {
		c.Warnings = append(c.Warnings, "state_file is not set (and STATE_DIRECTORY is not provided): named MCP tokens are disabled and OAuth connections cannot be listed or revoked persistently")
	}

	if c.AuthTokenEnv == "" {
		c.AuthTokenEnv = DefaultAuthTokenEnv
	}
	tok, err := c.secret("auth token", c.AuthTokenEnv, c.AuthTokenFile, getenv)
	if err != nil {
		return err
	}
	if len(tok) < minAuthTokenLen {
		return fmt.Errorf("auth token must be at least %d characters (generate one with: openssl rand -hex 32)", minAuthTokenLen)
	}
	c.AuthToken = tok

	if len(c.Hosts) == 0 {
		return errors.New("hosts: at least one Proxmox host is required")
	}
	seen := map[string]bool{}
	for i := range c.Hosts {
		h := &c.Hosts[i]
		if !nameRe.MatchString(h.Name) {
			return fmt.Errorf("hosts[%d].name %q: use letters, digits, '.', '_' or '-'", i, h.Name)
		}
		if seen[h.Name] {
			return fmt.Errorf("hosts: duplicate name %q", h.Name)
		}
		seen[h.Name] = true
		u, err := url.Parse(h.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("hosts[%s].url must be https://<host>:8006, got %q", h.Name, h.URL)
		}
		h.URL = strings.TrimRight(h.URL, "/")
		if !strings.Contains(h.TokenID, "@") || !strings.Contains(h.TokenID, "!") {
			return fmt.Errorf("hosts[%s].token_id must look like user@realm!tokenname, got %q", h.Name, h.TokenID)
		}
		sec, err := c.secret("hosts["+h.Name+"] token secret", h.TokenSecretEnv, h.TokenSecretFile, getenv)
		if err != nil {
			return err
		}
		h.TokenSecret = sec
		if h.InsecureSkipVerify {
			c.Warnings = append(c.Warnings, fmt.Sprintf("hosts[%s]: insecure_skip_verify is on; TLS certificates are NOT checked", h.Name))
			if h.CAFile != "" {
				return fmt.Errorf("hosts[%s]: set either ca_file or insecure_skip_verify, not both", h.Name)
			}
		}
		for _, id := range h.ProtectedVMIDs {
			if id < 100 {
				return fmt.Errorf("hosts[%s].protected_vmids: %d is not a valid VMID", h.Name, id)
			}
		}
	}

	if c.SSH.User == "" {
		c.SSH.User = DefaultSSHUser
	}
	if !userNameRe.MatchString(c.SSH.User) {
		return fmt.Errorf("ssh.user %q is not a valid user name", c.SSH.User)
	}
	if err := checkUnitPattern("ssh.unit_pattern", c.SSH.UnitPattern); err != nil {
		return err
	}
	if c.SSH.TimeoutSec <= 0 {
		c.SSH.TimeoutSec = DefaultSSHTimeout
	}
	if c.SSH.KeyFile != "" {
		if c.SSH.KnownHostsFile == "" {
			return errors.New("ssh.known_hosts_file is required with ssh.key_file (host keys are always verified)")
		}
		c.checkPerm(c.SSH.KeyFile, "ssh.key_file")
	}
	for i := range c.Hosts {
		h := &c.Hosts[i]
		vm, err := c.Create.merged(h.Create, c.SSH.KeyFile, c.SSH.User)
		if err != nil {
			return fmt.Errorf("hosts[%s].create: %w", h.Name, err)
		}
		if vm.HostCPU() {
			c.Warnings = append(c.Warnings, fmt.Sprintf("hosts[%s].create: cpu_type %q is allowed by allow_host_cpu; VMs created this way cannot live-migrate to hosts with a different CPU", h.Name, vm.CPUType))
		}
		if slices.Contains(h.ProtectedVMIDs, vm.TemplateVMID) {
			return fmt.Errorf("hosts[%s]: template_vmid %d must not also be a protected VMID", h.Name, vm.TemplateVMID)
		}
		h.VM = vm
	}
	tseen := map[string]bool{}
	for i, t := range c.SSH.Targets {
		if !nameRe.MatchString(t.Name) {
			return fmt.Errorf("ssh.targets[%d].name %q: use letters, digits, '.', '_' or '-'", i, t.Name)
		}
		if tseen[t.Name] {
			return fmt.Errorf("ssh.targets: duplicate name %q", t.Name)
		}
		tseen[t.Name] = true
		if t.Address == "" {
			return fmt.Errorf("ssh.targets[%s].address is required", t.Name)
		}
		if t.User != "" && !userNameRe.MatchString(t.User) {
			return fmt.Errorf("ssh.targets[%s].user %q is not a valid user name", t.Name, t.User)
		}
		if err := checkUnitPattern("ssh.targets["+t.Name+"].unit_pattern", t.UnitPattern); err != nil {
			return err
		}
		if t.Host != "" {
			if _, ok := c.HostByName(t.Host); !ok {
				return fmt.Errorf("ssh.targets[%s].host %q is not in hosts", t.Name, t.Host)
			}
		}
	}
	rseen := map[string]bool{}
	for i := range c.MCPRelays {
		r := &c.MCPRelays[i]
		if !nameRe.MatchString(r.Name) {
			return fmt.Errorf("mcp_relays[%d].name %q: use letters, digits, '.', '_' or '-'", i, r.Name)
		}
		if rseen[r.Name] {
			return fmt.Errorf("mcp_relays: duplicate name %q", r.Name)
		}
		rseen[r.Name] = true
		if r.SSHTarget == "" {
			return fmt.Errorf("mcp_relays[%s].ssh_target is required", r.Name)
		}
		if _, ok := c.Target(r.SSHTarget); !ok {
			return fmt.Errorf("mcp_relays[%s].ssh_target %q is not in ssh.targets", r.Name, r.SSHTarget)
		}
		if !c.SSHEnabled() {
			return fmt.Errorf("mcp_relays[%s]: ssh.key_file is required", r.Name)
		}
		if err := validateUpstreamAddress(r.UpstreamAddress); err != nil {
			return fmt.Errorf("mcp_relays[%s].upstream_address: %w", r.Name, err)
		}
		if r.UpstreamPath == "" {
			r.UpstreamPath = MCPPath
		}
		if err := validateUpstreamPath(r.UpstreamPath); err != nil {
			return fmt.Errorf("mcp_relays[%s].upstream_path: %w", r.Name, err)
		}
		for _, p := range r.ToolAllowlist {
			if err := checkToolPattern(p); err != nil {
				return fmt.Errorf("mcp_relays[%s].tool_allowlist: %w", r.Name, err)
			}
		}
		tok, err := c.secret("mcp_relays["+r.Name+"] upstream token", r.UpstreamTokenEnv, r.UpstreamTokenFile, getenv)
		if err != nil {
			return err
		}
		if strings.ContainsAny(tok, "\r\n") {
			return fmt.Errorf("mcp_relays[%s] upstream token contains a line break", r.Name)
		}
		r.UpstreamToken = tok
	}
	return nil
}

func validateUpstreamAddress(addr string) error {
	if addr == "" {
		return errors.New("is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be host:port, got %q", addr)
	}
	host = strings.Trim(host, "[]")
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("must point at the SSH target's loopback (127.0.0.1, ::1 or localhost), got %q", addr)
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port in %q", addr)
	}
	return nil
}

func validateUpstreamPath(p string) error {
	u, err := url.ParseRequestURI(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("must be a path like /mcp, got %q", p)
	}
	return nil
}

func checkToolPattern(p string) error {
	if p == "" {
		return errors.New("patterns must not be empty")
	}
	if strings.Count(p, "*") > 1 || (strings.Contains(p, "*") && !strings.HasSuffix(p, "*")) {
		return fmt.Errorf("pattern %q: only a trailing * wildcard is supported", p)
	}
	return nil
}

// secret reads a credential from env (preferred) or file. Exactly one source
// must yield a value.
func (c *Config) secret(what, env, file string, getenv func(string) string) (string, error) {
	if env != "" {
		if v := strings.TrimSpace(getenv(env)); v != "" {
			return v, nil
		}
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("%s: %w", what, err)
		}
		c.checkPerm(file, what+" file")
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s: file %s is empty", what, file)
	}
	if env != "" {
		return "", fmt.Errorf("%s: environment variable %s is not set", what, env)
	}
	return "", fmt.Errorf("%s: set an *_env or *_file source", what)
}

// checkPerm warns when a secret file is readable by group or others. Windows
// permissions do not map to mode bits, so it is skipped there.
func (c *Config) checkPerm(path, what string) {
	if runtime.GOOS == "windows" {
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	if st.Mode().Perm()&0o077 != 0 {
		c.Warnings = append(c.Warnings, fmt.Sprintf("%s %s is accessible by group/others (mode %v); chmod 600 it", what, path, st.Mode().Perm()))
	}
}
