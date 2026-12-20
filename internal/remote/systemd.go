package remote

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Unit commands run systemctl/journalctl for one systemd unit through sudo
// without a password. Which units may be controlled is not pve-agent's
// decision: the operator sets ssh.unit_pattern in the config (and matching
// sudoers rules on the guest, which are the enforcing layer). With no
// pattern configured the unit tools refuse everything. Unit names are
// validated so they cannot smuggle in more units or options.

const (
	systemctl  = "/usr/bin/systemctl"
	journalctl = "/usr/bin/journalctl"

	DefaultLines = 50
	MaxLines     = 2000
)

// unitNameRe is the always-on sanity check: a plain unit name that cannot
// be read as an option or carry extra arguments. The configured pattern
// narrows it further.
var unitNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_@.-]{0,127}$`)

// Units builds unit commands restricted by Pattern (full match). A nil
// Pattern refuses every unit.
type Units struct {
	Pattern *regexp.Regexp
}

// NewUnits compiles a config unit_pattern. "" yields Units that refuse
// every unit.
func NewUnits(pattern string) Units {
	if pattern == "" {
		return Units{}
	}
	re, err := regexp.Compile("^(?:" + pattern + ")$")
	if err != nil {
		return Units{}
	}
	return Units{Pattern: re}
}

// Name validates a unit name ("app", "app.service") and returns it without
// the .service suffix.
func (u Units) Name(unit string) (string, error) {
	s := strings.TrimSuffix(strings.TrimSpace(unit), ".service")
	if !unitNameRe.MatchString(s) || strings.Contains(s, "..") {
		return "", fmt.Errorf("invalid unit name %q", unit)
	}
	if u.Pattern == nil {
		return "", fmt.Errorf("unit tools are disabled: set ssh.unit_pattern in the pve-agent config to allow units")
	}
	if !u.Pattern.MatchString(s) {
		return "", fmt.Errorf("unit %q does not match the configured ssh.unit_pattern", unit)
	}
	return s, nil
}

// UnitAction is a systemctl verb the tools may use.
type UnitAction string

const (
	UnitStatus  UnitAction = "status"
	UnitStart   UnitAction = "start"
	UnitStop    UnitAction = "stop"
	UnitRestart UnitAction = "restart"
)

// SystemctlArgv returns the argv (starting with sudo) for action on unit.
func (u Units) SystemctlArgv(action UnitAction, unit string, lines int) ([]string, error) {
	name, err := u.Name(unit)
	if err != nil {
		return nil, err
	}
	switch action {
	case UnitStatus:
		return []string{"sudo", "-n", systemctl, "status", name, "--no-pager", "--lines=" + strconv.Itoa(clampLines(lines))}, nil
	case UnitStart, UnitStop, UnitRestart:
		return []string{"sudo", "-n", systemctl, string(action), name}, nil
	}
	return nil, fmt.Errorf("unknown unit action %q", action)
}

// SystemctlCommand builds the remote command line for action on unit.
func (u Units) SystemctlCommand(action UnitAction, unit string, lines int) (string, error) {
	argv, err := u.SystemctlArgv(action, unit, lines)
	if err != nil {
		return "", err
	}
	return Join(argv...), nil
}

// sinceRe admits only plain time forms, so --since cannot carry further
// journalctl options (such as --vacuum-time).
var sinceRe = regexp.MustCompile(`^(today|yesterday|-[0-9]{1,4}(s|min|h|d)|[0-9]{4}-[0-9]{2}-[0-9]{2}( [0-9]{2}:[0-9]{2}(:[0-9]{2})?)?)$`)

// JournalArgv returns the argv (starting with sudo) to read the unit's log.
func (u Units) JournalArgv(unit string, lines int, since string) ([]string, error) {
	name, err := u.Name(unit)
	if err != nil {
		return nil, err
	}
	argv := []string{"sudo", "-n", journalctl, "-u", name, "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(clampLines(lines))}
	if since != "" {
		if !sinceRe.MatchString(since) {
			return nil, fmt.Errorf("invalid since %q: use today, yesterday, a relative time like -30min, -2h, -1d, or \"2026-01-02\", \"2026-01-02 03:04\", \"2026-01-02 03:04:05\"", since)
		}
		argv = append(argv, "--since="+since)
	}
	return argv, nil
}

// JournalCommand builds a journalctl command line for the unit's log.
func (u Units) JournalCommand(unit string, lines int, since string) (string, error) {
	argv, err := u.JournalArgv(unit, lines, since)
	if err != nil {
		return "", err
	}
	return Join(argv...), nil
}

func clampLines(n int) int {
	if n <= 0 {
		return DefaultLines
	}
	return min(n, MaxLines)
}
