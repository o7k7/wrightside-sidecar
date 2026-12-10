package detect

import (
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Policy declares what an agent is authorized to do. An empty/unset field
// means "no restriction configured" — we default permissive (log-only)
// rather than blocking everything before a customer has declared a policy.
//
// TokenBudget, LoopThreshold, and MaxFanout do ship with non-zero defaults
// (see LoadPolicy) since cost-runaway detection is meant to work out of the
// box without a customer declaring policy first — unlike the allowlists,
// false positives here are rare even with generic defaults.
type Policy struct {
	AllowedTools   map[string]struct{}
	AllowedDomains map[string]struct{}
	TokenBudget    int
	LoopThreshold  int
	MaxFanout      int
	// RoleGrants maps an agent role (declared via the
	// X-WrightSide-Agent-Role header) to the tools it's provisioned to
	// use. A role absent from this map is unrestricted.
	RoleGrants map[string]map[string]struct{}
	// FailClosedTypes are finding Types that block the request outright
	// once detected, instead of only being logged/reported. Empty means
	// fully fail-open — per Phase 0, fail-closed is an explicit, opt-in
	// choice per detection type, never a default.
	FailClosedTypes map[string]struct{}
	// StripInjection neutralizes tool-result content matching an indirect
	// prompt injection signature before forwarding, rather than only
	// flagging it after the model has already seen it.
	StripInjection bool
	// QuarantinedTools is an automatically-maintained denylist, populated
	// by the control plane's correlation pass (see
	// internal/controlplane/correlation.go) once a tool has repeatedly
	// triggered a confirmed-bad behavioral finding — privilege escalation,
	// chained exfiltration, suspicious chaining — the kind of thing a
	// customer can't reasonably pre-declare in AllowedTools because it's
	// behavioral, not name-based. Always blocks, independent of
	// AllowedTools/RoleGrants/FailClosedTypes. A human can still edit this
	// list via the policy editor to clear a false positive.
	QuarantinedTools map[string]struct{}
	// ArgPatterns are user-defined regexes applied to every string leaf in
	// a tool call's arguments. Populated from CUSTOM_ARG_PATTERNS env var
	// (see LoadPolicy); also settable directly by the control plane.
	ArgPatterns []ArgPattern
	// ShellTools names the tools that run commands. The broad
	// shell_metacharacters check applies to those tools only; every other
	// tool gets the narrow command-injection form (see argscan.go). Empty
	// means "go by the tool's name" (see RunsCommands).
	ShellTools map[string]struct{}
}

// RunsCommands reports whether a tool executes shell commands: by the
// declared ShellTools list when there is one, otherwise by its name.
func (p Policy) RunsCommands(tool string) bool {
	if len(p.ShellTools) > 0 {
		_, ok := p.ShellTools[tool]
		return ok
	}
	return looksLikeCommandTool(tool)
}

// commandWords are name parts that mark a tool as running commands
// ("bash", "run_terminal_cmd", "local_shell", "executeCommand").
var commandWords = map[string]bool{
	"shell": true, "bash": true, "sh": true, "zsh": true, "powershell": true, "pwsh": true,
	"terminal": true, "cmd": true, "command": true, "subprocess": true,
}

// commandNames are whole names that do. They are not matched as parts:
// "execute_sql" and "run_query" are not shells.
var commandNames = map[string]bool{"exec": true, "execute": true, "run": true, "system": true}

func looksLikeCommandTool(name string) bool {
	if commandNames[strings.ToLower(name)] {
		return true
	}
	for _, w := range nameWords(name) {
		if commandWords[w] {
			return true
		}
	}
	return false
}

// nameWords splits a tool name into lower-case words at anything that is
// not a letter or digit and at camelCase boundaries.
func nameWords(name string) []string {
	var words []string
	start := 0
	flush := func(end int) {
		if end > start {
			words = append(words, strings.ToLower(name[start:end]))
		}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		switch {
		case !alnum:
			flush(i)
			start = i + 1
		case i > start && c >= 'A' && c <= 'Z' && name[i-1] >= 'a' && name[i-1] <= 'z':
			flush(i)
			start = i
		}
	}
	flush(len(name))
	return words
}

// DefaultPolicy returns the same thresholds LoadPolicy falls back to when
// an env var is unset. Used as the base when something needs to construct
// a Policy from scratch rather than edit an existing one — e.g. the
// control plane auto-quarantining a tool for a tenant with no policy
// saved yet — so it doesn't accidentally disable budget/loop/fanout
// checks by writing zeros where "unset" was intended.
func DefaultPolicy() Policy {
	return Policy{
		TokenBudget:   defaultTokenBudget,
		LoopThreshold: defaultLoopThreshold,
		MaxFanout:     defaultMaxFanout,
	}
}

// IsAuthorized reports whether a tool name is on the allowlist. With no
// allowlist configured, every tool is authorized (nothing to flag yet).
func (p Policy) IsAuthorized(tool string) bool {
	if len(p.AllowedTools) == 0 {
		return true
	}
	_, ok := p.AllowedTools[tool]
	return ok
}

// IsURLSuspicious flags URLs whose host isn't on an explicit allowlist. If
// no domain allowlist is configured, it falls back to flagging raw-IP
// hosts only — a low-noise heuristic until a customer declares domains.
func (p Policy) IsURLSuspicious(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()

	if len(p.AllowedDomains) > 0 {
		_, ok := p.AllowedDomains[host]
		return !ok
	}
	return isRawIP(host)
}

// isRawIP reports whether host is an IP address rather than a name, in any
// of the spellings an HTTP client accepts: dotted IPv4, IPv6, and the
// forms where the address (or its last part) is written as one number, in
// decimal or hex ("2130706433", "0x7f.1" — both 127.0.0.1 to a client).
// Those all have only numeric labels, which no registered domain name has.
func isRawIP(host string) bool {
	if host == "" {
		return false
	}
	if strings.Contains(host, ":") {
		_, err := netip.ParseAddr(host)
		return err == nil
	}
	labels := strings.Split(host, ".")
	if len(labels) > 4 {
		return false
	}
	// A short all-decimal form like "1.2.3" is left alone: it reads as a
	// version number far more often than as an address. A single number,
	// the full four parts, or any hex part is unambiguous.
	hex := false
	for _, l := range labels {
		digits := l
		if len(l) > 2 && (l[:2] == "0x" || l[:2] == "0X") {
			digits = l[2:]
			hex = true
			if strings.Trim(digits, "0123456789abcdefABCDEF") != "" {
				return false
			}
			continue
		}
		if digits == "" || strings.Trim(digits, "0123456789") != "" {
			return false
		}
	}
	return hex || len(labels) == 1 || len(labels) == 4
}

// Defaults for the cost/loop thresholds when the corresponding env var is
// unset or invalid — chosen to be generous enough to avoid false positives
// on legitimate agent workloads while still catching genuine runaways.
const (
	defaultTokenBudget   = 100_000
	defaultLoopThreshold = 4
	defaultMaxFanout     = 10
)

// LoadPolicy reads policy from the environment. TOOL_ALLOWLIST and
// ALLOWED_DOMAINS are comma-separated lists; either may be omitted.
// TOKEN_BUDGET, LOOP_THRESHOLD, and MAX_FANOUT override the cost/loop
// detection defaults; set to "0" to disable a given check. AGENT_ROLE_GRANTS
// declares per-role tool grants as "role:tool,tool;role:tool" (e.g.
// "supervisor:read_file,http_post;worker:read_file"). FAIL_CLOSED_TYPES is
// a comma-separated list of finding Types to block on instead of just log
// (e.g. "token_budget_exceeded,recursive_loop"). STRIP_INJECTION enables
// neutralizing detected indirect-prompt-injection content in place.
// CUSTOM_ARG_PATTERNS is a semicolon-separated list of "type:severity:regex"
// entries applied to every string in a tool call's arguments (e.g.
// "ssn_leak:high:\d{3}-\d{2}-\d{4};api_key:critical:sk-[a-zA-Z0-9]{20,}").
// SHELL_TOOLS is a comma-separated list of the tools that run commands;
// leave it empty to go by tool names (see Policy.RunsCommands).
func LoadPolicy() Policy {
	return Policy{
		AllowedTools:    toSet(os.Getenv("TOOL_ALLOWLIST")),
		AllowedDomains:  toSet(os.Getenv("ALLOWED_DOMAINS")),
		TokenBudget:     intEnv("TOKEN_BUDGET", defaultTokenBudget),
		LoopThreshold:   intEnv("LOOP_THRESHOLD", defaultLoopThreshold),
		MaxFanout:       intEnv("MAX_FANOUT", defaultMaxFanout),
		RoleGrants:      toRoleGrants(os.Getenv("AGENT_ROLE_GRANTS")),
		FailClosedTypes: toSet(os.Getenv("FAIL_CLOSED_TYPES")),
		StripInjection:  boolEnv("STRIP_INJECTION", false),
		ArgPatterns:     parseArgPatterns(os.Getenv("CUSTOM_ARG_PATTERNS")),
		ShellTools:      toSet(os.Getenv("SHELL_TOOLS")),
	}
}

func boolEnv(name string, fallback bool) bool {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return v
}

func toRoleGrants(raw string) map[string]map[string]struct{} {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	grants := make(map[string]map[string]struct{})
	for entry := range strings.SplitSeq(raw, ";") {
		role, tools, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if !ok || role == "" {
			continue
		}
		grants[role] = toSet(tools)
	}
	return grants
}

func intEnv(name string, fallback int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

func toSet(csv string) map[string]struct{} {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	set := make(map[string]struct{})
	for v := range strings.SplitSeq(csv, ",") {
		v = strings.TrimSpace(v)
		if v != "" {
			set[v] = struct{}{}
		}
	}
	return set
}
