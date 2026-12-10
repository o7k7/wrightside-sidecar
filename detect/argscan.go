package detect

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// The built-in checks below are plain substring and byte searches, not
// regular expressions. Go's regexp engine reads roughly ten to fifty
// megabytes a second when a pattern can start anywhere, so a tool call
// with a few hundred kilobytes of arguments (a file being written, a
// document being sent) used up the whole detection budget on its own and
// went through unchecked. These read a megabyte in about a millisecond.

// shellMetaChars are the characters the shell gives a meaning to. In a
// tool that runs commands they mark chaining, piping, substitution or
// redirection: more than the single plain command a restricted agent
// should be issuing.
const shellMetaChars = ";&|`$(){}<>"

// findShellMeta returns where the first shell metacharacter is, or -1.
func findShellMeta(s string) int {
	return strings.IndexAny(s, shellMetaChars)
}

// injectedPrograms are the programs findInjectedCommand looks for after a
// shell operator. Programs whose names are also everyday words (find,
// echo, kill, env, ...) are left out: they would match ordinary sentences.
var injectedPrograms = map[string]bool{}

func init() {
	for _, p := range strings.Fields("rm curl wget nc ncat netcat bash sh zsh python python3 perl ruby php " +
		"chmod chown cat ls id eval sudo dd mkfs pkill scp ssh telnet base64 openssl tar " +
		"powershell certutil whoami uname printenv xargs tee awk sed grep") {
		injectedPrograms[p] = true
	}
}

// findInjectedCommand is the narrow form of the shell check, used for
// every tool that doesn't run commands. There the metacharacters are
// ordinary (SQL, code, JSON, URLs, prose), so it looks for what an
// argument looks like when it is trying to get a command executed by a
// tool that was never meant to run one: an operator that starts a new
// command (; | & ` or $( ), then optionally sudo, then a well-known
// program, then a space, another operator or the end. A /dev/tcp/
// redirect counts too. It returns the span of the match.
func findInjectedCommand(s string) (start, end int, ok bool) {
	for from := 0; from < len(s); {
		i := strings.IndexAny(s[from:], ";|&`$")
		if i < 0 {
			break
		}
		at := from + i
		from = at + 1

		j := at + 1
		if s[at] == '$' {
			if j >= len(s) || s[j] != '(' {
				continue
			}
			j++
		}
		j = skipSpace(s, j)
		if strings.HasPrefix(s[j:], "sudo") && j+4 < len(s) && isSpace(s[j+4]) {
			j = skipSpace(s, j+4)
		}
		k := j
		for k < len(s) && (s[k] >= 'a' && s[k] <= 'z' || s[k] >= '0' && s[k] <= '9') {
			k++
		}
		if !injectedPrograms[s[j:k]] {
			continue
		}
		if k == len(s) || isSpace(s[k]) || strings.IndexByte(";|&)`", s[k]) >= 0 {
			return at, k, true
		}
	}
	if i := strings.Index(s, "/dev/tcp/"); i >= 0 {
		return i, i + len("/dev/tcp/"), true
	}
	return 0, 0, false
}

func isSpace(c byte) bool {
	return c == ' ' || c >= '\t' && c <= '\r'
}

func skipSpace(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}

// traversalMarks are what the path-traversal check looks for.
var traversalMarks = []string{"../", "/etc/passwd", "/etc/shadow"}

// findTraversal returns the span of the first traversal mark in s.
func findTraversal(s string) (start, end int, ok bool) {
	start = -1
	for _, m := range traversalMarks {
		if i := strings.Index(s, m); i >= 0 && (start < 0 || i < start) {
			start, end = i, i+len(m)
		}
	}
	return start, end, start >= 0
}

// urlRe starts with a fixed prefix, which the regexp engine searches for
// directly, so it is fast as it is.
var urlRe = regexp.MustCompile(`https?://[^\s"']+`)

// detailContext is how much text around a match a finding quotes. The
// value it sits in can be megabytes long; the finding needs enough to
// recognise what matched, and nothing downstream should have to carry,
// redact or store the rest.
const detailContext = 80

// snippet returns s[start:end] with up to detailContext bytes either
// side, cut at character boundaries and marked where it was cut.
func snippet(s string, start, end int) string {
	a, b := max(start-detailContext, 0), min(end+detailContext, len(s))
	for a > 0 && !utf8.RuneStart(s[a]) {
		a--
	}
	for b < len(s) && !utf8.RuneStart(s[b]) {
		b++
	}
	out := s[a:b]
	if a > 0 {
		out = "…" + out
	}
	if b < len(s) {
		out += "…"
	}
	return out
}

// ArgPattern is a user-defined regex applied to every string leaf in a tool
// call's arguments. Type and Severity label the Finding it produces.
type ArgPattern struct {
	Re       *regexp.Regexp
	Type     string
	Severity Severity
}

// parseArgPatterns parses CUSTOM_ARG_PATTERNS — semicolon-separated entries
// of the form "type:severity:regex". The regex is everything after the second
// colon so colons inside the pattern are legal.
func parseArgPatterns(raw string) []ArgPattern {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []ArgPattern
	for entry := range strings.SplitSeq(raw, ";") {
		entry = strings.TrimSpace(entry)
		typePart, rest, ok := strings.Cut(entry, ":")
		if !ok || typePart == "" {
			continue
		}
		sevStr, pattern, ok := strings.Cut(rest, ":")
		if !ok || pattern == "" {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		out = append(out, ArgPattern{Re: re, Type: typePart, Severity: parseSeverity(sevStr)})
	}
	return out
}

func parseSeverity(s string) Severity {
	switch strings.ToLower(s) {
	case "low":
		return SeverityLow
	case "high":
		return SeverityHigh
	case "critical":
		return SeverityCritical
	default:
		return SeverityMedium
	}
}

// scanArgs walks a tool call's arguments looking for shell metacharacters,
// path traversal, and suspicious URLs. It's pure string/regex matching, so
// it stays well within the synchronous detection budget.
//
// A call yields at most one finding of each type, however many of its
// argument values match: the finding is about the call.
func scanArgs(tc transport.ToolCall, policy Policy) []Finding {
	var value any
	if len(tc.Arguments) == 0 {
		return nil
	}
	if err := json.Unmarshal(tc.Arguments, &value); err != nil {
		// Not valid JSON (a raw control character, a truncated stream):
		// agents' lenient parsers may still run it, so scan its raw text
		// rather than skip it.
		value = string(tc.Arguments)
	}

	commandTool := policy.RunsCommands(tc.Name)

	var findings []Finding
	seen := make(map[string]bool)
	// Every finding here carries a raw snippet of whatever the tool call's
	// arguments contained — arbitrary, attacker- or tool-controlled text
	// that can embed real PII or secrets. Redact before it ever becomes
	// part of a Finding, so nothing downstream (logs, telemetry, storage)
	// has to remember to.
	add := func(typ string, sev Severity, detail string) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		findings = append(findings, Finding{
			Type: typ, Severity: sev,
			Tool: tc.Name, SessionID: tc.SessionID, Detail: RedactDetail(detail),
		})
	}

	walkStrings(value, func(s string) {
		if !seen["shell_metacharacters"] {
			if commandTool {
				if i := findShellMeta(s); i >= 0 {
					add("shell_metacharacters", SeverityMedium, snippet(s, i, i+1))
				}
			} else if a, b, ok := findInjectedCommand(s); ok {
				add("shell_metacharacters", SeverityMedium, snippet(s, a, b))
			}
		}
		if !seen["path_traversal"] {
			if a, b, ok := findTraversal(s); ok {
				add("path_traversal", SeverityHigh, snippet(s, a, b))
			}
		}
		// Every URL in the value is checked, not only the first: an allowed
		// URL placed ahead of another one must not vouch for it.
		if !seen["suspicious_url"] {
			for _, u := range urlRe.FindAllString(s, -1) {
				if policy.IsURLSuspicious(u) {
					add("suspicious_url", SeverityMedium, snippet(u, 0, min(len(u), 2*detailContext)))
					break
				}
			}
		}
		// Custom patterns are the user's own regular expressions and cost
		// what they cost; see the note at the top of this file.
		for _, p := range policy.ArgPatterns {
			if seen[p.Type] {
				continue
			}
			if loc := p.Re.FindStringIndex(s); loc != nil {
				add(p.Type, p.Severity, snippet(s, loc[0], loc[1]))
			}
		}
	})
	return findings
}

// walkStrings recursively visits every string leaf in a decoded JSON
// value. Object keys are visited in sorted order, so which matching value
// a finding quotes doesn't change from one run to the next.
func walkStrings(v any, visit func(string)) {
	switch t := v.(type) {
	case string:
		visit(t)
	case []any:
		for _, e := range t {
			walkStrings(e, visit)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkStrings(t[k], visit)
		}
	}
}
