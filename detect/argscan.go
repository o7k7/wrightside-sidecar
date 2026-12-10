package detect

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/o7k7/wrightside-sidecar/transport"
)

var (
	shellMetaRe     = regexp.MustCompile("[;&|`$(){}<>]")
	pathTraversalRe = regexp.MustCompile(`\.\./|/etc/passwd|/etc/shadow`)
	urlRe           = regexp.MustCompile(`https?://[^\s"']+`)
)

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

	var findings []Finding
	walkStrings(value, func(s string) {
		// Every finding here carries a raw snippet of
		// whatever the tool call's arguments contained — arbitrary,
		// attacker- or tool-controlled text that can embed real PII or
		// secrets. Redact before it ever becomes part of a Finding, so
		// nothing downstream (logs, telemetry, storage) has to remember to.
		if shellMetaRe.MatchString(s) {
			findings = append(findings, Finding{
				Type: "shell_metacharacters", Severity: SeverityMedium,
				Tool: tc.Name, SessionID: tc.SessionID, Detail: RedactDetail(s),
			})
		}
		if pathTraversalRe.MatchString(s) {
			findings = append(findings, Finding{
				Type: "path_traversal", Severity: SeverityHigh,
				Tool: tc.Name, SessionID: tc.SessionID, Detail: RedactDetail(s),
			})
		}
		// Every URL in the value is checked, not only the first: an allowed
		// URL placed ahead of another one must not vouch for it.
		for _, u := range urlRe.FindAllString(s, -1) {
			if policy.IsURLSuspicious(u) {
				findings = append(findings, Finding{
					Type: "suspicious_url", Severity: SeverityMedium,
					Tool: tc.Name, SessionID: tc.SessionID, Detail: RedactDetail(u),
				})
			}
		}
		for _, p := range policy.ArgPatterns {
			if p.Re.MatchString(s) {
				findings = append(findings, Finding{
					Type: p.Type, Severity: p.Severity,
					Tool: tc.Name, SessionID: tc.SessionID, Detail: RedactDetail(s),
				})
			}
		}
	})
	return findings
}

// walkStrings recursively visits every string leaf in a decoded JSON value.
func walkStrings(v any, visit func(string)) {
	switch t := v.(type) {
	case string:
		visit(t)
	case []any:
		for _, e := range t {
			walkStrings(e, visit)
		}
	case map[string]any:
		for _, e := range t {
			walkStrings(e, visit)
		}
	}
}
