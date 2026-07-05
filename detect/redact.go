package detect

import (
	"regexp"
	"strings"
)

// These mirror the PII-shaped patterns detectpro's TaintTracker matches
// against tool-result content, but are defined separately here since
// RedactDetail is tier1 (used by argscan.go) and must not depend on the
// proprietary tier2 package.
var (
	emailPattern  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ssnPattern    = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	cardPattern   = regexp.MustCompile(`\b\d{13,16}\b`)
	apiKeyPattern = regexp.MustCompile(`\b(sk|pk)_(live|test)_[A-Za-z0-9]{10,}\b`)
)

// RedactDetail masks PII-shaped fragments in a Finding's Detail before it
// exists anywhere outside the detection layer. Call this at the point a
// Finding is constructed (see argscan.go) rather than later when logging
// or shipping it — the goal is for unredacted attacker- or tool-controlled
// content to never be held in a Finding, a log line, a telemetry event, or
// a Postgres row in the first place, not to scrub it after the fact at
// each of those destinations separately. Exported so a Tier2Detector
// implementation (proprietary, outside this package) can reuse the same
// masking instead of duplicating it.
func RedactDetail(s string) string {
	s = emailPattern.ReplaceAllStringFunc(s, maskEmail)
	s = ssnPattern.ReplaceAllStringFunc(s, maskDigits)
	s = cardPattern.ReplaceAllStringFunc(s, maskDigits)
	s = apiKeyPattern.ReplaceAllStringFunc(s, maskSecret)
	return s
}

// maskEmail keeps the first couple characters of the local part and the
// whole domain — enough to triage which account without exposing it.
func maskEmail(m string) string {
	at := strings.IndexByte(m, '@')
	if at < 0 {
		return maskSecret(m)
	}
	head := m[:at]
	if len(head) > 2 {
		head = head[:2]
	}
	return head + "***" + m[at:]
}

// maskDigits keeps the first two digits (e.g. a card's network prefix)
// and stars the rest.
func maskDigits(m string) string {
	if len(m) <= 2 {
		return strings.Repeat("*", len(m))
	}
	return m[:2] + strings.Repeat("*", len(m)-2)
}

// maskSecret keeps a short prefix so a log reader can still tell which
// configured key/token triggered a finding without exposing the rest.
func maskSecret(m string) string {
	if len(m) <= 4 {
		return strings.Repeat("*", len(m))
	}
	return m[:4] + strings.Repeat("*", len(m)-4)
}
