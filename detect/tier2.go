package detect

import "github.com/o7k7/wrightside-sidecar/transport"

// CheckContext carries the per-request identifiers and resolved policy a
// Tier2Detector needs, so it never has to re-derive them from the raw
// request itself.
type CheckContext struct {
	SessionID       string
	ParentSessionID string
	Role            string
	Policy          Policy
	Provider        transport.Provider
	Body            []byte
}

// Tier2Detector is the seam between tier1 (this package, open-source) and
// behavioral detection — indirect prompt injection, privilege escalation,
// chained data-exfiltration, suspicious tool chaining. Those checks are
// deliberately kept out of this package (see structure.md) and reached only
// through this interface. A nil Tier2Detector disables all of it; the
// sidecar then runs tier1-only.
//
// Detect already extracts results/calls from the request body once;
// they're passed in here so a Tier2Detector implementation never has to
// re-parse it. The returned rewrittenBody mirrors ProxyDetector.Detect's
// own rewrite return — non-nil only when ctx.Policy.StripInjection caused a
// tool result to be neutralized in place.
type Tier2Detector interface {
	CheckRequest(ctx CheckContext, results []transport.ToolResult, calls []transport.ToolCall) (findings []Finding, rewrittenBody []byte)
}
