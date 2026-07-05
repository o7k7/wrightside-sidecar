package detect

import "github.com/o7k7/wrightside-sidecar/transport"

// Detector runs tier1 tool/function-call abuse checks: allowlist
// enforcement and argument anomaly scanning. Tool-chaining pattern
// detection moved to the Tier2Detector plugin (see tier2.go) — it's
// behavioral, not name/policy-based, and stays proprietary.
type Detector struct{}

func NewDetector() *Detector {
	return &Detector{}
}

// CheckToolAbuse evaluates a single normalized tool call against policy:
// allowlist enforcement and argument anomaly scanning. Currently identical
// to CheckToolAbuseStateless; kept as a separate name since the two served
// different stateful/stateless roles before chain tracking moved out, and
// callers (proxydetector.go) still distinguish "checked from Detect" vs
// "checked from Inspect" by which one they call.
func (d *Detector) CheckToolAbuse(tc transport.ToolCall, policy Policy) []Finding {
	return d.CheckToolAbuseStateless(tc, policy)
}

// CheckToolAbuseStateless runs the allowlist and argument-scanning checks —
// pure functions of (tc, policy), safe to call more than once for the same
// logical tool call without corrupting anything. Used by both Detect and
// the proxy's response-side detector (ProxyDetector.Inspect), which checks
// a tool call before the agent has executed it; that same call gets
// checked again later via Detect once the agent echoes it back as history.
func (d *Detector) CheckToolAbuseStateless(tc transport.ToolCall, policy Policy) []Finding {
	var findings []Finding

	if !policy.IsAuthorized(tc.Name) {
		findings = append(findings, Finding{
			Type:      "unauthorized_tool",
			Severity:  SeverityHigh,
			Tool:      tc.Name,
			SessionID: tc.SessionID,
		})
	}

	findings = append(findings, scanArgs(tc, policy)...)
	return findings
}
