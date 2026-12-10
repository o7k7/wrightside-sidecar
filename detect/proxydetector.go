package detect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"github.com/o7k7/wrightside-sidecar/proxy"
	"github.com/o7k7/wrightside-sidecar/transport"
)

// ProxyDetector adapts Detector to the sidecar proxy's Detector interface
// (satisfied structurally — see internal/proxy.Detector). It extracts tool
// calls and results from the request body and runs tier1 tool-abuse, loop,
// and fan-out checks against Policy directly, plus whatever tier2 (nil-safe
// — see tier2.go) adds on top. Token-budget checks live on CostSink
// instead, since they depend on response usage data rather than the
// request.
type ProxyDetector struct {
	detector *Detector
	cost     *CostTracker
	tier2    Tier2Detector
	memo     *CallMemo
	policy   *PolicyStore
	provider transport.Provider
	reporter Reporter
}

// tier2 may be nil, in which case the sidecar runs tier1 checks only —
// this is how the open-source build operates; a proprietary build supplies
// the real implementation here instead.
func NewProxyDetector(policy *PolicyStore, provider transport.Provider, cost *CostTracker, reporter Reporter, tier2 Tier2Detector) *ProxyDetector {
	if reporter == nil {
		reporter = noopReporter{}
	}
	return &ProxyDetector{
		detector: NewDetector(),
		cost:     cost,
		tier2:    tier2,
		memo:     NewCallMemo(),
		policy:   policy,
		provider: provider,
		reporter: reporter,
	}
}

func (p *ProxyDetector) Detect(ctx context.Context, req *http.Request, body []byte) (bool, []byte, error) {
	policy := p.policy.Get()
	sessionID := sessionIDFromRequest(req)
	parent := parentSessionIDFromRequest(req)
	role, _ := req.Context().Value(proxy.CtxRole).(string)
	if role == "" {
		role = req.Header.Get("X-WrightSide-Agent-Role")
	}

	var findings []Finding

	// CheckTokenUsage only learns a session's usage once its response
	// comes back (see CostSink) — too late to block that request. This
	// catches the case that matters for prevention: a session that's
	// *already* over budget from prior responses gets blocked on its
	// next request, before any further spend.
	if policy.TokenBudget > 0 && p.cost.IsOverBudget(sessionID, policy.TokenBudget) {
		findings = append(findings, Finding{
			Type: "token_budget_exceeded", Severity: SeverityHigh, SessionID: sessionID,
			Detail: "session already over budget from prior responses",
		})
	}

	if parent != "" {
		findings = append(findings, p.cost.CheckFanout(parent, sessionID, policy.MaxFanout)...)
	}

	var rewritten []byte
	if len(body) > 0 {
		// One parse serves tier1 and tier2. A body that isn't JSON yields
		// an empty history, which is the same as nothing to check.
		hist, _ := transport.ExtractHistory(body)
		calls := hist.Calls
		now := time.Now()
		for i := range calls {
			calls[i].SessionID = sessionID
			calls[i].Timestamp = now
		}

		// The body carries the whole conversation, so every earlier tool
		// call is in it again. Checks that are pure functions of (call,
		// policy) run on all of them every time: they are what a block
		// rests on, and the policy may have changed since the call was
		// first seen. Anything that counts runs once per call, the first
		// time it shows up; what it found then is replayed afterwards.
		keys := CallKeys(calls)
		for i, tc := range calls {
			key := keys[i]
			first := p.memo.FirstSight(sessionID, key)

			var pure []Finding
			if f, ok := quarantineFinding(policy, tc); ok {
				pure = append(pure, f)
			}
			pure = append(pure, p.detector.CheckToolAbuse(tc, policy)...)
			if !first {
				for j := range pure {
					pure[j].Replayed = true
				}
			}
			findings = append(findings, pure...)

			if first {
				counted := p.cost.CheckLoop(sessionID, tc, policy.LoopThreshold)
				p.memo.Remember(sessionID, key, counted)
				findings = append(findings, counted...)
			} else {
				findings = append(findings, p.memo.Recall(sessionID, key)...)
			}
		}

		// Everything behavioral — injection, escalation, taint, chaining —
		// lives behind Tier2Detector (see tier2.go) and is skipped entirely
		// when nil (the open-source build).
		if p.tier2 != nil {
			tier2Findings, rw := p.tier2.CheckRequest(CheckContext{
				SessionID:       sessionID,
				ParentSessionID: parent,
				Role:            role,
				Policy:          policy,
				Provider:        p.provider,
				Body:            body,
				UserText:        hist.UserText,
			}, hist.Results(), calls)
			findings = append(findings, tier2Findings...)
			rewritten = rw
		}
	}

	// A block rests on every finding, old or new. Only what is new gets
	// reported, and only what is new or blocking is returned for the log
	// and the block message.
	blocked := false
	var fresh, relevant []Finding
	for _, f := range findings {
		blocking := isBlocking(policy, f.Type)
		if blocking {
			blocked = true
		}
		if !f.Replayed {
			fresh = append(fresh, f)
		}
		if !f.Replayed || blocking {
			relevant = append(relevant, f)
		}
	}

	p.reporter.Report(fresh)
	return blocked, rewritten, asError(relevant)
}

// argumentFindingTypes are the built-in findings that come from reading a
// tool call's arguments.
var argumentFindingTypes = []string{"shell_metacharacters", "path_traversal", "suspicious_url"}

// OversizedToolCall implements proxy.OversizeDecider. A streamed tool call
// too large to hold was checked by name only, so it is reported, and it is
// refused when the policy blocks on oversized calls as such
// ("oversized_tool_call" in FailClosedTypes) or on any finding that only
// reading the arguments could have produced: letting it through would
// turn "pad the call" into a way past those.
func (p *ProxyDetector) OversizedToolCall(req *http.Request, held int) (bool, error) {
	policy := p.policy.Get()
	f := Finding{
		Type:      "oversized_tool_call",
		Severity:  SeverityHigh,
		SessionID: sessionIDFromRequest(req),
		Detail:    fmt.Sprintf("streamed tool call exceeded %d bytes before it was complete; its arguments were not checked", held),
	}
	p.reporter.Report([]Finding{f})

	block := isBlocking(policy, f.Type)
	for _, t := range argumentFindingTypes {
		block = block || isBlocking(policy, t)
	}
	for _, ap := range policy.ArgPatterns {
		block = block || isBlocking(policy, ap.Type)
	}
	return block, asError([]Finding{f})
}

// DetectionSkipped implements proxy.SkipObserver: a check ran out of its
// time budget. That is reported, so it is visible beyond the sidecar's
// own log, and the traffic is let through unless the policy lists
// "detection_skipped" in FailClosedTypes, in which case it is refused: a
// deployment can choose to stop what it could not check in time.
func (p *ProxyDetector) DetectionSkipped(req *http.Request, stage string, size int) (bool, error) {
	f := Finding{
		Type:      "detection_skipped",
		Severity:  SeverityMedium,
		SessionID: sessionIDFromRequest(req),
		Detail:    fmt.Sprintf("%s check ran out of its time budget (%d bytes)", stage, size),
	}
	p.reporter.Report([]Finding{f})
	return isBlocking(p.policy.Get(), f.Type), asError([]Finding{f})
}

// Inspect implements proxy.ResponseDetector. See that interface's doc for
// why this exists: it's the one place a tool call can be checked before
// the agent has had any chance to execute it. The proxy calls it with a
// non-streaming response's body, or with a streaming response's tool calls
// assembled into that same shape (proxy/gate.go).
//
// Deliberately scoped to checks that are pure functions of (tc, policy) —
// quarantine enforcement, allowlist, argument scanning. Two things are
// deliberately left out:
//
//   - Anything stateful (loop, fan-out, chain tracking, handoff/RecordUse):
//     this same tool call gets checked again via Detect once the agent
//     echoes it back as history, and running a stateful check twice for
//     one logical call would double-count it.
//   - CheckRoleGrant: privilege_escalation is one of the finding types the
//     control plane's shadow-pipeline correlation counts toward
//     quarantine (internal/controlplane/correlation.go). Reporting it from
//     both here and the later Detect call for the same incident would
//     double that count, silently halving the occurrence threshold it was
//     tuned and tested against.
func (p *ProxyDetector) Inspect(ctx context.Context, req *http.Request, body []byte) (bool, []byte, error) {
	policy := p.policy.Get()
	sessionID := sessionIDFromRequest(req)

	calls, err := transport.ExtractResponseToolCalls(p.provider, body)
	if err != nil || len(calls) == 0 {
		return false, nil, nil
	}

	var findings []Finding
	for _, tc := range calls {
		tc.SessionID = sessionID
		if f, ok := quarantineFinding(policy, tc); ok {
			findings = append(findings, f)
		}
		findings = append(findings, p.detector.CheckToolAbuseStateless(tc, policy)...)
	}

	blocked := false
	for _, f := range findings {
		if isBlocking(policy, f.Type) {
			blocked = true
			break
		}
	}

	p.reporter.Report(findings)
	return blocked, nil, asError(findings)
}

// quarantineFinding reports whether tc.Name has been auto-quarantined by
// the control plane's correlation pass (see internal/controlplane/
// correlation.go) and, if so, the Finding to report for it. Shared between
// Detect and Inspect so the two stay in sync on what quarantine means.
func quarantineFinding(policy Policy, tc transport.ToolCall) (Finding, bool) {
	if _, quarantined := policy.QuarantinedTools[tc.Name]; !quarantined {
		return Finding{}, false
	}
	return Finding{
		Type: "quarantined_tool", Severity: SeverityCritical,
		Tool: tc.Name, SessionID: tc.SessionID,
		Detail: "automatically quarantined after repeated confirmed-bad findings",
	}, true
}

// isBlocking reports whether findingType should refuse the request/response
// outright. quarantined_tool always blocks; everything else is an opt-in
// per Policy.FailClosedTypes (see Phase 0 — fail-open by default).
func isBlocking(policy Policy, findingType string) bool {
	if findingType == "quarantined_tool" {
		return true
	}
	_, ok := policy.FailClosedTypes[findingType]
	return ok
}

// sessionIDFromRequest returns the session the proxy settled on before
// detection ran: the client's X-WrightSide-Session header, or failing that
// one derived from the conversation itself (proxy.withConversationSession).
// A request that is neither (no header, not a conversation) is bucketed by
// its credential, so it still has something stable to be counted under.
func sessionIDFromRequest(r *http.Request) string {
	// Context first: the director strips the header from the outgoing
	// clone (resp.Request won't have it, but does inherit the context).
	if sid, _ := r.Context().Value(proxy.CtxSession).(string); sid != "" {
		return sid
	}
	if sid := r.Header.Get("X-WrightSide-Session"); sid != "" {
		return sid
	}
	key := proxy.CallerKey(r)
	if key == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// parentSessionIDFromRequest reads the parent-session header an agent
// framework can set when spawning a sub-agent, so fan-out can be tracked.
// Absent any such header, there's nothing to attribute fan-out to.
func parentSessionIDFromRequest(r *http.Request) string {
	if s, _ := r.Context().Value(proxy.CtxParentSession).(string); s != "" {
		return s
	}
	return r.Header.Get("X-WrightSide-Parent-Session")
}
