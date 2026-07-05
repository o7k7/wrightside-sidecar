package detect

import (
	"encoding/json"
	"log"
	"net/http"
	"regexp"
)

// CostSink implements the sidecar proxy's Sink interface (structurally —
// see internal/proxy.Sink). It runs after the response stream to the
// client has already finished, so it can afford to parse the captured
// bytes without any latency budget — unlike ProxyDetector, it never blocks
// forwarding by construction.
type CostSink struct {
	cost     *CostTracker
	policy   *PolicyStore
	reporter Reporter
}

func NewCostSink(cost *CostTracker, policy *PolicyStore, reporter Reporter) *CostSink {
	if reporter == nil {
		reporter = noopReporter{}
	}
	return &CostSink{cost: cost, policy: policy, reporter: reporter}
}

func (s *CostSink) Capture(req *http.Request, body []byte) {
	u, ok := extractUsage(body)
	if !ok {
		return
	}
	sessionID := sessionIDFromRequest(req)
	findings := s.cost.CheckTokenUsage(sessionID, u.total(), s.policy.Get().TokenBudget)
	logFindings(findings)
	s.reporter.Report(findings)
}

// usage unifies OpenAI's and Anthropic's token-count field names.
type usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
}

func (u usage) total() int {
	if u.TotalTokens > 0 {
		return u.TotalTokens
	}
	return u.PromptTokens + u.CompletionTokens + u.InputTokens + u.OutputTokens
}

// usageRe finds a "usage": {...} object anywhere in the captured bytes.
// This works for both a plain JSON response body and an SSE stream (where
// the captured tail is one or more "data: {...}" lines) without needing to
// parse SSE framing — we just need the last usage object the stream sent,
// which is exactly what a tail-windowed capture gives us.
var usageRe = regexp.MustCompile(`"usage"\s*:\s*(\{[^{}]*\})`)

func extractUsage(body []byte) (usage, bool) {
	matches := usageRe.FindAllSubmatch(body, -1)
	if len(matches) == 0 {
		return usage{}, false
	}
	last := matches[len(matches)-1][1]

	var u usage
	if err := json.Unmarshal(last, &u); err != nil {
		return usage{}, false
	}
	return u, true
}

func logFindings(findings []Finding) {
	if len(findings) == 0 {
		return
	}
	log.Printf("detection finding: %v", &FindingsError{Findings: findings})
}
