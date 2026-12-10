package detect

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/o7k7/wrightside-sidecar/proxy"
	"github.com/o7k7/wrightside-sidecar/transport"
)

// streamingUpstream serves an OpenAI-style SSE response: a text delta, then
// one tool call named tool, its arguments split across two deltas.
func streamingUpstream(tool string) *httptest.Server {
	events := []string{
		`{"choices":[{"index":0,"delta":{"content":"On it."}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"` + tool + `","arguments":"{\"path\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"notes.txt\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`[DONE]`,
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range events {
			io.WriteString(w, "data: "+e+"\n\n")
			w.(http.Flusher).Flush()
		}
	}))
}

func streamThroughSidecar(t *testing.T, tool string) string {
	t.Helper()
	upstream := streamingUpstream(tool)
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	policy := NewPolicyStore(Policy{
		AllowedTools:    map[string]struct{}{"read_file": {}},
		FailClosedTypes: map[string]struct{}{"unauthorized_tool": {}},
	})
	pd := NewProxyDetector(policy, transport.OpenAI, NewCostTracker(), nil, nil)
	h := proxy.New(proxy.Config{Upstream: u, DetectionTimeout: 50 * time.Millisecond}, pd, nil, pd)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.String()
}

func TestStreaming_UnauthorizedToolBlockedBeforeDelivery(t *testing.T) {
	body := streamThroughSidecar(t, "delete_file")
	if !strings.Contains(body, "On it.") {
		t.Fatalf("text before the tool call should still stream, got:\n%s", body)
	}
	if strings.Contains(body, `"tool_calls"`) || strings.Contains(body, "[DONE]") {
		t.Fatalf("unauthorized tool call reached the agent:\n%s", body)
	}
	if !strings.Contains(body, "wrightside_policy_block") || !strings.Contains(body, "unauthorized_tool") {
		t.Fatalf("want a policy-block error event naming the finding, got:\n%s", body)
	}
}

func TestStreaming_AllowedToolPassesThrough(t *testing.T) {
	body := streamThroughSidecar(t, "read_file")
	if !strings.Contains(body, `"name":"read_file"`) || !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("allowed tool call should pass unchanged, got:\n%s", body)
	}
	if strings.Contains(body, "wrightside_policy_block") {
		t.Fatalf("allowed tool call was blocked:\n%s", body)
	}
}
