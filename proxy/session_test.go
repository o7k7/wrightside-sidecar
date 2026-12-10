package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// sessionRecorder notes the session the proxy settled on for each request.
type sessionRecorder struct{ sessions []string }

func (s *sessionRecorder) Detect(_ context.Context, r *http.Request, _ []byte) (bool, []byte, error) {
	sid, _ := r.Context().Value(CtxSession).(string)
	s.sessions = append(s.sessions, sid)
	return false, nil, nil
}

func sessionFor(t *testing.T, headers map[string]string, body string) string {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	rec := &sessionRecorder{}
	h := New(Config{Upstream: u, DetectionTimeout: time.Second}, rec, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	h.ServeHTTP(httptest.NewRecorder(), req)
	if len(rec.sessions) != 1 {
		t.Fatalf("detector ran %d times", len(rec.sessions))
	}
	return rec.sessions[0]
}

// Without a session header, one API key used to be one session. Each
// conversation now gets its own, the same on every turn.
func TestSession_DerivedFromConversation(t *testing.T) {
	key := map[string]string{"Authorization": "Bearer k1"}
	tripTurn1 := `{"messages":[{"role":"user","content":"plan a trip"}]}`
	tripTurn2 := `{"messages":[{"role":"user","content":"plan a trip"},{"role":"assistant","content":"where to?"},{"role":"user","content":"Kiel"}]}`
	taxes := `{"messages":[{"role":"user","content":"do my taxes"}]}`

	a1, a2, b := sessionFor(t, key, tripTurn1), sessionFor(t, key, tripTurn2), sessionFor(t, key, taxes)
	if !strings.HasPrefix(a1, "auto-") {
		t.Fatalf("session = %q, want a derived one", a1)
	}
	if a1 != a2 {
		t.Fatal("two turns of one conversation landed in different sessions")
	}
	if a1 == b {
		t.Fatal("two conversations under one key share a session")
	}

	// The same opening message from another caller is another session,
	// whichever header carries the credential.
	if other := sessionFor(t, map[string]string{"Authorization": "Bearer k2"}, tripTurn1); other == a1 {
		t.Fatal("two API keys share a session")
	}
	x1 := sessionFor(t, map[string]string{"X-Api-Key": "ak1"}, tripTurn1)
	x2 := sessionFor(t, map[string]string{"X-Api-Key": "ak2"}, tripTurn1)
	if x1 == x2 {
		t.Fatal("two x-api-key callers share a session")
	}
}

func TestSession_HeaderWins(t *testing.T) {
	got := sessionFor(t, map[string]string{"Authorization": "Bearer k1", "X-WrightSide-Session": "mine"},
		`{"messages":[{"role":"user","content":"plan a trip"}]}`)
	if got != "mine" {
		t.Fatalf("session = %q, want the header's value", got)
	}
}

// A request that isn't a conversation gets no derived session; whoever
// reads the session then falls back to the caller's credential.
func TestSession_NotAConversation(t *testing.T) {
	if got := sessionFor(t, map[string]string{"Authorization": "Bearer k1"}, `{"model":"e","input":["embed me"]}`); got != "" {
		t.Fatalf("session = %q, want none", got)
	}
}

func TestLoadConfig_ListensOnLocalhostByDefault(t *testing.T) {
	t.Setenv("SIDECAR_ADDR", "")
	cfg, err := LoadConfig()
	if err != nil || cfg.ListenAddr != "127.0.0.1:8888" {
		t.Fatalf("ListenAddr = %q err=%v, want 127.0.0.1:8888", cfg.ListenAddr, err)
	}
	t.Setenv("SIDECAR_ADDR", ":9000")
	if cfg, _ := LoadConfig(); cfg.ListenAddr != ":9000" {
		t.Fatalf("ListenAddr = %q, want the configured value", cfg.ListenAddr)
	}
}

// decidingInspector allows every call by name and answers the oversize
// question as told.
type decidingInspector struct {
	fakeInspector
	block bool
	asked int
}

func (d *decidingInspector) OversizedToolCall(*http.Request, int) (bool, error) {
	d.asked++
	return d.block, io.ErrShortBuffer
}

// Padding a streamed call past the hold limit must not carry it past a
// policy that blocks on what its arguments contain.
func TestGate_OversizedCallBlockedWhenDetectorSaysSo(t *testing.T) {
	old := maxHeldBytes
	maxHeldBytes = 256
	defer func() { maxHeldBytes = old }()

	stream := openAIText + openAIEvents(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"write_file","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"blob\":\"`+strings.Repeat("x", 1024)+`\"}"}}]}}]}`,
	) + openAIDone

	blocker := &decidingInspector{block: true}
	got := runGate(t, transport.OpenAI, stream, blocker, false)
	if blocker.asked != 1 || strings.Contains(got, "tool_calls") || !strings.Contains(got, "wrightside_policy_block") {
		t.Fatalf("asked=%d, oversized call not blocked:\n%s", blocker.asked, got)
	}
	if !strings.Contains(got, "On it.") && !strings.Contains(got, openAIText) {
		t.Fatalf("text sent before the call should still have been delivered:\n%s", got)
	}

	allower := &decidingInspector{block: false}
	if got := runGate(t, transport.OpenAI, stream, allower, false); got != stream || allower.asked != 1 {
		t.Fatalf("asked=%d; when the detector doesn't block, the stream must be released unchanged", allower.asked)
	}
}
