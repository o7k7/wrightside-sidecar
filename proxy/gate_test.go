package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// fakeInspector blocks any tool-call body containing blockOn, after delay.
type fakeInspector struct {
	blockOn string
	delay   time.Duration

	mu    sync.Mutex
	calls [][]byte
}

func (f *fakeInspector) Inspect(_ context.Context, _ *http.Request, body []byte) (bool, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, body)
	f.mu.Unlock()
	time.Sleep(f.delay)
	if f.blockOn != "" && bytes.Contains(body, []byte(f.blockOn)) {
		return true, nil, errors.New("unauthorized_tool")
	}
	return false, nil, nil
}

func (f *fakeInspector) seen() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func openAIEvents(data ...string) string {
	var b strings.Builder
	for _, d := range data {
		b.WriteString("data: " + d + "\n\n")
	}
	return b.String()
}

func anthropicEvents(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString("event: " + pairs[i] + "\ndata: " + pairs[i+1] + "\n\n")
	}
	return b.String()
}

var (
	openAIText = openAIEvents(
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"Deleting now."}}]}`,
	)
	openAIToolCall = openAIEvents(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"delete_db","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"db\":\"prod\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	)
	openAIDone = openAIEvents(`[DONE]`)

	anthropicText = anthropicEvents(
		"message_start", `{"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}`,
		"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Deleting now."}}`,
		"content_block_stop", `{"type":"content_block_stop","index":0}`,
	)
	anthropicToolCall = anthropicEvents(
		"content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"delete_db","input":{}}}`,
		"content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"db\":\"prod\"}"}}`,
		"content_block_stop", `{"type":"content_block_stop","index":1}`,
		"message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":12}}`,
		"message_stop", `{"type":"message_stop"}`,
	)
)

func runGate(t *testing.T, provider transport.Provider, stream string, insp ResponseDetector, oneByte bool) string {
	t.Helper()
	var r io.Reader = strings.NewReader(stream)
	if oneByte {
		r = iotest.OneByteReader(r)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	cfg := Config{DetectionTimeout: 50 * time.Millisecond}
	g := newToolCallGate(io.NopCloser(r), req, cfg, insp, provider)
	out, err := io.ReadAll(g)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(out)
}

func TestGate_TextOnlyPassesThroughUnchanged(t *testing.T) {
	insp := &fakeInspector{blockOn: "delete_db"}
	stream := openAIText + openAIDone
	for _, oneByte := range []bool{false, true} {
		if got := runGate(t, transport.OpenAI, stream, insp, oneByte); got != stream {
			t.Fatalf("oneByte=%v: output changed:\n%s", oneByte, got)
		}
	}
	if n := len(insp.seen()); n != 0 {
		t.Fatalf("inspector called %d times for a stream without tool calls", n)
	}
}

func TestGate_AllowedToolCallPassesThroughUnchanged(t *testing.T) {
	for _, tc := range []struct {
		provider transport.Provider
		stream   string
	}{
		{transport.OpenAI, openAIText + openAIToolCall + openAIDone},
		{transport.Anthropic, anthropicText + anthropicToolCall},
	} {
		for _, oneByte := range []bool{false, true} {
			insp := &fakeInspector{blockOn: "something_else"}
			if got := runGate(t, tc.provider, tc.stream, insp, oneByte); got != tc.stream {
				t.Fatalf("%s oneByte=%v: output changed:\n%s", tc.provider, oneByte, got)
			}
			seen := insp.seen()
			if len(seen) != 1 {
				t.Fatalf("%s: inspector called %d times, want 1", tc.provider, len(seen))
			}
			calls, err := transport.ExtractResponseToolCalls(tc.provider, seen[0])
			if err != nil || len(calls) != 1 || calls[0].Name != "delete_db" {
				t.Fatalf("%s: inspector saw %s (err %v)", tc.provider, seen[0], err)
			}
		}
	}
}

func TestGate_BlockedToolCall_OpenAI(t *testing.T) {
	insp := &fakeInspector{blockOn: "delete_db"}
	got := runGate(t, transport.OpenAI, openAIText+openAIToolCall+openAIDone, insp, false)

	if !strings.HasPrefix(got, openAIText) {
		t.Fatalf("text before the tool call should be delivered as-is, got:\n%s", got)
	}
	rest := strings.TrimPrefix(got, openAIText)
	if strings.Contains(rest, "tool_calls") || strings.Contains(rest, "[DONE]") {
		t.Fatalf("blocked tool call leaked to the client:\n%s", rest)
	}
	_, data, ok := sseFields([]byte(rest))
	if !ok {
		t.Fatalf("want an error event, got:\n%s", rest)
	}
	var ev struct {
		Error struct{ Type, Message string } `json:"error"`
	}
	if err := json.Unmarshal(data, &ev); err != nil || ev.Error.Type != "wrightside_policy_block" {
		t.Fatalf("want an OpenAI-shaped error event, got %s (err %v)", data, err)
	}
	if !strings.Contains(ev.Error.Message, "unauthorized_tool") {
		t.Fatalf("error should carry the reason, got %q", ev.Error.Message)
	}
}

func TestGate_BlockedToolCall_Anthropic(t *testing.T) {
	insp := &fakeInspector{blockOn: "delete_db"}
	got := runGate(t, transport.Anthropic, anthropicText+anthropicToolCall, insp, true)

	if !strings.HasPrefix(got, anthropicText) {
		t.Fatalf("text before the tool call should be delivered as-is, got:\n%s", got)
	}
	rest := strings.TrimPrefix(got, anthropicText)
	if strings.Contains(rest, "tool_use") || strings.Contains(rest, "message_stop") {
		t.Fatalf("blocked tool call leaked to the client:\n%s", rest)
	}
	if !strings.HasPrefix(rest, "event: error\n") {
		t.Fatalf("want an Anthropic error event, got:\n%s", rest)
	}
	_, data, _ := sseFields([]byte(rest))
	var ev struct {
		Type  string
		Error struct{ Type string } `json:"error"`
	}
	if err := json.Unmarshal(data, &ev); err != nil || ev.Type != "error" || ev.Error.Type != "wrightside_policy_block" {
		t.Fatalf("want an Anthropic-shaped error event, got %s (err %v)", data, err)
	}
}

func TestGate_SlowInspectorFailsOpen(t *testing.T) {
	insp := &fakeInspector{blockOn: "delete_db", delay: 200 * time.Millisecond}
	stream := openAIText + openAIToolCall + openAIDone
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	g := newToolCallGate(io.NopCloser(strings.NewReader(stream)), req, Config{DetectionTimeout: 5 * time.Millisecond}, insp, transport.OpenAI)
	out, err := io.ReadAll(g)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != stream {
		t.Fatalf("a check over budget must release the stream unchanged, got:\n%s", out)
	}
}

func TestGate_OverflowChecksWhatArrivedThenFailsOpen(t *testing.T) {
	old := maxHeldBytes
	maxHeldBytes = 256
	defer func() { maxHeldBytes = old }()

	big := strings.Repeat("x", 1024)
	stream := openAIText + openAIEvents(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"delete_db","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"blob\":\"`+big+`\"}"}}]}}]}`,
	) + openAIDone
	// Allowed by name: released unchanged once over the limit.
	insp := &fakeInspector{blockOn: "something_else"}
	if got := runGate(t, transport.OpenAI, stream, insp, false); got != stream {
		t.Fatalf("over the hold limit an allowed call must be released unchanged, got:\n%s", got)
	}
	if n := len(insp.seen()); n != 1 {
		t.Fatalf("inspector called %d times, want 1 (on what arrived)", n)
	}

	// Blocked by name: padding the arguments past the limit must not let
	// a forbidden (or quarantined) tool through.
	insp = &fakeInspector{blockOn: "delete_db"}
	got := runGate(t, transport.OpenAI, stream, insp, false)
	if strings.Contains(got, "tool_calls") || !strings.Contains(got, "wrightside_policy_block") {
		t.Fatalf("an oversized forbidden call must still be blocked, got:\n%s", got)
	}
}

// An upstream that ends the stream without [DONE] (or drops the
// connection) still gets its tool calls checked.
func TestGate_StreamEndingWithoutDoneIsStillChecked(t *testing.T) {
	insp := &fakeInspector{blockOn: "delete_db"}
	got := runGate(t, transport.OpenAI, openAIText+openAIToolCall, insp, false)
	if strings.Contains(got, "tool_calls") || !strings.Contains(got, "wrightside_policy_block") {
		t.Fatalf("want the tool call blocked at EOF, got:\n%s", got)
	}
}

func TestGate_CRLFLineEndings(t *testing.T) {
	stream := strings.ReplaceAll(openAIText+openAIToolCall+openAIDone, "\n", "\r\n")
	insp := &fakeInspector{blockOn: "delete_db"}
	got := runGate(t, transport.OpenAI, stream, insp, true)
	if strings.Contains(got, "tool_calls") || !strings.Contains(got, "wrightside_policy_block") {
		t.Fatalf("want the tool call blocked with CRLF framing, got:\n%s", got)
	}
}

// Text must reach the client as soon as each event completes, not when
// the stream ends: that's the point of gating only the tool calls.
func TestGate_TextIsNotDelayed(t *testing.T) {
	pr, pw := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	g := newToolCallGate(pr, req, Config{DetectionTimeout: 50 * time.Millisecond}, &fakeInspector{}, transport.OpenAI)

	first := openAIEvents(`{"choices":[{"index":0,"delta":{"content":"Hello"}}]}`)
	go pw.Write([]byte(first))

	buf := make([]byte, 4096)
	n, err := g.Read(buf)
	if err != nil || string(buf[:n]) != first {
		t.Fatalf("first event not delivered on its own: %q (err %v)", buf[:n], err)
	}
	pw.Close()
}

// End to end through the reverse proxy: the client never sees a blocked
// streamed tool call, the sink still sees what the provider sent, and the
// provider never sees the client's Accept-Encoding.
func TestProxy_StreamingToolCallBlocked(t *testing.T) {
	var gotAcceptEncoding string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAcceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, part := range []string{openAIText, openAIToolCall, openAIDone} {
			io.WriteString(w, part)
			w.(http.Flusher).Flush()
		}
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	sink := &captureSink{}
	h := New(Config{Upstream: u, DetectionTimeout: 50 * time.Millisecond}, nil, sink, &fakeInspector{blockOn: "delete_db"})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	req.Header.Set("Accept-Encoding", "br")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.HasPrefix(body, openAIText) || strings.Contains(body, "tool_calls") || !strings.Contains(body, "wrightside_policy_block") {
		t.Fatalf("client got:\n%s", body)
	}
	if cl := rec.Header().Get("Content-Length"); cl != "" {
		t.Fatalf("Content-Length %q forwarded on a gated stream", cl)
	}
	if strings.Contains(gotAcceptEncoding, "br") {
		t.Fatalf("client Accept-Encoding reached upstream: %q", gotAcceptEncoding)
	}
	if !strings.Contains(sink.got(), "delete_db") {
		t.Fatalf("sink should see the upstream stream, got:\n%s", sink.got())
	}
}

type captureSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *captureSink) Capture(_ *http.Request, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Write(body)
}

func (s *captureSink) got() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestGate_CROnlyLineEndings(t *testing.T) {
	stream := strings.ReplaceAll(openAIText+openAIToolCall+openAIDone, "\n", "\r")
	for _, oneByte := range []bool{false, true} {
		got := runGate(t, transport.OpenAI, stream, &fakeInspector{blockOn: "delete_db"}, oneByte)
		if strings.Contains(got, "tool_calls") || !strings.Contains(got, "wrightside_policy_block") {
			t.Fatalf("oneByte=%v: want the tool call blocked with \\r framing, got:\n%q", oneByte, got)
		}
	}
}

func TestGate_ByteOrderMark(t *testing.T) {
	stream := "\xEF\xBB\xBF" + openAIToolCall + openAIDone
	got := runGate(t, transport.OpenAI, stream, &fakeInspector{blockOn: "delete_db"}, false)
	if strings.Contains(got, "tool_calls") || !strings.Contains(got, "wrightside_policy_block") {
		t.Fatalf("want the tool call blocked behind a BOM, got:\n%q", got)
	}
}

// After an allowed tool call and its end marker, a second tool call must
// still be checked: not every client stops reading at the end marker.
func TestGate_ToolCallAfterEndMarker(t *testing.T) {
	allowed := strings.ReplaceAll(openAIToolCall, "delete_db", "read_file")
	stream := openAIText + allowed + openAIDone + openAIToolCall
	got := runGate(t, transport.OpenAI, stream, &fakeInspector{blockOn: "delete_db"}, false)
	if !strings.HasPrefix(got, openAIText+allowed+openAIDone) {
		t.Fatalf("the allowed part should pass unchanged, got:\n%s", got)
	}
	rest := strings.TrimPrefix(got, openAIText+allowed+openAIDone)
	if strings.Contains(rest, "delete_db") || !strings.Contains(rest, "wrightside_policy_block") {
		t.Fatalf("tool call after [DONE] leaked, got:\n%s", rest)
	}
}

func TestGate_ResponsesAPIBlocked(t *testing.T) {
	stream := openAIEvents(
		`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"delta":"On it."}`,
		`{"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"delete_db","arguments":""}}`,
		`{"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"{}"}`,
		`{"type":"response.completed","response":{"output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":"delete_db","arguments":"{}"}]}}`,
	)
	got := runGate(t, transport.OpenAI, stream, &fakeInspector{blockOn: "delete_db"}, false)
	if !strings.Contains(got, "On it.") || strings.Contains(got, "function_call") || !strings.Contains(got, "wrightside_policy_block") {
		t.Fatalf("want the Responses API tool call blocked, got:\n%s", got)
	}
}

// Anthropic events behind a host the sidecar takes for OpenAI (a gateway):
// still recognized, and the error event matches the stream's own format.
func TestGate_AnthropicBehindGatewayHost(t *testing.T) {
	got := runGate(t, transport.OpenAI, anthropicText+anthropicToolCall, &fakeInspector{blockOn: "delete_db"}, false)
	rest := strings.TrimPrefix(got, anthropicText)
	if strings.Contains(rest, "tool_use") || !strings.HasPrefix(rest, "event: error\n") {
		t.Fatalf("want an Anthropic error event in place of the tool call, got:\n%s", got)
	}
}

// While holding a long tool call the client gets keep-alive comments,
// which SSE parsers ignore; the stream is otherwise unchanged.
func TestGate_KeepAliveWhileHolding(t *testing.T) {
	old := keepAliveInterval
	keepAliveInterval = 0
	defer func() { keepAliveInterval = old }()

	stream := openAIText + openAIToolCall + openAIDone
	got := runGate(t, transport.OpenAI, stream, &fakeInspector{}, true)
	if !strings.Contains(got, string(keepAliveComment)) {
		t.Fatalf("no keep-alive sent while holding:\n%s", got)
	}
	if stripped := strings.ReplaceAll(got, string(keepAliveComment), ""); stripped != stream {
		t.Fatalf("stream changed beyond keep-alives:\n%s", stripped)
	}
	if strings.Index(got, string(keepAliveComment)) < len(openAIText) {
		t.Fatal("keep-alive sent before any tool call was held")
	}
}

// A request that asked to stream is gated even if the upstream mislabels
// the stream's Content-Type.
func TestProxy_StreamRequestedButMislabeled(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, openAIText+openAIToolCall+openAIDone)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	h := New(Config{Upstream: u, DetectionTimeout: 50 * time.Millisecond}, nil, nil, &fakeInspector{blockOn: "delete_db"})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"stream":true}`)))
	if body := rec.Body.String(); strings.Contains(body, "tool_calls") || !strings.Contains(body, "wrightside_policy_block") {
		t.Fatalf("mislabeled stream not gated, client got:\n%s", body)
	}
}

func TestProxy_AcceptEncodingIdentityKept(t *testing.T) {
	var got string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Accept-Encoding")
		io.WriteString(w, "{}")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	h := New(Config{Upstream: u, DetectionTimeout: 50 * time.Millisecond}, nil, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Accept-Encoding", "identity")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "identity" {
		t.Fatalf("upstream Accept-Encoding = %q, want identity", got)
	}
}
