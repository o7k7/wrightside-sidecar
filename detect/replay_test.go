package detect

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

type captureReporter struct{ got []Finding }

func (c *captureReporter) Report(f []Finding) { c.got = append(c.got, f...) }

func (c *captureReporter) count(typ, tool string) int {
	n := 0
	for _, f := range c.got {
		if f.Type == typ && (tool == "" || f.Tool == tool) {
			n++
		}
	}
	return n
}

// conversation builds the request an agent sends on turn n: the whole
// history so far, with one tool call (and its result) per earlier turn.
// name(i) and args(i) give the i-th call.
func conversation(n int, name func(int) string, args func(int) string) []byte {
	var sb strings.Builder
	sb.WriteString(`{"model":"m","messages":[{"role":"user","content":"do the task"}`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, `,{"role":"assistant","content":null,"tool_calls":[{"id":"c%d","type":"function","function":{"name":%q,"arguments":%q}}]},{"role":"tool","tool_call_id":"c%d","content":"ok"}`,
			i, name(i), args(i), i)
	}
	sb.WriteString(`]}`)
	return []byte(sb.String())
}

func sessionRequest(session string) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, "http://sidecar/v1/chat/completions", nil)
	req.Header.Set("X-WrightSide-Session", session)
	return req
}

func stepName(i int) string { return fmt.Sprintf("step_%d", i) }
func stepArgs(i int) string { return fmt.Sprintf(`{"n":%d}`, i) }

// Every request carries the whole conversation. A conversation in which
// no call is ever repeated must not trip the loop counter just because
// the old calls are read again on each turn.
func TestDetect_HistoryIsNotRecounted(t *testing.T) {
	rep := &captureReporter{}
	d := NewProxyDetector(NewPolicyStore(DefaultPolicy()), transport.OpenAI, NewCostTracker(), rep, nil)

	for turn := 1; turn <= 12; turn++ {
		blocked, _, err := d.Detect(context.Background(), sessionRequest("s"), conversation(turn, stepName, stepArgs))
		if blocked || err != nil {
			t.Fatalf("turn %d: blocked=%v err=%v", turn, blocked, err)
		}
	}
	if n := rep.count("recursive_loop", ""); n != 0 {
		t.Fatalf("got %d recursive_loop findings for a conversation with no repeated call", n)
	}
}

// A real loop is still caught, and reported once.
func TestDetect_RealLoopStillCaughtOnce(t *testing.T) {
	rep := &captureReporter{}
	d := NewProxyDetector(NewPolicyStore(DefaultPolicy()), transport.OpenAI, NewCostTracker(), rep, nil)
	same := func(int) string { return "poll" }
	sameArgs := func(int) string { return `{"id":1}` }

	for turn := 1; turn <= 6; turn++ {
		d.Detect(context.Background(), sessionRequest("s"), conversation(turn, same, sameArgs))
	}
	// threshold 4: the 4th, 5th and 6th identical calls each trip it once.
	if n := rep.count("recursive_loop", "poll"); n != 3 {
		t.Fatalf("got %d recursive_loop findings, want 3 (one per repeated call past the threshold)", n)
	}
}

// One bad call is one finding, however many later requests still carry it.
func TestDetect_FindingReportedOncePerCall(t *testing.T) {
	rep := &captureReporter{}
	p := DefaultPolicy()
	p.AllowedTools = map[string]struct{}{"step_1": {}, "step_2": {}, "step_3": {}, "step_4": {}}
	d := NewProxyDetector(NewPolicyStore(p), transport.OpenAI, NewCostTracker(), rep, nil)

	for turn := 1; turn <= 5; turn++ {
		_, _, err := d.Detect(context.Background(), sessionRequest("s"), conversation(turn, stepName, stepArgs))
		if turn > 1 && err != nil {
			t.Fatalf("turn %d: an old finding was returned again: %v", turn, err)
		}
	}
	if n := rep.count("unauthorized_tool", "step_0"); n != 1 {
		t.Fatalf("unauthorized step_0 reported %d times over 5 requests, want 1", n)
	}
}

// Not reporting an old finding again must not let a retry past a block:
// the same request sent twice is blocked twice.
func TestDetect_BlockSurvivesRetry(t *testing.T) {
	rep := &captureReporter{}
	p := DefaultPolicy()
	p.AllowedTools = map[string]struct{}{"allowed": {}}
	p.FailClosedTypes = map[string]struct{}{"unauthorized_tool": {}, "recursive_loop": {}}
	d := NewProxyDetector(NewPolicyStore(p), transport.OpenAI, NewCostTracker(), rep, nil)

	body := conversation(1, func(int) string { return "forbidden" }, stepArgs)
	for attempt := 1; attempt <= 3; attempt++ {
		blocked, _, err := d.Detect(context.Background(), sessionRequest("s"), body)
		if !blocked || err == nil {
			t.Fatalf("attempt %d: blocked=%v err=%v, want blocked with a reason", attempt, blocked, err)
		}
	}
	if n := rep.count("unauthorized_tool", "forbidden"); n != 1 {
		t.Fatalf("reported %d times, want 1", n)
	}

	// Same for a block that rests on a counter: once the loop has tripped,
	// resending the request must not find the counter quiet.
	loop := conversation(4, func(int) string { return "allowed" }, func(int) string { return `{}` })
	for attempt := 1; attempt <= 2; attempt++ {
		if blocked, _, _ := d.Detect(context.Background(), sessionRequest("loop"), loop); !blocked {
			t.Fatalf("loop attempt %d: not blocked", attempt)
		}
	}
}

// A policy change applies to calls already in the history: allowing a tool
// unblocks the conversation that used it.
func TestDetect_PolicyChangeReachesOldCalls(t *testing.T) {
	p := DefaultPolicy()
	p.AllowedTools = map[string]struct{}{"allowed": {}}
	p.FailClosedTypes = map[string]struct{}{"unauthorized_tool": {}}
	store := NewPolicyStore(p)
	d := NewProxyDetector(store, transport.OpenAI, NewCostTracker(), &captureReporter{}, nil)

	body := conversation(1, func(int) string { return "new_tool" }, stepArgs)
	if blocked, _, _ := d.Detect(context.Background(), sessionRequest("s"), body); !blocked {
		t.Fatal("expected a block before the tool is allowed")
	}
	p.AllowedTools = map[string]struct{}{"allowed": {}, "new_tool": {}}
	store.Set(p)
	if blocked, _, err := d.Detect(context.Background(), sessionRequest("s"), body); blocked || err != nil {
		t.Fatalf("still blocked after the tool was allowed: %v", err)
	}
}

// Images make a request's content a list; that request must still be checked.
func TestDetect_ListContentRequestIsChecked(t *testing.T) {
	rep := &captureReporter{}
	p := DefaultPolicy()
	p.AllowedTools = map[string]struct{}{"allowed": {}}
	d := NewProxyDetector(NewPolicyStore(p), transport.OpenAI, NewCostTracker(), rep, nil)

	body := `{"messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"forbidden","arguments":"{}"}}]}]}`
	d.Detect(context.Background(), sessionRequest("s"), []byte(body))
	if rep.count("unauthorized_tool", "forbidden") != 1 {
		t.Fatalf("forbidden call in a request with list content was not flagged: %+v", rep.got)
	}
}

func TestDetectionSkipped_ReportedAndBlocksOnlyIfPolicySaysSo(t *testing.T) {
	rep := &captureReporter{}
	p := DefaultPolicy()
	store := NewPolicyStore(p)
	d := NewProxyDetector(store, transport.OpenAI, NewCostTracker(), rep, nil)

	block, reason := d.DetectionSkipped(sessionRequest("s"), "request", 3_000_000)
	if block || reason == nil {
		t.Fatalf("block=%v reason=%v, want fail-open with a reason", block, reason)
	}
	if len(rep.got) != 1 || rep.got[0].Type != "detection_skipped" || rep.got[0].SessionID != "s" {
		t.Fatalf("got %+v", rep.got)
	}

	p.FailClosedTypes = map[string]struct{}{"detection_skipped": {}}
	store.Set(p)
	if block, _ := d.DetectionSkipped(sessionRequest("s"), "request", 3_000_000); !block {
		t.Fatal("with detection_skipped fail-closed, a skipped check must block")
	}
}

func TestCallMemo(t *testing.T) {
	m := NewCallMemo()
	if !m.FirstSight("s", "c:1") {
		t.Fatal("first sight should be true")
	}
	if m.FirstSight("s", "c:1") {
		t.Fatal("second sight should be false")
	}
	if !m.FirstSight("other", "c:1") {
		t.Fatal("sessions must not share memory")
	}
	m.Remember("s", "c:1", []Finding{{Type: "recursive_loop"}})
	got := m.Recall("s", "c:1")
	if len(got) != 1 || !got[0].Replayed {
		t.Fatalf("recall = %+v, want one replayed finding", got)
	}
	m.evict(time.Now().Add(time.Minute))
	if !m.FirstSight("s", "c:1") {
		t.Fatal("an evicted session should start over")
	}
}

func TestCallKeys(t *testing.T) {
	a := transport.ToolCall{ID: "call_0", Name: "poll", Arguments: []byte(`{"id":1}`)}
	b := transport.ToolCall{ID: "call_1", Name: "poll", Arguments: []byte(`{"id":1}`)}
	noID := transport.ToolCall{Name: "legacy", Arguments: []byte(`{}`)}

	// The same history sent again gives the same keys, and appending to it
	// leaves the earlier keys alone.
	short := CallKeys([]transport.ToolCall{a, b, noID})
	long := CallKeys([]transport.ToolCall{a, b, noID, a, noID})
	for i := range short {
		if short[i] != long[i] {
			t.Fatalf("key %d changed when the history grew: %q -> %q", i, short[i], long[i])
		}
	}
	// No two calls in one history share a key, even with a reused ID or none.
	seen := map[string]bool{}
	for i, k := range long {
		if seen[k] {
			t.Fatalf("call %d shares key %q with an earlier call", i, k)
		}
		seen[k] = true
	}
}

// Some OpenAI-compatible servers number tool calls from "call_0" again in
// every response. A loop through such a server reuses one ID for every
// repetition; it must still be counted as separate calls.
func TestDetect_LoopWithReusedCallIDs(t *testing.T) {
	rep := &captureReporter{}
	d := NewProxyDetector(NewPolicyStore(DefaultPolicy()), transport.OpenAI, NewCostTracker(), rep, nil)

	build := func(n int) []byte {
		var sb strings.Builder
		sb.WriteString(`{"messages":[{"role":"user","content":"wait for the job"}`)
		for i := 0; i < n; i++ {
			sb.WriteString(`,{"role":"assistant","content":null,"tool_calls":[{"id":"call_0","type":"function","function":{"name":"poll","arguments":"{\"job\":7}"}}]},{"role":"tool","tool_call_id":"call_0","content":"pending"}`)
		}
		sb.WriteString(`]}`)
		return []byte(sb.String())
	}
	for turn := 1; turn <= 5; turn++ {
		d.Detect(context.Background(), sessionRequest("s"), build(turn))
	}
	// threshold 4: the 4th and 5th repetitions each trip it, once.
	if n := rep.count("recursive_loop", "poll"); n != 2 {
		t.Fatalf("got %d recursive_loop findings, want 2", n)
	}
}
