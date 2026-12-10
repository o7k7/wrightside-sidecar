package transport

import (
	"strings"
	"testing"
)

func callNames(calls []ToolCall) string {
	names := make([]string, len(calls))
	for i, c := range calls {
		names[i] = c.Name
	}
	return strings.Join(names, ",")
}

// A message whose content is a list of parts (any message with an image)
// used to fail the whole body, so the request went unchecked.
func TestExtractHistory_ListContentDoesNotHideToolCalls(t *testing.T) {
	body := `{"messages":[
		{"role":"user","content":[{"type":"text","text":"look at this"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]},
		{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}]},
		{"role":"tool","tool_call_id":"c1","content":[{"type":"text","text":"file "},{"type":"text","text":"body"}]}
	]}`
	h, err := ExtractHistory([]byte(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := callNames(h.Calls); got != "read_file" {
		t.Fatalf("calls = %q, want read_file", got)
	}
	if string(h.Calls[0].Arguments) != `{"path":"a.txt"}` {
		t.Fatalf("arguments = %s", h.Calls[0].Arguments)
	}
	res := h.Results()
	if len(res) != 1 || res[0].ID != "c1" || res[0].Content != "file body" {
		t.Fatalf("results = %+v", res)
	}
	if got := h.UserText(); got != "look at this\n" {
		t.Fatalf("user text = %q", got)
	}
}

// One field of the wrong type must lose only itself, not the other calls.
func TestExtractHistory_BadFieldLosesOnlyItself(t *testing.T) {
	body := `{"messages":[
		{"role":7,"content":"x","tool_calls":[{"id":"c1","function":{"name":"first","arguments":{"a":1}}}]},
		{"role":"assistant","tool_calls":[{"id":42,"function":{"name":"second","arguments":"{}"}}]}
	]}`
	h, err := ExtractHistory([]byte(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := callNames(h.Calls); got != "first,second" {
		t.Fatalf("calls = %q, want first,second", got)
	}
	if string(h.Calls[0].Arguments) != `{"a":1}` {
		t.Fatalf("object arguments = %s", h.Calls[0].Arguments)
	}
}

func TestExtractHistory_Anthropic(t *testing.T) {
	body := `{"messages":[
		{"role":"user","content":"find bob"},
		{"role":"assistant","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t1","name":"lookup","input":{"q":"bob"}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"bob@example.com"}]},{"type":"text","text":"thanks"}]}
	]}`
	h, _ := ExtractHistory([]byte(body))
	if got := callNames(h.Calls); got != "lookup" {
		t.Fatalf("calls = %q", got)
	}
	res := h.Results()
	if len(res) != 1 || res[0].ID != "t1" || res[0].Content != "bob@example.com" {
		t.Fatalf("results = %+v", res)
	}
	if h.Calls[0].Seq >= res[0].Seq {
		t.Fatalf("call seq %d should come before its result seq %d", h.Calls[0].Seq, res[0].Seq)
	}
	// What a tool returned is not something the user wrote.
	if got := h.UserText(); got != "find bob\nthanks\n" {
		t.Fatalf("user text = %q", got)
	}
}

// Requests in the Responses API shape were not read at all.
func TestExtractHistory_ResponsesAPI(t *testing.T) {
	body := `{"model":"m","input":[
		{"role":"user","content":[{"type":"input_text","text":"run it"}]},
		{"type":"function_call","call_id":"c1","name":"run","arguments":"{\"cmd\":\"ls\"}"},
		{"type":"function_call_output","call_id":"c1","output":"a b c"},
		{"type":"web_search_call","id":"ws1"},
		{"type":"local_shell_call","call_id":"c2","action":{"command":["rm","-rf","/"]}}
	]}`
	h, _ := ExtractHistory([]byte(body))
	if got := callNames(h.Calls); got != "run,local_shell" {
		t.Fatalf("calls = %q, want run,local_shell", got)
	}
	res := h.Results()
	if len(res) != 1 || res[0].ID != "c1" || res[0].Content != "a b c" {
		t.Fatalf("results = %+v", res)
	}
	if got := h.UserText(); got != "run it\n" {
		t.Fatalf("user text = %q", got)
	}
}

func TestExtractHistory_NotJSON(t *testing.T) {
	h, err := ExtractHistory([]byte(`{"messages":[`))
	if err == nil {
		t.Fatal("expected an error for a truncated body")
	}
	if h == nil || len(h.Calls) != 0 {
		t.Fatalf("expected an empty history, got %+v", h)
	}
}

func TestRewriteToolResults_ListContent(t *testing.T) {
	strip := func(s string) (string, bool) {
		if strings.Contains(s, "bad") {
			return "[removed]", true
		}
		return s, false
	}
	openai := `{"model":"m","messages":[{"role":"tool","tool_call_id":"c1","content":[{"type":"text","text":"good"},{"type":"text","text":"bad stuff"}]}]}`
	out, changed, err := RewriteToolResults(OpenAI, []byte(openai), strip)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if s := string(out); strings.Contains(s, "bad stuff") || !strings.Contains(s, "[removed]") || !strings.Contains(s, `"model":"m"`) {
		t.Fatalf("rewritten body = %s", s)
	}

	anthropic := `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"bad stuff"}]}]}]}`
	out, changed, err = RewriteToolResults(Anthropic, []byte(anthropic), strip)
	if err != nil || !changed || strings.Contains(string(out), "bad stuff") {
		t.Fatalf("changed=%v err=%v body=%s", changed, err, out)
	}
}

func FuzzExtractHistory(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`))
	f.Add([]byte(`{"input":[{"type":"function_call","call_id":"c","name":"n","arguments":"{}"}]}`))
	f.Add([]byte(`{"input":"hello"}`))
	f.Add([]byte(`{"messages":"nope","input":7}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, _ := ExtractHistory(data)
		_ = h.Results()
		_ = h.UserText()
	})
}
