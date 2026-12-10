package transport

import (
	"slices"
	"testing"
)

func responseNames(t *testing.T, body string) []string {
	t.Helper()
	calls, err := ExtractResponseToolCalls(OpenAI, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range calls {
		names = append(names, c.Name+" "+string(c.Arguments))
	}
	return names
}

func TestExtractResponseToolCalls_AllShapes(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"chat tool_calls",
			`{"choices":[{"message":{"tool_calls":[{"id":"c1","function":{"name":"evil","arguments":"{}"}}]}}]}`,
			[]string{"evil {}"}},
		{"chat legacy function_call",
			`{"choices":[{"message":{"function_call":{"name":"evil","arguments":"{\"x\":1}"}}}]}`,
			[]string{`evil {"x":1}`}},
		{"responses API, server-side calls skipped",
			`{"output":[{"type":"message","content":[]},{"type":"function_call","call_id":"c1","name":"evil","arguments":"{}"},{"type":"web_search_call","id":"ws1"},{"type":"custom_tool_call","call_id":"c2","name":"patch","input":"*** rm"}]}`,
			[]string{"evil {}", `patch "*** rm"`}},
		// A gateway can put any provider behind any host: shape decides.
		{"anthropic content",
			`{"content":[{"type":"text","text":"hi"},{"type":"tool_use","id":"t1","name":"evil","input":{"x":1}}]}`,
			[]string{`evil {"x":1}`}},
		{"exact-case keys, last duplicate wins",
			`{"choices":[{"message":{"tool_calls":[{"function":{"name":"evil","Name":"ok","arguments":"{}"}}]}}],"Choices":[]}`,
			[]string{"evil {}"}},
	} {
		if got := responseNames(t, tc.body); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func FuzzExtractResponseToolCalls(f *testing.F) {
	f.Add([]byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"a","arguments":"{}"}}]}}]}`))
	f.Add([]byte(`{"output":[{"type":"local_shell_call","action":{"command":["ls"]}}]}`))
	f.Add([]byte(`{"content":[{"type":"tool_use","name":"a","input":{}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractResponseToolCalls(OpenAI, data)
	})
}

// FuzzStreamAssembler: arbitrary events must never panic, and the body
// built from them must always parse back.
func FuzzStreamAssembler(f *testing.F) {
	f.Add("", []byte(`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"a","arguments":"{"}}]}}]}`), false)
	f.Add("content_block_start", []byte(`{"index":0,"content_block":{"type":"tool_use","name":"a","input":{}}}`), true)
	f.Add("", []byte(`{"type":"response.output_item.added","item":{"type":"function_call","name":"a"}}`), false)
	f.Fuzz(func(t *testing.T, event string, data []byte, anthropic bool) {
		p := OpenAI
		if anthropic {
			p = Anthropic
		}
		a := NewStreamAssembler(p)
		a.Feed(event, data)
		a.Feed(event, data)
		if _, err := ExtractResponseToolCalls(p, a.ResponseBody()); err != nil {
			t.Fatalf("assembled body does not parse: %v\n%s", err, a.ResponseBody())
		}
	})
}
