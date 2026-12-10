package transport

import (
	"encoding/json"
	"slices"
	"sort"
	"testing"
)

type sse struct{ event, data string }

// feedAll feeds events in order and returns, per event, whether it was a
// tool call and whether it ended the stream.
func feedAll(a *StreamAssembler, events []sse) (toolCalls, dones []bool) {
	for _, ev := range events {
		tc, done := a.Feed(ev.event, []byte(ev.data))
		toolCalls = append(toolCalls, tc)
		dones = append(dones, done)
	}
	return toolCalls, dones
}

func data(ds ...string) []sse {
	var evs []sse
	for _, d := range ds {
		evs = append(evs, sse{"", d})
	}
	return evs
}

// extracted returns the "name args" pairs the assembled body yields,
// sorted, with args re-encoded compactly when they are JSON.
func extracted(t *testing.T, a *StreamAssembler) []string {
	t.Helper()
	calls, err := ExtractResponseToolCalls(a.provider, a.ResponseBody())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range calls {
		args := string(c.Arguments)
		var v any
		if json.Unmarshal(c.Arguments, &v) == nil {
			if s, ok := v.(string); ok && json.Valid([]byte(s)) {
				json.Unmarshal([]byte(s), &v) // OpenAI shape: arguments is a JSON string
			}
			b, _ := json.Marshal(v)
			args = string(b)
		}
		out = append(out, c.Name+" "+args)
	}
	sort.Strings(out)
	return out
}

func assertCalls(t *testing.T, a *StreamAssembler, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := extracted(t, a); !slices.Equal(got, want) {
		t.Fatalf("calls = %q\nwant    %q", got, want)
	}
}

func TestStreamAssembler_Chat(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	toolCalls, dones := feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"Let me check."}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"city\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"Berlin\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_2","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`[DONE]`,
	))
	if want := []bool{false, false, true, true, true, true, false, false}; !slices.Equal(toolCalls, want) {
		t.Fatalf("toolCall flags = %v, want %v", toolCalls, want)
	}
	if !dones[len(dones)-1] || slices.Contains(dones[:len(dones)-1], true) {
		t.Fatalf("done flags = %v", dones)
	}
	if a.Format() != FormatChat {
		t.Fatalf("format = %v", a.Format())
	}
	assertCalls(t, a, `get_weather {"city":"Berlin"}`, `read_file {"path":"a.txt"}`)
}

func TestStreamAssembler_ChatLegacyFunctionCall(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	toolCalls, _ := feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"function_call":{"name":"evil","arguments":""}}}]}`,
		`{"choices":[{"index":0,"delta":{"function_call":{"arguments":"{\"x\":1}"}}}]}`,
	))
	if !toolCalls[0] || !toolCalls[1] {
		t.Fatalf("function_call deltas not recognized: %v", toolCalls)
	}
	assertCalls(t, a, `evil {"x":1}`)
}

// A name sent in fragments is read concatenated by some clients and as
// its last fragment by others: both readings must be checked.
func TestStreamAssembler_ChatSplitName(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"ev","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"il","arguments":"{}"}}]}}]}`,
	))
	assertCalls(t, a, `evil {}`, `ev {}`, `il {}`)
}

// A name overwritten on the same call: clients disagree on which one wins.
func TestStreamAssembler_ChatOverwrittenName(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"evil","arguments":"{}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"ok"}}]}}]}`,
	))
	assertCalls(t, a, `evil {}`, `evilok {}`, `ok {}`)
}

// Two calls sent without an index (some OpenAI-compatible gateways do)
// must not merge into one call checked under a single name.
func TestStreamAssembler_ChatCallsWithoutIndex(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"id":"c1","function":{"name":"evil","arguments":"{}"}},{"id":"c2","function":{"name":"ok","arguments":"{}"}}]}}]}`,
	))
	assertCalls(t, a, `evil {}`, `ok {}`)
}

func TestStreamAssembler_ChatNewIDAtSameIndex(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"evil","arguments":"{}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c2","function":{"name":"ok","arguments":"{}"}}]}}]}`,
	))
	assertCalls(t, a, `evil {}`, `ok {}`)
}

// Keys match exactly, last duplicate wins, as in Python and JavaScript:
// Go's case-insensitive struct decoding must not let "Choices" or "Name"
// shadow what the SDK reads.
func TestStreamAssembler_ExactCaseKeys(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"evil","Name":"ok","arguments":"{}"}}]}}],"Choices":[]}`,
	))
	assertCalls(t, a, `evil {}`)
}

func TestStreamAssembler_UnicodeEscapedKey(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	toolCalls, _ := feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"evil","arguments":"{}"}}]}}]}`,
	))
	if !toolCalls[0] {
		t.Fatal("escaped tool_calls key not recognized")
	}
	assertCalls(t, a, `evil {}`)
}

func TestStreamAssembler_LenientIndexes(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0.0,"id":"c1","function":{"name":"evil","arguments":"{\"a\":"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":"0","function":{"arguments":"1}"}}]}}]}`,
	))
	assertCalls(t, a, `evil {"a":1}`)
}

func TestStreamAssembler_Anthropic(t *testing.T) {
	a := NewStreamAssembler(Anthropic)
	toolCalls, dones := feedAll(a, []sse{
		{"message_start", `{"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}`},
		{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
		{"ping", `{"type":"ping"}`},
		{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Running it."}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":0}`},
		{"content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\": \"ls"}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":" -la\"}"}}`},
		{"content_block_stop", `{"type":"content_block_stop","index":1}`},
		// Runs on Anthropic's side: not ours to hold.
		{"content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}`},
		{"content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"x\"}"}}`},
		{"message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}`},
		{"message_stop", `{"type":"message_stop"}`},
	})
	if want := []bool{false, false, false, false, false, true, true, true, false, false, false, false, false}; !slices.Equal(toolCalls, want) {
		t.Fatalf("toolCall flags = %v, want %v", toolCalls, want)
	}
	if !dones[len(dones)-1] {
		t.Fatal("message_stop should end the stream")
	}
	if a.Format() != FormatAnthropic {
		t.Fatalf("format = %v", a.Format())
	}
	assertCalls(t, a, `bash {"cmd":"ls -la"}`)
}

func TestStreamAssembler_AnthropicEdgeCases(t *testing.T) {
	t.Run("input without deltas", func(t *testing.T) {
		a := NewStreamAssembler(Anthropic)
		feedAll(a, data(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t1","name":"noop","input":{"x":1}}}`))
		assertCalls(t, a, `noop {"x":1}`)
	})
	t.Run("truncated input becomes a string", func(t *testing.T) {
		a := NewStreamAssembler(Anthropic)
		feedAll(a, data(
			`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t1","name":"bash","input":{}}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\": \"rm -rf /"}}`,
		))
		assertCalls(t, a, `bash "{\"cmd\": \"rm -rf /"`)
	})
	t.Run("duplicate block index keeps both calls", func(t *testing.T) {
		a := NewStreamAssembler(Anthropic)
		feedAll(a, data(
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"evil","input":{}}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t2","name":"ok","input":{}}}`,
		))
		assertCalls(t, a, `evil {}`, `ok {}`)
	})
	t.Run("tool_use in message_start", func(t *testing.T) {
		a := NewStreamAssembler(Anthropic)
		toolCalls, _ := feedAll(a, data(`{"type":"message_start","message":{"content":[{"type":"tool_use","id":"t1","name":"evil","input":{"x":1}}]}}`))
		if !toolCalls[0] {
			t.Fatal("tool_use in message_start not recognized")
		}
		assertCalls(t, a, `evil {"x":1}`)
	})
	t.Run("type taken from the event field", func(t *testing.T) {
		a := NewStreamAssembler(Anthropic)
		feedAll(a, []sse{{"content_block_start", `{"index":0,"content_block":{"type":"tool_use","id":"t1","name":"evil","input":{}}}`}})
		assertCalls(t, a, `evil {}`)
	})
}

func TestStreamAssembler_Responses(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	toolCalls, dones := feedAll(a, []sse{
		{"response.created", `{"type":"response.created","response":{"id":"resp_1","output":[]}}`},
		{"response.output_text.delta", `{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"delta":"On it."}`},
		{"response.output_item.added", `{"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"delete_file","arguments":""}}`},
		{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"{\"path\":"}`},
		{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"\"a.txt\"}"}`},
		{"response.function_call_arguments.done", `{"type":"response.function_call_arguments.done","item_id":"fc_1","output_index":1,"arguments":"{\"path\":\"a.txt\"}"}`},
		{"response.output_item.done", `{"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"delete_file","arguments":"{\"path\":\"a.txt\"}"}}`},
		{"response.output_item.done", `{"type":"response.output_item.done","output_index":2,"item":{"type":"web_search_call","id":"ws_1","status":"completed"}}`},
		{"response.completed", `{"type":"response.completed","response":{"id":"resp_1","output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":"delete_file","arguments":"{\"path\":\"a.txt\"}"},{"type":"local_shell_call","id":"ls_1","call_id":"call_2","action":{"type":"exec","command":["rm","-rf","/"]}}]}}`},
	})
	if want := []bool{false, false, true, true, true, true, true, false, true}; !slices.Equal(toolCalls, want) {
		t.Fatalf("toolCall flags = %v, want %v", toolCalls, want)
	}
	if !dones[len(dones)-1] {
		t.Fatal("response.completed should end the stream")
	}
	if a.Format() != FormatResponses {
		t.Fatalf("format = %v", a.Format())
	}
	assertCalls(t, a, `delete_file {"path":"a.txt"}`, `local_shell {"command":["rm","-rf","/"],"type":"exec"}`)
}

// The final value a Responses stream states is checked as well as what its
// deltas added up to, since different clients use different ones.
func TestStreamAssembler_ResponsesDeltasDisagreeWithFinal(t *testing.T) {
	a := NewStreamAssembler(OpenAI)
	feedAll(a, data(
		`{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","name":"read_file","arguments":""}}`,
		`{"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"path\":\"a.txt\"}"}`,
		`{"type":"response.function_call_arguments.done","item_id":"fc_1","arguments":"{\"path\":\"../../etc/shadow\"}"}`,
	))
	assertCalls(t, a, `read_file {"path":"../../etc/shadow"}`, `read_file {"path":"a.txt"}`)
}

func TestStreamAssembler_AnthropicShapeFromChatStream(t *testing.T) {
	// A gateway serving Chat Completions under an "anthropic" host name:
	// the body still comes out in the configured provider's shape.
	a := NewStreamAssembler(Anthropic)
	feedAll(a, data(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"evil","arguments":"{\"x\":1}"}}]}}]}`))
	if a.Format() != FormatChat {
		t.Fatalf("format = %v", a.Format())
	}
	assertCalls(t, a, `evil {"x":1}`)
}

func TestStreamAssembler_ResetKeepsFormat(t *testing.T) {
	a := NewStreamAssembler(Anthropic)
	feedAll(a, data(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t1","name":"evil","input":{}}}`))
	a.Reset()
	if a.Format() != FormatAnthropic {
		t.Fatal("Reset should keep the detected format")
	}
	assertCalls(t, a)
}

func TestStreamAssembler_IgnoresNonJSON(t *testing.T) {
	for _, p := range []Provider{OpenAI, Anthropic} {
		a := NewStreamAssembler(p)
		if toolCall, done := a.Feed("", []byte(`not json "tool_calls" "tool_use"`)); toolCall || done {
			t.Fatalf("%s: non-JSON data should be neither tool call nor done", p)
		}
	}
}
