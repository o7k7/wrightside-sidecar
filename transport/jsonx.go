package transport

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Model output is attacker-influenced (prompt injection steers what the
// model emits), so tool calls must be read the way the agent's SDK will
// read them, or a call can hide in the difference. Go's struct decoding
// differs from Python's json and JavaScript's JSON.parse in ways that
// matter here: it matches keys case-insensitively and lets a later
// "Choices" overwrite "choices", and it drops a whole object over one
// field of an unexpected type. The helpers below decode one level at a
// time into maps instead: keys match exactly, a duplicate key keeps its
// last value (as in Python and JS), and a bad field only loses that field.

type jobj map[string]json.RawMessage

func asObj(raw json.RawMessage) (jobj, bool) {
	var o jobj
	if json.Unmarshal(raw, &o) != nil || o == nil {
		return nil, false
	}
	return o, true
}

func asArr(raw json.RawMessage) ([]json.RawMessage, bool) {
	var a []json.RawMessage
	if json.Unmarshal(raw, &a) != nil {
		return nil, false
	}
	return a, true
}

func asStr(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// asIndex reads an array index leniently, as the SDKs end up using it: a
// JSON number with no fraction (0 and 0.0 alike) or a numeric string.
func asIndex(raw json.RawMessage) (int, bool) {
	var f float64
	if json.Unmarshal(raw, &f) == nil && f == float64(int(f)) {
		return int(f), true
	}
	if s, ok := asStr(raw); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return n, true
		}
	}
	return 0, false
}

// present reports whether key holds something other than null.
func (o jobj) present(key string) bool {
	raw, ok := o[key]
	return ok && string(raw) != "null"
}

func (o jobj) str(key string) string {
	s, _ := asStr(o[key])
	return s
}

// text returns key as a string when it is one, else its raw JSON text
// (for a field the SDKs would still hand on, like arguments sent as an
// object instead of a string).
func (o jobj) text(key string) string {
	if !o.present(key) {
		return ""
	}
	if s, ok := asStr(o[key]); ok {
		return s
	}
	return string(o[key])
}

// serverSideCalls are Responses API output items the provider executes
// itself: by the time they reach the sidecar there is nothing to stop.
var serverSideCalls = map[string]bool{
	"web_search_call":       true,
	"file_search_call":      true,
	"code_interpreter_call": true,
	"image_generation_call": true,
	"mcp_call":              true,
}

// responsesCall turns a Responses API output item into a ToolCall if it is
// one the agent executes: function_call, custom_tool_call, local_shell_call,
// computer_call, or any other *_call type not known to run server-side.
// Unknown *_call types are included on purpose: a new client-side tool
// type should be checked, not silently skipped.
func responsesCall(item jobj) (ToolCall, bool) {
	typ := item.str("type")
	if !strings.HasSuffix(typ, "_call") || serverSideCalls[typ] {
		return ToolCall{}, false
	}
	id := item.str("call_id")
	if id == "" {
		id = item.str("id")
	}
	tc := ToolCall{ID: id}
	switch typ {
	case "function_call":
		tc.Name = item.str("name")
		tc.Arguments = json.RawMessage(item.text("arguments"))
	case "custom_tool_call":
		tc.Name = item.str("name")
		tc.Arguments = quoteText(item.text("input"))
	default:
		// local_shell_call -> "local_shell", computer_call -> "computer", ...
		tc.Name = strings.TrimSuffix(typ, "_call")
		tc.Arguments = item["action"]
		if len(tc.Arguments) == 0 {
			tc.Arguments, _ = json.Marshal(item)
		}
	}
	return tc, true
}

// quoteText encodes s as a JSON string, so free-form text (a custom tool's
// input, a malformed argument object) can still be scanned as arguments.
func quoteText(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}
