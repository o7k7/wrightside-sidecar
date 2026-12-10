package transport

import (
	"encoding/json"
	"errors"
)

var errNotObject = errors.New("response body is not a JSON object")

// ExtractResponseToolCalls pulls tool calls directly out of a non-streaming
// response — the model's own decision for this turn, before the agent has
// had any chance to act on it. This is distinct from ExtractToolCalls,
// which only ever sees a tool call after the agent already executed it and
// echoed it back as request history; this is the one point in the pipeline
// where a tool call is visible before execution. For a streaming response,
// StreamAssembler.ResponseBody builds an equivalent body from the stream's
// tool-call events.
//
// Every response shape is read, whatever the provider: a gateway can serve
// one provider's API under another's host name, and an agent picks the API
// (Chat Completions or Responses) per request, so the shape is a property
// of the body, not of the upstream. The provider argument is ignored and
// kept only for compatibility.
//
//   - Chat Completions: choices[].message.tool_calls, and the legacy
//     choices[].message.function_call
//   - Responses API: output[] items the agent executes (see responsesCall)
//   - Anthropic Messages: content[] tool_use blocks
//
// Keys are matched exactly, as the SDKs match them (see jsonx.go).
func ExtractResponseToolCalls(_ Provider, body []byte) ([]ToolCall, error) {
	top, ok := asObj(body)
	if !ok {
		return nil, errNotObject
	}

	var calls []ToolCall
	if choices, ok := asArr(top["choices"]); ok {
		for _, raw := range choices {
			c, _ := asObj(raw)
			msg, _ := asObj(c["message"])
			calls = append(calls, chatMessageToolCalls(msg)...)
		}
	}
	if output, ok := asArr(top["output"]); ok {
		for _, raw := range output {
			item, _ := asObj(raw)
			if tc, ok := responsesCall(item); ok {
				calls = append(calls, tc)
			}
		}
	}
	if content, ok := asArr(top["content"]); ok {
		calls = append(calls, anthropicToolUses(content)...)
	}
	return calls, nil
}

// chatMessageToolCalls reads a Chat Completions assistant message's
// tool_calls and legacy function_call. An entry too malformed to read still
// yields a ToolCall (with an empty name), so a policy with an allowlist
// flags it rather than skipping it.
func chatMessageToolCalls(msg jobj) []ToolCall {
	var calls []ToolCall
	if tcs, ok := asArr(msg["tool_calls"]); ok {
		for _, raw := range tcs {
			tc, _ := asObj(raw)
			fn, _ := asObj(tc["function"])
			calls = append(calls, ToolCall{
				ID:        tc.str("id"),
				Name:      fn.str("name"),
				Arguments: json.RawMessage(fn.text("arguments")),
			})
		}
	}
	if msg.present("function_call") {
		fn, _ := asObj(msg["function_call"])
		calls = append(calls, ToolCall{Name: fn.str("name"), Arguments: json.RawMessage(fn.text("arguments"))})
	}
	return calls
}

// anthropicToolUses reads the tool_use blocks of an Anthropic content array.
func anthropicToolUses(content []json.RawMessage) []ToolCall {
	var calls []ToolCall
	for _, raw := range content {
		b, _ := asObj(raw)
		if b.str("type") == "tool_use" {
			calls = append(calls, ToolCall{ID: b.str("id"), Name: b.str("name"), Arguments: b["input"]})
		}
	}
	return calls
}
