package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// History is what a request body says has already happened in a
// conversation: the tool calls the agent ran, the results it got back, and
// what the user wrote. Every agent request carries all of it again, so one
// body holds the whole conversation up to that turn.
//
// Calls is filled eagerly (tool calls are small). Results and UserText
// decode their text only when asked: a tier1-only sidecar never needs
// either, and tool results are where the bulk of a long conversation's
// bytes sit.
type History struct {
	Calls []ToolCall

	results     []rawItem
	resultsDone bool
	resultsOut  []ToolResult

	user     []json.RawMessage
	userDone bool
	userOut  string
}

type rawItem struct {
	id      string
	seq     int
	content json.RawMessage
}

// historyMessage holds the fields of a chat message that carry tool calls
// or results. content and arguments stay raw because their type varies: a
// plain string, a list of parts (any message with an image, and some SDKs
// for plain text too), an object, or null. Declaring them as string would
// make one such message fail the whole body.
type historyMessage struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content"`
	ToolCallID string          `json:"tool_call_id"`
	ToolCalls  []struct {
		ID       string `json:"id"`
		Function struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
	FunctionCall *struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function_call"`
}

// contentBlock is one entry of a list-style content: an Anthropic block
// (text, tool_use, tool_result) or an OpenAI content part (text,
// input_text, output_text; other part types carry nothing read here).
type contentBlock struct {
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	Text      string          `json:"text"`
}

// ExtractHistory reads a request body once and returns the conversation
// history in it. Every request shape is read, whatever the provider (the
// same reasoning as ExtractResponseToolCalls: the shape belongs to the
// body, not to the upstream):
//
//   - Chat Completions: messages[].tool_calls, the legacy function_call,
//     and "tool"/"function" role messages
//   - Anthropic Messages: tool_use and tool_result blocks in
//     messages[].content
//   - Responses API: input[] items (function_call and the other
//     client-side *_call types, and their *_call_output items)
//
// A field of an unexpected type loses only that field: the rest of the
// body is still read. The returned error is non-nil only when the body is
// not JSON at all; the History is never nil.
func ExtractHistory(body []byte) (*History, error) {
	h := &History{}
	var doc struct {
		Messages []historyMessage `json:"messages"`
		Input    json.RawMessage  `json:"input"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		// A type mismatch still leaves every other field decoded (the
		// decoder keeps going and reports the first mismatch at the end),
		// so only a body that isn't valid JSON is given up on.
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			return h, err
		}
	}

	seq := 0
	next := func() int { seq++; return seq }

	for _, m := range doc.Messages {
		for _, tc := range m.ToolCalls {
			h.Calls = append(h.Calls, ToolCall{
				ID:        tc.ID,
				Name:      tc.Function.Name,
				Arguments: argumentText(tc.Function.Arguments),
				Seq:       next(),
			})
		}
		if m.FunctionCall != nil {
			h.Calls = append(h.Calls, ToolCall{
				Name:      m.FunctionCall.Name,
				Arguments: argumentText(m.FunctionCall.Arguments),
				Seq:       next(),
			})
		}
		if m.Role == "tool" || m.Role == "function" {
			h.results = append(h.results, rawItem{id: m.ToolCallID, seq: next(), content: m.Content})
			continue
		}
		for _, b := range toolBlocks(m.Content) {
			switch b.Type {
			case "tool_use":
				h.Calls = append(h.Calls, ToolCall{ID: b.ID, Name: b.Name, Arguments: b.Input, Seq: next()})
			case "tool_result":
				h.results = append(h.results, rawItem{id: b.ToolUseID, seq: next(), content: b.Content})
			}
		}
		if m.Role == "user" {
			h.user = append(h.user, m.Content)
		}
	}

	if items, ok := asArr(doc.Input); ok {
		for _, raw := range items {
			item, ok := asObj(raw)
			if !ok {
				continue
			}
			if tc, ok := responsesCall(item); ok {
				tc.Seq = next()
				h.Calls = append(h.Calls, tc)
				continue
			}
			if strings.HasSuffix(item.str("type"), "_call_output") {
				h.results = append(h.results, rawItem{id: item.str("call_id"), seq: next(), content: item["output"]})
				continue
			}
			if item.str("role") == "user" {
				h.user = append(h.user, item["content"])
			}
		}
	} else if firstByte(doc.Input) == '"' {
		h.user = append(h.user, doc.Input)
	}

	return h, nil
}

// Results returns the tool results in the history, in conversation order.
func (h *History) Results() []ToolResult {
	if !h.resultsDone {
		h.resultsDone = true
		for _, r := range h.results {
			h.resultsOut = append(h.resultsOut, ToolResult{ID: r.id, Content: contentText(r.content), Seq: r.seq})
		}
	}
	return h.resultsOut
}

// UserText returns everything the user wrote in the conversation, one
// message per line. Tool results sent in a user turn are not part of it.
func (h *History) UserText() string {
	if !h.userDone {
		h.userDone = true
		var sb strings.Builder
		for _, raw := range h.user {
			if t := contentText(raw); t != "" {
				sb.WriteString(t)
				sb.WriteByte('\n')
			}
		}
		h.userOut = sb.String()
	}
	return h.userOut
}

func firstByte(raw json.RawMessage) byte {
	for _, c := range raw {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return c
	}
	return 0
}

// contentBlocks decodes a list-style content. A string, null or object
// content has no blocks.
func contentBlocks(raw json.RawMessage) []contentBlock {
	if firstByte(raw) != '[' {
		return nil
	}
	var blocks []contentBlock
	_ = json.Unmarshal(raw, &blocks) // a bad block loses only itself
	return blocks
}

var (
	toolUseMark    = []byte("tool_use")
	toolResultMark = []byte("tool_result")
)

// toolBlocks returns a list-style content's blocks when it can hold a
// tool_use or tool_result block, and nothing otherwise. Decoding a list
// means scanning all of it again, and the lists that are large are the
// ones carrying images, which hold neither; a plain byte search for the
// two type names is far cheaper than that second scan and rules them out.
func toolBlocks(raw json.RawMessage) []contentBlock {
	if !bytes.Contains(raw, toolUseMark) && !bytes.Contains(raw, toolResultMark) {
		return nil
	}
	return contentBlocks(raw)
}

// contentText flattens a content value to text: a string as it is, a list
// of parts as the concatenation of its text parts. Anything else is empty.
func contentText(raw json.RawMessage) string {
	switch firstByte(raw) {
	case '"':
		s, _ := asStr(raw)
		return s
	case '[':
		var sb strings.Builder
		for _, b := range contentBlocks(raw) {
			switch b.Type {
			case "text", "input_text", "output_text":
				sb.WriteString(b.Text)
			}
		}
		return sb.String()
	}
	return ""
}

// argumentText normalizes a tool call's arguments. Chat Completions sends
// them as a JSON document inside a string; that document is what gets
// scanned. Arguments sent as an object are kept as they are.
func argumentText(raw json.RawMessage) json.RawMessage {
	switch firstByte(raw) {
	case 0, 'n':
		return nil
	case '"':
		s, _ := asStr(raw)
		return json.RawMessage(s)
	}
	return raw
}
