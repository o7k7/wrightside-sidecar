package transport

import (
	"bytes"
	"encoding/json"
	"strings"
)

// StreamFormat is the wire format a stream turned out to use, recognized
// from its events rather than assumed from the upstream host.
type StreamFormat int

const (
	FormatUnknown   StreamFormat = iota
	FormatChat                   // OpenAI Chat Completions chunks
	FormatResponses              // OpenAI Responses API events
	FormatAnthropic              // Anthropic Messages events
)

// StreamAssembler rebuilds the tool calls a streamed (SSE) response
// carries, one event at a time, so they can be checked before the agent
// receives them. The agent can't execute a streamed tool call until its
// arguments are complete anyway, so holding back only the tool-call events
// until the stream ends costs the agent no time while text keeps streaming
// as usual (see proxy/gate.go).
//
// It recognizes all three formats from the events themselves: Chat
// Completions tool_calls (and the legacy function_call) deltas, Responses
// API client-side *_call items, and Anthropic tool_use blocks. Tool calls
// the provider runs itself (Anthropic server_tool_use, Responses
// web_search_call and the like) aren't tracked: there's nothing left to
// stop by the time they reach the sidecar.
//
// Where SDKs could read a stream more than one way, every reading is kept:
// a tool name sent in fragments is checked concatenated (openai-python),
// as its first fragment (clients that keep the first, like the Vercel AI
// SDK) and as its last (clients that overwrite), and Responses arguments
// both as streamed deltas and as the final stated value. Official APIs
// send a name whole, once; only a nonstandard upstream splitting a name
// legitimately could see a false positive from this. ResponseBody
// emits one tool call per reading, so a policy check passes only if every
// reading passes.
type StreamAssembler struct {
	provider Provider
	format   StreamFormat

	calls    []*streamedCall
	chat     map[chatKey]*streamedCall // Chat: (choice, tool index) -> call
	chatLast map[int]*streamedCall     // Chat: choice -> latest call
	blocks   map[int]*streamedCall     // Anthropic: content block index -> call
	items    map[string]*streamedCall  // Responses: item id -> call
	outputs  map[int]*streamedCall     // Responses: output_index -> call
}

type chatKey struct{ choice, index int }

type streamedCall struct {
	id        string
	fragments []string // Chat name deltas, which SDKs concatenate
	names     []string // complete names stated by the stream
	args      strings.Builder
	finals    []string        // complete arguments stated by the stream
	initial   json.RawMessage // Anthropic content_block_start input
	freeText  bool            // arguments are plain text (custom tool input)
}

// NewStreamAssembler returns an assembler whose ResponseBody is shaped for
// provider (what that provider's non-streaming responses look like).
func NewStreamAssembler(provider Provider) *StreamAssembler {
	a := &StreamAssembler{provider: provider}
	a.Reset()
	return a
}

// Reset forgets every tool call seen so far, keeping the detected format:
// used once a stream's tool calls have been decided, so anything after the
// end marker is checked afresh.
func (a *StreamAssembler) Reset() {
	a.calls = nil
	a.chat = map[chatKey]*streamedCall{}
	a.chatLast = map[int]*streamedCall{}
	a.blocks = map[int]*streamedCall{}
	a.items = map[string]*streamedCall{}
	a.outputs = map[int]*streamedCall{}
}

// Format reports which wire format the stream has shown so far.
func (a *StreamAssembler) Format() StreamFormat { return a.format }

// Feed consumes one SSE event: its event: field (may be empty) and its
// data payload. toolCall reports whether the event carries any part of a
// client-side tool call, done whether it ends the stream (Chat's [DONE],
// Responses' response.completed/failed/incomplete, Anthropic's
// message_stop). Data that isn't a JSON object is neither.
func (a *StreamAssembler) Feed(event string, data []byte) (toolCall, done bool) {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("[DONE]")) {
		return false, true
	}
	if !maybeToolRelated(data) {
		return false, false
	}
	top, ok := asObj(data)
	if !ok {
		return false, false
	}
	typ := top.str("type")
	if typ == "" {
		// The Anthropic SDKs take a missing type from the event: field.
		typ = event
	}
	switch {
	case top.present("choices"):
		return a.feedChat(top), false
	case strings.HasPrefix(typ, "response."):
		return a.feedResponses(typ, top)
	default:
		return a.feedAnthropic(typ, top)
	}
}

// maybeToolRelated is a cheap pre-filter so plain text deltas, most of a
// stream, skip JSON parsing. Anything that might be a tool call or an end
// marker passes, including any event with a \u escape, since an escaped
// key or value can't be matched as raw bytes.
func maybeToolRelated(data []byte) bool {
	for _, s := range []string{`_call`, `tool_use`, `input_json_delta`, `message_stop`, `response.`, `\u`} {
		if bytes.Contains(data, []byte(s)) {
			return true
		}
	}
	return false
}

func (a *StreamAssembler) feedChat(top jobj) bool {
	choices, _ := asArr(top["choices"])
	found := false
	for _, raw := range choices {
		c, _ := asObj(raw)
		ci, _ := asIndex(c["index"])
		delta, _ := asObj(c["delta"])

		if delta.present("tool_calls") {
			found = true
			tcs, ok := asArr(delta["tool_calls"])
			if !ok {
				// Unreadable: check it as a nameless call rather than skip it.
				a.newCall()
			}
			for _, r := range tcs {
				tc, _ := asObj(r)
				idx, hasIdx := asIndex(tc["index"])
				call := a.chatCall(ci, idx, hasIdx, tc.str("id"))
				fn, _ := asObj(tc["function"])
				if name := fn.str("name"); name != "" {
					call.fragments = append(call.fragments, name)
				}
				call.args.WriteString(fn.text("arguments"))
			}
		}
		if delta.present("function_call") {
			found = true
			fn, _ := asObj(delta["function_call"])
			call := a.chatCall(ci, -1, true, "")
			if name := fn.str("name"); name != "" {
				call.fragments = append(call.fragments, name)
			}
			call.args.WriteString(fn.text("arguments"))
		}
	}
	if found {
		a.format = FormatChat
	}
	return found
}

// chatCall finds the call a tool_calls delta continues, or starts one. A
// delta normally names its call by index; a new id at a known index, or
// any id on a delta without an index, starts a new call, so two calls are
// never merged into one and checked under a single name.
func (a *StreamAssembler) chatCall(choice, index int, hasIndex bool, id string) *streamedCall {
	cur := a.chatLast[choice]
	if hasIndex {
		k := chatKey{choice, index}
		cur = a.chat[k]
		if cur == nil || (id != "" && cur.id != "" && id != cur.id) {
			cur = a.newCall()
			a.chat[k] = cur
		}
	} else if cur == nil || (id != "" && id != cur.id) {
		cur = a.newCall()
	}
	if cur.id == "" {
		cur.id = id
	}
	a.chatLast[choice] = cur
	return cur
}

func (a *StreamAssembler) feedResponses(typ string, top jobj) (bool, bool) {
	switch typ {
	case "response.output_item.added", "response.output_item.done":
		item, _ := asObj(top["item"])
		if !a.responsesItem(top, item, typ == "response.output_item.done") {
			return false, false
		}
	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		a.responsesRef(top).args.WriteString(top.text("delta"))
	case "response.function_call_arguments.done":
		call := a.responsesRef(top)
		call.finals = append(call.finals, top.text("arguments"))
	case "response.custom_tool_call_input.done":
		call := a.responsesRef(top)
		call.freeText = true
		call.finals = append(call.finals, top.text("input"))
	case "response.completed", "response.failed", "response.incomplete":
		// The final response restates every output item, and it's what
		// agents built on it (OpenAI Agents SDK) actually execute.
		resp, _ := asObj(top["response"])
		output, _ := asArr(resp["output"])
		found := false
		for _, raw := range output {
			item, _ := asObj(raw)
			if a.responsesItem(nil, item, true) {
				found = true
			}
		}
		return found, true
	default:
		return false, false
	}
	a.format = FormatResponses
	return true, false
}

// responsesItem records a Responses output item if it's a client-side
// call. final marks an item stated in full (output_item.done or the final
// response), whose arguments are checked as given.
func (a *StreamAssembler) responsesItem(ev, item jobj, final bool) bool {
	tc, ok := responsesCall(item)
	if !ok {
		return false
	}
	a.format = FormatResponses
	id := item.str("id")
	call := a.items[id]
	if call == nil || id == "" {
		call = a.newCall()
		if id != "" {
			a.items[id] = call
		}
	}
	if idx, ok := asIndex(ev["output_index"]); ok {
		a.outputs[idx] = call
	}
	if call.id == "" {
		call.id = tc.ID
	}
	call.names = append(call.names, tc.Name)
	call.freeText = item.str("type") == "custom_tool_call"
	if final || len(tc.Arguments) > 0 && string(tc.Arguments) != `""` {
		args := string(tc.Arguments)
		if call.freeText {
			args = item.text("input")
		}
		if args != "" {
			call.finals = append(call.finals, args)
		}
	}
	return true
}

// responsesRef finds the call an argument event refers to, by item_id or
// output_index. One we haven't seen announced is still tracked (nameless)
// so its arguments are checked.
func (a *StreamAssembler) responsesRef(ev jobj) *streamedCall {
	if call := a.items[ev.str("item_id")]; call != nil {
		return call
	}
	if idx, ok := asIndex(ev["output_index"]); ok {
		if call := a.outputs[idx]; call != nil {
			return call
		}
		call := a.newCall()
		a.outputs[idx] = call
		return call
	}
	return a.newCall()
}

func (a *StreamAssembler) feedAnthropic(typ string, top jobj) (bool, bool) {
	switch typ {
	case "message_start":
		// The SDKs start the message from this event's content, so a
		// tool_use placed here reaches the agent like any other.
		msg, _ := asObj(top["message"])
		content, _ := asArr(msg["content"])
		found := false
		for _, tc := range anthropicToolUses(content) {
			call := a.newCall()
			call.id = tc.ID
			call.names = append(call.names, tc.Name)
			call.initial = tc.Arguments
			found = true
		}
		if found {
			a.format = FormatAnthropic
		}
		return found, false
	case "content_block_start":
		cb, _ := asObj(top["content_block"])
		if cb.str("type") != "tool_use" {
			return false, false
		}
		idx, _ := asIndex(top["index"])
		// Always a new call, even for a repeated index: the SDKs keep both.
		call := a.newCall()
		a.blocks[idx] = call
		call.id = cb.str("id")
		call.names = append(call.names, cb.str("name"))
		call.initial = cb["input"]
		a.format = FormatAnthropic
		return true, false
	case "content_block_delta":
		d, _ := asObj(top["delta"])
		if d.str("type") != "input_json_delta" {
			return false, false
		}
		idx, _ := asIndex(top["index"])
		call := a.blocks[idx]
		if call == nil {
			// A delta for a block we aren't tracking, e.g. server_tool_use.
			return false, false
		}
		call.args.WriteString(d.str("partial_json"))
		return true, false
	case "message_stop":
		return false, true
	}
	return false, false
}

func (a *StreamAssembler) newCall() *streamedCall {
	c := &streamedCall{}
	a.calls = append(a.calls, c)
	return c
}

// nameVariants is every name an SDK could end up with for c.
func (c *streamedCall) nameVariants() []string {
	var v []string
	if n := len(c.fragments); n > 0 {
		v = append(v, strings.Join(c.fragments, ""), c.fragments[0], c.fragments[n-1])
	}
	v = append(v, c.names...)
	return dedupe(v, "")
}

// argVariants is every argument text an SDK could end up with for c.
func (c *streamedCall) argVariants() []string {
	var v []string
	switch {
	case c.args.Len() > 0:
		v = append(v, c.args.String())
	case len(c.initial) > 0:
		v = append(v, string(c.initial))
	}
	v = append(v, c.finals...)
	return dedupe(v, "")
}

func dedupe(v []string, empty string) []string {
	seen := map[string]bool{}
	out := v[:0]
	for _, s := range v {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		out = append(out, empty)
	}
	return out
}

// ResponseBody returns the tool calls assembled so far as a non-streaming
// response body of the assembler's provider (Chat Completions
// choices[].message.tool_calls, or Anthropic content[] tool_use blocks),
// one tool call per possible reading (see StreamAssembler). A stream cut
// off mid-arguments still yields its partial arguments, so whatever
// arrived can be checked.
func (a *StreamAssembler) ResponseBody() []byte {
	type variant struct {
		id, name, args string
		freeText       bool
	}
	var vs []variant
	for _, c := range a.calls {
		for _, name := range c.nameVariants() {
			for _, args := range c.argVariants() {
				vs = append(vs, variant{c.id, name, args, c.freeText})
			}
		}
	}

	if a.provider == Anthropic {
		content := []map[string]any{}
		for _, v := range vs {
			input := jsonOrText(v.args)
			if v.freeText {
				input = quoteText(v.args)
			}
			content = append(content, map[string]any{"type": "tool_use", "id": v.id, "name": v.name, "input": input})
		}
		body, _ := json.Marshal(map[string]any{"content": content})
		return body
	}

	toolCalls := []map[string]any{}
	for _, v := range vs {
		args := v.args
		if v.freeText {
			args = string(quoteText(v.args))
		}
		toolCalls = append(toolCalls, map[string]any{
			"id": v.id, "type": "function",
			"function": map[string]string{"name": v.name, "arguments": args},
		})
	}
	body, _ := json.Marshal(map[string]any{
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"tool_calls": toolCalls}}},
	})
	return body
}

// jsonOrText returns s as raw JSON if it is valid JSON, else as a JSON
// string (a stream cut off mid-object), so argument scanning still sees
// its text. Empty becomes {}.
func jsonOrText(s string) json.RawMessage {
	if strings.TrimSpace(s) == "" {
		return json.RawMessage(`{}`)
	}
	if json.Valid([]byte(s)) {
		return json.RawMessage(s)
	}
	return quoteText(s)
}
