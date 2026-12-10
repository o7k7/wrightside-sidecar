// Package transport normalizes OpenAI and Anthropic tool-call schemas into
// a single internal ToolCall struct. This is the seam detection depends on
// (internal/detect never needs to know which provider it's looking at).
package transport

import (
	"encoding/json"
	"strings"
	"time"
)

// Provider identifies which upstream API a request body is shaped for.
type Provider string

const (
	OpenAI    Provider = "openai"
	Anthropic Provider = "anthropic"
)

// DetectProvider infers the provider from the upstream host the sidecar is
// configured to forward to.
func DetectProvider(host string) Provider {
	if strings.Contains(host, "anthropic") {
		return Anthropic
	}
	return OpenAI
}

// ToolCall is the normalized representation of a tool/function invocation,
// regardless of which provider's wire format it came from.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
	SessionID string
	Timestamp time.Time
	// Seq is the item's position in the conversation history it was read
	// from, counted across tool calls and tool results together, so the
	// two can be put back in the order they happened. Zero when the call
	// came from somewhere without a history (a response body).
	Seq int
}

// ExtractToolCalls pulls every tool call out of a chat/messages request
// body. Tool calls appear in conversation history (an assistant message the
// agent already received and is now echoing back along with the tool's
// result) rather than in the live response, so inspecting the request body
// the sidecar already has in hand is enough — no response buffering needed.
//
// The provider argument is ignored and kept only for compatibility: every
// request shape is read (see ExtractHistory, which this is a view of; use
// that directly when both calls and results are needed, to parse once).
func ExtractToolCalls(_ Provider, body []byte) ([]ToolCall, error) {
	h, err := ExtractHistory(body)
	return h.Calls, err
}

// ToolResult is the normalized representation of a tool's output as it
// gets echoed back into conversation history — the data indirect prompt
// injection and data exfiltration detection both need to look at.
type ToolResult struct {
	ID      string
	Content string
	// Seq orders results and tool calls together; see ToolCall.Seq.
	Seq int
}

// ExtractToolResults pulls every tool result out of a chat/messages request
// body, for the same reason ExtractToolCalls does: it's already echoed back
// in history the sidecar has in hand. The provider argument is ignored;
// see ExtractToolCalls.
func ExtractToolResults(_ Provider, body []byte) ([]ToolResult, error) {
	h, err := ExtractHistory(body)
	return h.Results(), err
}
