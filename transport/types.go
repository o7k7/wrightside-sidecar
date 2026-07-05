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
}

// ExtractToolCalls pulls every tool call out of a chat/messages request
// body. Tool calls appear in conversation history (an assistant message the
// agent already received and is now echoing back along with the tool's
// result) rather than in the live response, so inspecting the request body
// the sidecar already has in hand is enough — no response buffering needed.
func ExtractToolCalls(provider Provider, body []byte) ([]ToolCall, error) {
	switch provider {
	case Anthropic:
		return extractAnthropicToolCalls(body)
	default:
		return extractOpenAIToolCalls(body)
	}
}

// ToolResult is the normalized representation of a tool's output as it
// gets echoed back into conversation history — the data indirect prompt
// injection and data exfiltration detection both need to look at.
type ToolResult struct {
	ID      string
	Content string
}

// ExtractToolResults pulls every tool result out of a chat/messages request
// body, for the same reason ExtractToolCalls does: it's already echoed back
// in history the sidecar has in hand.
func ExtractToolResults(provider Provider, body []byte) ([]ToolResult, error) {
	switch provider {
	case Anthropic:
		return extractAnthropicToolResults(body)
	default:
		return extractOpenAIToolResults(body)
	}
}
