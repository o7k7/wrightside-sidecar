package transport

import (
	"encoding/json"
	"strings"
)

// anthropicRequest mirrors the parts of a Messages API request body we
// care about. Anthropic represents tool calls as "tool_use" blocks inside
// an assistant message's content array, rather than a separate field.
type anthropicRequest struct {
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
}

type anthropicContentBlock struct {
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
}

func extractAnthropicToolCalls(body []byte) ([]ToolCall, error) {
	var req anthropicRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}

	var calls []ToolCall
	for _, msg := range req.Messages {
		// content can be a plain string (no tool use) or an array of
		// content blocks; only the array form can carry tool_use blocks.
		var blocks []anthropicContentBlock
		if err := json.Unmarshal(msg.Content, &blocks); err != nil {
			continue
		}
		for _, b := range blocks {
			if b.Type != "tool_use" {
				continue
			}
			calls = append(calls, ToolCall{
				ID:        b.ID,
				Name:      b.Name,
				Arguments: b.Input,
			})
		}
	}
	return calls, nil
}

func extractAnthropicToolResults(body []byte) ([]ToolResult, error) {
	var req anthropicRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}

	var results []ToolResult
	for _, msg := range req.Messages {
		var blocks []anthropicContentBlock
		if err := json.Unmarshal(msg.Content, &blocks); err != nil {
			continue
		}
		for _, b := range blocks {
			if b.Type != "tool_result" {
				continue
			}
			results = append(results, ToolResult{ID: b.ToolUseID, Content: anthropicResultText(b.Content)})
		}
	}
	return results, nil
}

// anthropicResultText unwraps a tool_result's content, which can be either
// a plain string or an array of {type: "text", text: "..."} blocks.
func anthropicResultText(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}

	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return ""
	}
	var sb strings.Builder
	for _, b := range blocks {
		if b.Type == "text" {
			sb.WriteString(b.Text)
		}
	}
	return sb.String()
}
