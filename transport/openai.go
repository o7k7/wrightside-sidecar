package transport

import "encoding/json"

// openAIRequest mirrors the parts of a Chat Completions request body we
// care about: messages[].tool_calls (an assistant message recording a tool
// invocation the agent already executed) and "tool"-role messages (that
// tool's output, echoed back into the conversation).
type openAIRequest struct {
	Messages []struct {
		Role       string `json:"role"`
		Content    string `json:"content"`
		ToolCallID string `json:"tool_call_id"`
		ToolCalls  []struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Function struct {
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"function"`
		} `json:"tool_calls"`
	} `json:"messages"`
}

func extractOpenAIToolCalls(body []byte) ([]ToolCall, error) {
	var req openAIRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}

	var calls []ToolCall
	for _, msg := range req.Messages {
		for _, tc := range msg.ToolCalls {
			calls = append(calls, ToolCall{
				ID:        tc.ID,
				Name:      tc.Function.Name,
				Arguments: json.RawMessage(tc.Function.Arguments),
			})
		}
	}
	return calls, nil
}

func extractOpenAIToolResults(body []byte) ([]ToolResult, error) {
	var req openAIRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}

	var results []ToolResult
	for _, msg := range req.Messages {
		if msg.Role != "tool" {
			continue
		}
		results = append(results, ToolResult{ID: msg.ToolCallID, Content: msg.Content})
	}
	return results, nil
}
