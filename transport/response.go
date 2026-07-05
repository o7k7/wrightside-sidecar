package transport

import "encoding/json"

// ExtractResponseToolCalls pulls tool calls directly out of a non-streaming
// chat completion *response* — the model's own decision for this turn,
// before the agent has had any chance to act on it. This is distinct from
// ExtractToolCalls, which only ever sees a tool call after the agent
// already executed it and echoed it back as request history; this is the
// one point in the pipeline where a tool call is visible before execution.
// Callers must only use this for non-streaming responses: a streaming
// response is already being delivered to the client incrementally by the
// time tool_calls are fully known, so there's nothing to buffer-and-inspect
// without breaking the stream.
func ExtractResponseToolCalls(provider Provider, body []byte) ([]ToolCall, error) {
	switch provider {
	case Anthropic:
		return extractAnthropicResponseToolCalls(body)
	default:
		return extractOpenAIResponseToolCalls(body)
	}
}

type openAIResponse struct {
	Choices []struct {
		Message struct {
			ToolCalls []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
}

func extractOpenAIResponseToolCalls(body []byte) ([]ToolCall, error) {
	var resp openAIResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}

	var calls []ToolCall
	for _, c := range resp.Choices {
		for _, tc := range c.Message.ToolCalls {
			calls = append(calls, ToolCall{
				ID:        tc.ID,
				Name:      tc.Function.Name,
				Arguments: json.RawMessage(tc.Function.Arguments),
			})
		}
	}
	return calls, nil
}

// anthropicResponse mirrors a Messages API response's top-level content
// array — the same content-block shape a request's assistant message
// carries (see anthropicContentBlock), just not nested under "messages".
type anthropicResponse struct {
	Content []anthropicContentBlock `json:"content"`
}

func extractAnthropicResponseToolCalls(body []byte) ([]ToolCall, error) {
	var resp anthropicResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}

	var calls []ToolCall
	for _, b := range resp.Content {
		if b.Type != "tool_use" {
			continue
		}
		calls = append(calls, ToolCall{ID: b.ID, Name: b.Name, Arguments: b.Input})
	}
	return calls, nil
}
