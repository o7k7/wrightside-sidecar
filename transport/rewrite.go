package transport

import "encoding/json"

// RewriteToolResults applies rewrite to every tool result's content in
// body and returns the re-marshaled body plus whether anything changed.
// Unlike ExtractToolResults, this parses into a generic map[string]any
// rather than a narrow struct — a struct projection would silently drop
// any field it doesn't know about (model, temperature, other messages,
// etc.) when re-marshaled, corrupting the request forwarded upstream.
func RewriteToolResults(provider Provider, body []byte, rewrite func(string) (string, bool)) ([]byte, bool, error) {
	switch provider {
	case Anthropic:
		return rewriteAnthropicToolResults(body, rewrite)
	default:
		return rewriteOpenAIToolResults(body, rewrite)
	}
}

func rewriteOpenAIToolResults(body []byte, rewrite func(string) (string, bool)) ([]byte, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return body, false, err
	}

	messages, _ := doc["messages"].([]any)
	changed := false
	for _, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok || msg["role"] != "tool" {
			continue
		}
		content, ok := msg["content"].(string)
		if !ok {
			continue
		}
		if newContent, did := rewrite(content); did {
			msg["content"] = newContent
			changed = true
		}
	}
	if !changed {
		return body, false, nil
	}

	out, err := json.Marshal(doc)
	if err != nil {
		return body, false, err
	}
	return out, true, nil
}

func rewriteAnthropicToolResults(body []byte, rewrite func(string) (string, bool)) ([]byte, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return body, false, err
	}

	messages, _ := doc["messages"].([]any)
	changed := false
	for _, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			continue
		}
		blocks, ok := msg["content"].([]any)
		if !ok {
			continue
		}
		for _, b := range blocks {
			block, ok := b.(map[string]any)
			if !ok || block["type"] != "tool_result" {
				continue
			}
			// content can be a plain string or an array of text blocks
			// (see anthropicResultText); only the simple string form is
			// rewritten in place here.
			content, ok := block["content"].(string)
			if !ok {
				continue
			}
			if newContent, did := rewrite(content); did {
				block["content"] = newContent
				changed = true
			}
		}
	}
	if !changed {
		return body, false, nil
	}

	out, err := json.Marshal(doc)
	if err != nil {
		return body, false, err
	}
	return out, true, nil
}
