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
		if newContent, did := rewriteContent(msg["content"], rewrite); did {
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
			if newContent, did := rewriteContent(block["content"], rewrite); did {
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

// rewriteContent applies rewrite to a tool result's content in either of
// the forms it comes in: a plain string, or a list of parts, where each
// text part is rewritten on its own. It returns the new content and
// whether anything changed.
func rewriteContent(content any, rewrite func(string) (string, bool)) (any, bool) {
	switch c := content.(type) {
	case string:
		return rewrite(c)
	case []any:
		changed := false
		for _, p := range c {
			part, ok := p.(map[string]any)
			if !ok {
				continue
			}
			text, ok := part["text"].(string)
			if !ok {
				continue
			}
			if newText, did := rewrite(text); did {
				part["text"] = newText
				changed = true
			}
		}
		return c, changed
	}
	return content, false
}
