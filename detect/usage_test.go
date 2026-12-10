package detect

import "testing"

func TestExtractUsage(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
		ok   bool
	}{
		{"chat completions, flat", `{"id":"x","usage":{"prompt_tokens":9,"completion_tokens":12,"total_tokens":21}}`, 21, true},
		// The shape real responses have: nested detail objects inside usage.
		{"chat completions, nested details", `{"id":"x","usage":{"prompt_tokens":9,"completion_tokens":12,"total_tokens":21,"prompt_tokens_details":{"cached_tokens":0,"audio_tokens":0},"completion_tokens_details":{"reasoning_tokens":0}}}`, 21, true},
		{"responses api", `{"id":"r","usage":{"input_tokens":30,"input_tokens_details":{"cached_tokens":0},"output_tokens":10,"output_tokens_details":{"reasoning_tokens":4},"total_tokens":40}}`, 40, true},
		{"anthropic with cache", `{"id":"m","usage":{"input_tokens":10,"cache_creation_input_tokens":200,"cache_read_input_tokens":5000,"cache_creation":{"ephemeral_5m_input_tokens":200,"ephemeral_1h_input_tokens":0},"output_tokens":7,"service_tier":"standard"}}`, 5217, true},
		{"anthropic stream", "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":50,\"output_tokens\":1}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":40}}\n\n", 190, true},
		{"openai stream", "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2,\"total_tokens\":7,\"prompt_tokens_details\":{\"cached_tokens\":0}}}\n\ndata: [DONE]\n\n", 7, true},
		{"usage null only", `{"choices":[],"usage":null}`, 0, false},
		{"none", `{"choices":[]}`, 0, false},
		{"cut off mid-object", `{"usage":{"prompt_tokens":9,"compl`, 0, false},
		// Model text can't pose as usage: inside a JSON string the quotes are escaped.
		{"usage inside text", `{"choices":[{"message":{"content":"\"usage\": {\"total_tokens\": 999999}"}}],"usage":{"total_tokens":3}}`, 3, true},
	}
	for _, c := range cases {
		u, ok := extractUsage([]byte(c.body))
		if ok != c.ok || u.total() != c.want {
			t.Errorf("%s: got total=%d ok=%v, want total=%d ok=%v", c.name, u.total(), ok, c.want, c.ok)
		}
	}
}
