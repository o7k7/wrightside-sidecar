package transport

import "testing"

func FuzzExtractOpenAIToolCalls(f *testing.F) {
	f.Add([]byte(`{"messages":[]}`))
	f.Add([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"/etc/passwd\"}"}}]}]}`))
	f.Add([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"id":"c2","type":"function","function":{"name":"bash","arguments":"{\"cmd\":\"ls; rm -rf /\"}"}}]}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractToolCalls(OpenAI, data)
	})
}

func FuzzExtractOpenAIToolResults(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"tool","tool_call_id":"c1","content":"ok"}]}`))
	f.Add([]byte(`{"messages":[{"role":"tool","tool_call_id":"","content":""}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractToolResults(OpenAI, data)
	})
}

func FuzzExtractAnthropicToolCalls(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"bash","input":{"cmd":"ls"}}]}]}`))
	f.Add([]byte(`{"messages":[{"role":"assistant","content":"plain string"}]}`))
	f.Add([]byte(`{"messages":[]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractToolCalls(Anthropic, data)
	})
}

func FuzzExtractAnthropicToolResults(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"output"}]}]}`))
	f.Add([]byte(`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"output"}]}]}]}`))
	f.Add([]byte(`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":null}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ExtractToolResults(Anthropic, data)
	})
}
