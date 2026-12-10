package transport

import (
	"strings"
	"testing"
)

func fp(t *testing.T, body string) string {
	t.Helper()
	got, ok := ConversationFingerprint([]byte(body))
	if !ok {
		t.Fatalf("no fingerprint for %s", body)
	}
	return got
}

func TestConversationFingerprint_StableAcrossTurns(t *testing.T) {
	turn1 := `{"model":"m","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"plan my trip to Kiel"}]}`
	turn2 := `{"model":"m","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"plan my trip to Kiel"},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"search","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":"ferry at 9"},{"role":"user","content":"book it"}]}`
	other := `{"model":"m","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"plan my trip to Rostock"}]}`

	if fp(t, turn1) != fp(t, turn2) {
		t.Fatal("two turns of one conversation got different fingerprints")
	}
	if fp(t, turn1) == fp(t, other) {
		t.Fatal("two different conversations got the same fingerprint")
	}
}

// A cache marker moving between blocks from one turn to the next changes
// the bytes of the first message but not what it says.
func TestConversationFingerprint_IgnoresCacheMarkers(t *testing.T) {
	turn1 := `{"max_tokens":10,"messages":[{"role":"user","content":[{"type":"text","text":"summarise the repo","cache_control":{"type":"ephemeral"}}]}]}`
	turn2 := `{"max_tokens":10,"messages":[{"role":"user","content":[{"type":"text","text":"summarise the repo"}]},{"role":"assistant","content":[{"type":"text","text":"ok"}]},{"role":"user","content":[{"type":"text","text":"go on","cache_control":{"type":"ephemeral"}}]}]}`
	asString := `{"max_tokens":10,"messages":[{"role":"user","content":"summarise the repo"}]}`
	if fp(t, turn1) != fp(t, turn2) || fp(t, turn1) != fp(t, asString) {
		t.Fatal("the same opening message got different fingerprints")
	}
}

func TestConversationFingerprint_ResponsesAPI(t *testing.T) {
	a := fp(t, `{"model":"m","input":"hello there"}`)
	b := fp(t, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"hello there"}]},{"type":"function_call","call_id":"c","name":"n","arguments":"{}"}]}`)
	c := fp(t, `{"model":"m","input":"something else"}`)
	if a != b {
		t.Fatal("string and list forms of the same opening input differ")
	}
	if a == c {
		t.Fatal("different inputs share a fingerprint")
	}
}

// Only the start of the body is read, so a body cut off after the first
// user message (or one with megabytes after it) still yields the same answer.
func TestConversationFingerprint_ReadsOnlyThePrefix(t *testing.T) {
	head := `{"messages":[{"role":"user","content":"start here"},`
	full := head + `{"role":"assistant","content":"` + strings.Repeat("x", 1<<20) + `"}]}`
	cut := head + `{"role":"assistant","content":"unterminated`
	if fp(t, full) != fp(t, cut) {
		t.Fatal("fingerprint depends on what follows the first user message")
	}
}

func TestConversationFingerprint_None(t *testing.T) {
	for _, body := range []string{
		``, `not json`, `[]`, `{}`, `{"model":"m"}`,
		`{"messages":[]}`, `{"messages":"x"}`, `{"messages":{"role":"user"}}`,
		`{"messages":[{"role":"assistant","content":"hi"}]}`,
		`{"input":["embed this","and this"],"model":"e"}`,
	} {
		if got, ok := ConversationFingerprint([]byte(body)); ok {
			t.Errorf("%q: got fingerprint %s, want none", body, got)
		}
	}
}

func FuzzConversationFingerprint(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	f.Add([]byte(`{"input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}]}`))
	f.Add([]byte(`{"input":"hi","messages":7}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ConversationFingerprint(data)
	})
}
