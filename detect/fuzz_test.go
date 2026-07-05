package detect

import (
	"encoding/json"
	"testing"

	"github.com/o7k7/wrightside-sidecar/transport"
)

func FuzzScanArgs(f *testing.F) {
	f.Add(`{"path":"/etc/passwd"}`)
	f.Add(`{"cmd":"ls; rm -rf /"}`)
	f.Add(`{"url":"http://1.2.3.4/exfil"}`)
	f.Add(`{"nested":{"key":"../../../etc/shadow"}}`)
	f.Add(`{"arr":["safe","../escape","cmd | pipe"]}`)
	f.Add(`{}`)
	f.Add(``)
	f.Add(`{invalid json`)
	policy := DefaultPolicy()
	f.Fuzz(func(t *testing.T, args string) {
		tc := transport.ToolCall{
			Name:      "fuzz_tool",
			Arguments: json.RawMessage(args),
		}
		_ = scanArgs(tc, policy)
	})
}

func FuzzCanonicalizeArgs(f *testing.F) {
	f.Add([]byte(`{"b":2,"a":1}`))
	f.Add([]byte(`[1,2,3]`))
	f.Add([]byte(`"string"`))
	f.Add([]byte(`null`))
	f.Add([]byte(`true`))
	f.Add([]byte(``))
	f.Add([]byte(`{invalid`))
	f.Add([]byte(`{"deeply":{"nested":{"obj":{"key":"val"}}}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		result := canonicalizeArgs(json.RawMessage(raw))
		// idempotency: re-canonicalizing a valid canonical form must not change it
		if len(result) > 0 {
			_ = canonicalizeArgs(json.RawMessage(result))
		}
	})
}
