package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// FuzzGatePassthrough checks the gate's core promise on arbitrary input:
// when nothing is blocked, the client gets exactly the bytes the provider
// sent — same bytes, same order, nothing lost or duplicated.
func FuzzGatePassthrough(f *testing.F) {
	f.Add([]byte(openAIText+openAIToolCall+openAIDone), false)
	f.Add([]byte(anthropicText+anthropicToolCall), true)
	f.Add([]byte("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{}]}}]}\r\n\r\ndata: [DONE]"), false)
	f.Add([]byte("event: x\n\n\n\ndata:\n"), true)

	f.Fuzz(func(t *testing.T, stream []byte, anthropic bool) {
		provider := transport.OpenAI
		if anthropic {
			provider = transport.Anthropic
		}
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		g := newToolCallGate(io.NopCloser(bytes.NewReader(stream)), req, Config{DetectionTimeout: time.Second}, &fakeInspector{}, provider)
		out, err := io.ReadAll(g)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, stream) {
			t.Fatalf("output differs from input\nin:  %q\nout: %q", stream, out)
		}
	})
}
