package proxy

import (
	"bytes"
	"io"
	"net/http"
)

// captureCap bounds how much of a response body we mirror into memory for
// async inspection. Streamed responses (SSE) can be arbitrarily long-lived;
// we keep a sliding window of the most recent bytes rather than the first
// ones, since the signal that matters most — token usage, the final
// tool-call delta — lands in the last chunk of a stream.
const captureCap = 256 * 1024

// tapBody wraps a response body so bytes are forwarded to the client
// untouched while a bounded copy is mirrored to sink once the stream ends.
// It never delays a Read — mirroring is just an in-memory append.
type tapBody struct {
	io.ReadCloser
	req  *http.Request
	sink Sink
	buf  bytes.Buffer
}

func newTapBody(rc io.ReadCloser, req *http.Request, sink Sink) *tapBody {
	return &tapBody{ReadCloser: rc, req: req, sink: sink}
}

func (t *tapBody) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 {
		t.buf.Write(p[:n])
		if excess := t.buf.Len() - captureCap; excess > 0 {
			t.buf.Next(excess)
		}
	}
	return n, err
}

func (t *tapBody) Close() error {
	err := t.ReadCloser.Close()
	if t.buf.Len() > 0 {
		t.sink.Capture(t.req, t.buf.Bytes())
	}
	return err
}
