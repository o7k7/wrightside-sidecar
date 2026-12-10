package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// isStreamingResponse reports whether resp is an SSE stream rather than a
// single JSON body. Streams can't be read whole before delivery, so they go
// through toolCallGate (gate.go), which holds back only their tool-call
// events, instead of the read-everything-then-inspect path below.
//
// The request's "stream": true counts as much as the Content-Type: SDKs
// parse a streamed request's response as SSE whatever its Content-Type
// says, so a stream mislabeled by a gateway must not slip through the
// non-streaming path (which would fail to parse it and let it pass).
func isStreamingResponse(resp *http.Response) bool {
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		return true
	}
	streamed, _ := resp.Request.Context().Value(ctxStreamRequested).(bool)
	return streamed
}

// requestsStream reports whether a request body asks for a streamed
// response ("stream": true, exact key, as the SDKs send it).
func requestsStream(body []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return false
	}
	return string(fields["stream"]) == "true"
}

// newResponseModifier builds httputil.ReverseProxy's ModifyResponse hook.
// Every response is mirrored to sink. Non-streaming responses get a
// bounded, synchronous pass through respDetector before release; streaming
// responses get the same check on their tool calls via toolCallGate, while
// their text streams through undelayed.
func newResponseModifier(cfg Config, provider transport.Provider, respDetector ResponseDetector, sink Sink) func(*http.Response) error {
	_, noop := respDetector.(noopResponseDetector)
	return func(resp *http.Response) error {
		if !isStreamingResponse(resp) {
			inspectNonStreamingResponse(cfg, respDetector, sink, resp)
			return nil
		}
		// The tap sits upstream of the gate so sink sees what the provider
		// actually sent (token usage included) even when the gate blocks it.
		body := io.ReadCloser(newTapBody(resp.Body, resp.Request, sink))
		if !noop && !isPlainEncoding(resp) {
			log.Printf("streamed response not checked (Content-Encoding %q): %s %s", resp.Header.Get("Content-Encoding"), resp.Request.Method, resp.Request.URL.Path)
		}
		if !noop && isPlainEncoding(resp) {
			body = newToolCallGate(body, resp.Request, cfg, respDetector, provider)
			// A block replaces events, changing the length.
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
		}
		resp.Body = body
		return nil
	}
}

// isPlainEncoding reports whether resp's body is readable as-is. The
// director strips Accept-Encoding so the transport negotiates and undoes
// compression itself; this guards against an upstream compressing anyway,
// in which case the body can't be parsed and the checks stay out of the
// way (logged) rather than misread it.
func isPlainEncoding(resp *http.Response) bool {
	enc := resp.Header.Get("Content-Encoding")
	return enc == "" || strings.EqualFold(enc, "identity")
}

type inspectResult struct {
	blocked   bool
	rewritten []byte
	err       error
}

// inspectBounded runs respDetector.Inspect with the same fail-open budget
// the request path gives Detect. ok is false if Inspect didn't finish in
// time, in which case its result (whenever it arrives) is ignored.
func inspectBounded(cfg Config, respDetector ResponseDetector, req *http.Request, body []byte) (inspectResult, bool) {
	ctx, cancel := context.WithTimeout(req.Context(), cfg.DetectionTimeout)
	defer cancel()

	done := make(chan inspectResult, 1)
	go func() {
		blocked, rewritten, err := respDetector.Inspect(ctx, req, body)
		done <- inspectResult{blocked, rewritten, err}
	}()

	select {
	case res := <-done:
		return res, true
	case <-ctx.Done():
		return inspectResult{}, false
	}
}

// inspectNonStreamingResponse reads resp's body fully (there's no streaming
// benefit to preserve), hands a copy to sink the same way the streaming tap
// would on EOF, then runs respDetector with the same fail-open-on-timeout
// guarantee Detect gives the request path. A blocked result replaces resp
// outright; a rewritten result replaces only the body.
func inspectNonStreamingResponse(cfg Config, respDetector ResponseDetector, sink Sink, resp *http.Response) {
	if !isPlainEncoding(resp) {
		log.Printf("response not checked (Content-Encoding %q): %s %s", resp.Header.Get("Content-Encoding"), resp.Request.Method, resp.Request.URL.Path)
		return
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		// Nothing to inspect or tap — fail open, same spirit as a
		// detection timeout: never block delivery because *we* failed.
		resp.Body = io.NopCloser(bytes.NewReader(nil))
		return
	}
	sink.Capture(resp.Request, body)

	if res, ok := inspectBounded(cfg, respDetector, resp.Request, body); !ok {
		log.Printf("response detection skipped (budget exceeded): %s %s", resp.Request.Method, resp.Request.URL.Path)
		if block, reason := notifySkipped(respDetector, resp.Request, "response", len(body)); block {
			setBlockedResponse(resp, reason)
			return
		}
	} else {
		if res.err != nil {
			log.Printf("response detection finding: %s %s: %v", resp.Request.Method, resp.Request.URL.Path, res.err)
		}
		if res.blocked {
			setBlockedResponse(resp, res.err)
			return
		}
		if res.rewritten != nil {
			body = res.rewritten
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
}

// setBlockedResponse replaces resp in place with wrightSide's policy-block
// error — the same body shape writeBlocked sends on the request side, so a
// response-side block looks identical to the agent.
func setBlockedResponse(resp *http.Response, reason error) {
	body := blockedBody(reason)
	resp.StatusCode = http.StatusForbidden
	resp.Status = http.StatusText(http.StatusForbidden)
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
}
