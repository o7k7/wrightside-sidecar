package proxy

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// isStreamingResponse reports whether resp is an SSE stream rather than a
// single JSON body. It's the signal for whether response-side detection
// can run at all: a streaming response is already being delivered to the
// client incrementally, so there's nothing to buffer-and-inspect without
// holding back tokens already promised to it.
func isStreamingResponse(resp *http.Response) bool {
	return strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream")
}

// newResponseModifier builds httputil.ReverseProxy's ModifyResponse hook.
// Streaming responses keep the existing async-only tap (see tap.go) — the
// only thing that's ever been possible for them. Non-streaming responses
// additionally get a bounded, synchronous pass through respDetector before
// being released to the client, since nothing about delivering them is
// incremental in the first place.
func newResponseModifier(cfg Config, respDetector ResponseDetector, sink Sink) func(*http.Response) error {
	return func(resp *http.Response) error {
		if isStreamingResponse(resp) {
			resp.Body = newTapBody(resp.Body, resp.Request, sink)
			return nil
		}
		inspectNonStreamingResponse(cfg, respDetector, sink, resp)
		return nil
	}
}

// inspectNonStreamingResponse reads resp's body fully (there's no streaming
// benefit to preserve), hands a copy to sink the same way the streaming tap
// would on EOF, then runs respDetector with the same fail-open-on-timeout
// guarantee Detect gives the request path. A blocked result replaces resp
// outright; a rewritten result replaces only the body.
func inspectNonStreamingResponse(cfg Config, respDetector ResponseDetector, sink Sink, resp *http.Response) {
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		// Nothing to inspect or tap — fail open, same spirit as a
		// detection timeout: never block delivery because *we* failed.
		resp.Body = io.NopCloser(bytes.NewReader(nil))
		return
	}
	sink.Capture(resp.Request, body)

	ctx, cancel := context.WithTimeout(resp.Request.Context(), cfg.DetectionTimeout)
	defer cancel()

	type result struct {
		blocked   bool
		rewritten []byte
		err       error
	}
	done := make(chan result, 1)
	go func() {
		blocked, rewritten, err := respDetector.Inspect(ctx, resp.Request, body)
		done <- result{blocked, rewritten, err}
	}()

	select {
	case res := <-done:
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
	case <-ctx.Done():
		log.Printf("response detection skipped (budget exceeded): %s %s", resp.Request.Method, resp.Request.URL.Path)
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
