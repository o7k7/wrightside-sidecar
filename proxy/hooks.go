package proxy

import (
	"context"
	"net/http"
)

// ctxKey is the type for context keys the proxy stores before the director
// strips the corresponding headers from the outgoing clone.
type ctxKey int

const (
	CtxSession       ctxKey = iota // X-WrightSide-Session
	CtxParentSession               // X-WrightSide-Parent-Session
	CtxRole                        // X-WrightSide-Agent-Role
)

// Detector performs synchronous, rule-based checks on an outgoing request.
// Implementations must be cheap (pure parsing/lookups) — the proxy only
// gives them Config.DetectionTimeout before moving on regardless.
//
// body is an immutable snapshot taken before req is handed to the
// reverse proxy. Detect runs in its own goroutine and may still be running
// after the timeout fires, so implementations must only read from req and
// body — never mutate req or its Body — to stay race-free with forwarding.
//
// blocked tells the proxy to refuse the request outright (a policy
// decision Detect makes, not the proxy); the proxy only enforces it, and
// only if Detect finishes within the detection budget — a slow detector
// still fails open. rewritten, when non-nil, replaces body before
// forwarding (e.g. neutralizing injected content) and is ignored if
// blocked is true.
//
// Phase 2/3 detections (tool abuse, cost runaway) implement this interface.
type Detector interface {
	Detect(ctx context.Context, req *http.Request, body []byte) (blocked bool, rewritten []byte, err error)
}

// ResponseDetector performs synchronous, rule-based checks on a
// non-streaming response body before it's delivered to the agent — the one
// place a tool call can be inspected before the agent has had any chance
// to execute it. Detector above only ever sees a tool call after the agent
// already ran it (echoed back as history on a later request); this runs
// one step earlier, against the model's response to the *current* request.
//
// Only called for non-streaming responses. A streaming response is already
// being delivered to the client incrementally by the time any tool_calls
// are fully known, so buffering it here to inspect would mean holding back
// tokens already promised to the client — the same trade-off Detect makes
// on the request side, mirrored here. Implementations must be cheap for
// the same reason: bounded by Config.DetectionTimeout, same
// fail-open-on-timeout guarantee as the request path.
type ResponseDetector interface {
	Inspect(ctx context.Context, req *http.Request, body []byte) (blocked bool, rewritten []byte, err error)
}

// Sink receives a captured copy of a response body once the stream to the
// client has finished. It must not block — implementations should hand off
// to a buffered channel and drop on backpressure (see internal/telemetry).
type Sink interface {
	Capture(req *http.Request, body []byte)
}

// noopDetector and noopSink are the defaults until Phase 2/4 wire in real
// implementations.
type noopDetector struct{}

func (noopDetector) Detect(context.Context, *http.Request, []byte) (bool, []byte, error) {
	return false, nil, nil
}

type noopSink struct{}

func (noopSink) Capture(*http.Request, []byte) {}

type noopResponseDetector struct{}

func (noopResponseDetector) Inspect(context.Context, *http.Request, []byte) (bool, []byte, error) {
	return false, nil, nil
}
