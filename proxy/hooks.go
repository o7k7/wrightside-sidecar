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

	ctxStreamRequested // request body asked for "stream": true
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

// ResponseDetector performs synchronous, rule-based checks on a response
// body before it's delivered to the agent — the one place a tool call can
// be inspected before the agent has had any chance to execute it. Detector
// above only ever sees a tool call after the agent already ran it (echoed
// back as history on a later request); this runs one step earlier, against
// the model's response to the *current* request.
//
// body is always shaped like a non-streaming response. For a streaming
// response, toolCallGate (gate.go) holds back the tool-call events, and
// once the stream ends calls Inspect with those tool calls assembled into
// that shape (see transport.StreamAssembler); text already streamed is not
// part of it. A rewritten result is only applied to non-streaming
// responses. Implementations must be cheap: bounded by
// Config.DetectionTimeout, same fail-open-on-timeout guarantee as the
// request path.
type ResponseDetector interface {
	Inspect(ctx context.Context, req *http.Request, body []byte) (blocked bool, rewritten []byte, err error)
}

// SkipObserver is optionally implemented by a Detector or ResponseDetector
// that wants to know, and have a say, when one of its checks ran out of
// the detection budget. stage names which check ("request", "response" or
// "streamed response"); size is the number of bytes it was given.
//
// By default such traffic is let through unchecked (fail-open). Returning
// block true refuses it instead, with reason as the message the agent
// gets: the choice for a deployment that would rather stop a request it
// could not check in time than let it pass, which also closes the route
// of making a request large enough that it can't be. It is called from
// the request path, so it must not block.
type SkipObserver interface {
	DetectionSkipped(req *http.Request, stage string, size int) (block bool, reason error)
}

func notifySkipped(detector any, req *http.Request, stage string, size int) (block bool, reason error) {
	if o, ok := detector.(SkipObserver); ok {
		return o.DetectionSkipped(req, stage, size)
	}
	return false, nil
}

// OversizeDecider is optionally implemented by a ResponseDetector to say
// what happens to a streamed tool call too large for the gate to hold
// until it is complete (see toolCallGate.overflow). By then the call has
// been checked by name only; its arguments were never seen whole. block
// true refuses the call, with reason as the message the agent gets.
// Without this the call is released, as every unfinished check is.
type OversizeDecider interface {
	OversizedToolCall(req *http.Request, held int) (block bool, reason error)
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
