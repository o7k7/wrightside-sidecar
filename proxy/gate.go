package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// maxHeldBytes bounds how much of a stream the gate holds back while a tool
// call is still arriving. Past it the gate checks what it has (the name is
// known from the first event, so allowlist and quarantine still apply) and,
// unless that blocks, releases everything rather than buffer without limit.
// A var so tests can lower it.
var maxHeldBytes = 4 << 20

// keepAliveInterval is how long the client may go without bytes while the
// gate holds a long tool call. Past it, an SSE comment (ignored by every
// SSE parser) goes out so idle timeouts in load balancers and HTTP clients
// don't cut the connection. A var so tests can lower it.
var keepAliveInterval = 15 * time.Second

var keepAliveComment = []byte(": wrightside: checking tool call\n\n")

type gateState int

const (
	gatePassing  gateState = iota // forwarding whole events as they complete
	gateHolding                   // a tool call started: withholding events
	gateReleased                  // gave up holding: raw passthrough
	gateBlocked                   // decided to block: discard the rest
)

// toolCallGate wraps a streaming (SSE) response body so a tool call is
// checked before the agent can act on it, the same check the non-streaming
// path runs (ResponseDetector.Inspect), without delaying ordinary text.
//
// Events are forwarded one complete event at a time. Once an event carries
// a tool call, that event and everything after it are held back until the
// stream's end marker (or EOF); then the assembled tool calls go through
// Inspect, bounded by Config.DetectionTimeout like every other check.
// Allowed (or timed out, or failed): the held events are released
// unchanged and the gate goes back to watching, so a tool call sent after
// the end marker is checked too. Blocked: the held events are dropped, an
// SSE error event is sent in their place (which the official OpenAI and
// Anthropic SDKs raise as an API error), and the rest of the stream is
// discarded.
//
// Holding until the end of the stream costs an agent nothing when it runs
// tools after the response completes, which is the usual case: a tool
// call can't run before its arguments are complete, and tool calls are the
// last thing a response carries.
type toolCallGate struct {
	src       io.ReadCloser
	req       *http.Request
	cfg       Config
	inspector ResponseDetector
	provider  transport.Provider
	asm       *transport.StreamAssembler

	readBuf  []byte
	pending  bytes.Buffer // bytes read but not yet a complete event
	scanFrom int          // where in pending the event scan resumes
	held     bytes.Buffer // events withheld while a tool call is open
	out      bytes.Buffer // bytes ready for the client
	state    gateState
	srcErr   error // sticky error (usually io.EOF) from src
	lastSent time.Time
}

func newToolCallGate(src io.ReadCloser, req *http.Request, cfg Config, inspector ResponseDetector, provider transport.Provider) *toolCallGate {
	return &toolCallGate{
		src:       src,
		req:       req,
		cfg:       cfg,
		inspector: inspector,
		provider:  provider,
		asm:       transport.NewStreamAssembler(provider),
		readBuf:   make([]byte, 32*1024),
		lastSent:  time.Now(),
	}
}

func (g *toolCallGate) Read(p []byte) (int, error) {
	for g.out.Len() == 0 {
		if g.srcErr != nil {
			return 0, g.srcErr
		}
		g.fill()
	}
	g.lastSent = time.Now()
	return g.out.Read(p)
}

func (g *toolCallGate) Close() error {
	return g.src.Close()
}

func (g *toolCallGate) fill() {
	n, err := g.src.Read(g.readBuf)
	if n > 0 {
		g.ingest(g.readBuf[:n])
	}
	if err != nil {
		g.finish()
		g.srcErr = err
	}
}

func (g *toolCallGate) ingest(b []byte) {
	switch g.state {
	case gateReleased:
		g.out.Write(b)
		return
	case gateBlocked:
		return
	}

	g.pending.Write(b)
	for g.state == gatePassing || g.state == gateHolding {
		n, resume := sseEventLen(g.pending.Bytes(), g.scanFrom)
		if n == 0 {
			g.scanFrom = resume
			break
		}
		g.scanFrom = 0
		g.handleEvent(g.pending.Next(n))
	}

	switch g.state {
	case gateReleased:
		g.out.Write(g.pending.Bytes())
		g.pending.Reset()
	case gateBlocked:
		g.pending.Reset()
	case gateHolding:
		// An event still incomplete counts too, or one huge event could
		// grow pending without bound.
		if g.pending.Len()+g.held.Len() > maxHeldBytes {
			g.overflow()
			return
		}
		if g.out.Len() == 0 && time.Since(g.lastSent) >= keepAliveInterval {
			g.out.Write(keepAliveComment)
		}
	case gatePassing:
		if g.pending.Len() > maxHeldBytes {
			// No event boundary in sight: not a stream we can follow.
			g.state = gateReleased
			g.out.Write(g.pending.Bytes())
			g.pending.Reset()
		}
	}
}

func (g *toolCallGate) handleEvent(ev []byte) {
	toolCall, done := false, false
	if event, data, ok := sseFields(ev); ok {
		toolCall, done = g.asm.Feed(event, data)
	}

	if g.state == gatePassing {
		if !toolCall {
			g.out.Write(ev)
			return
		}
		g.state = gateHolding
	}

	g.held.Write(ev)
	if g.held.Len() > maxHeldBytes {
		g.overflow()
		return
	}
	if done {
		g.decide()
	}
}

// finish runs once src is exhausted (or failed): whatever partial event is
// left is the stream's last, and a tool call still held is checked with
// what arrived of it.
func (g *toolCallGate) finish() {
	if g.pending.Len() > 0 && (g.state == gatePassing || g.state == gateHolding) {
		g.handleEvent(g.pending.Next(g.pending.Len()))
	}
	if g.state == gateHolding {
		g.decide()
	}
}

// decide checks the tool calls held so far. Allowed, timed out or failed:
// release them and keep watching with a fresh assembler. Blocked: replace
// them with an error event and discard the rest of the stream.
func (g *toolCallGate) decide() {
	if g.check() {
		return
	}
	g.out.Write(g.held.Bytes())
	g.held.Reset()
	g.asm.Reset()
	g.state = gatePassing
}

// overflow handles a tool call too large to hold: check what has arrived
// (a quarantined or unlisted tool is still caught by name). If that
// doesn't block, the arguments can no longer be checked, and the detector
// decides (OversizeDecider): a policy that blocks on argument findings
// would otherwise be passed by padding a call past the hold limit. Absent
// a decision to block, give up and pass the rest of the stream through.
func (g *toolCallGate) overflow() {
	if g.check() {
		return
	}
	if d, ok := g.inspector.(OversizeDecider); ok {
		if block, reason := d.OversizedToolCall(g.req, g.held.Len()+g.pending.Len()); block {
			log.Printf("streamed tool call over %d bytes blocked unchecked: %s %s: %v", maxHeldBytes, g.req.Method, g.req.URL.Path, reason)
			g.block(reason)
			return
		}
	}
	log.Printf("streamed tool-call check incomplete (over %d bytes held), releasing: %s %s", maxHeldBytes, g.req.Method, g.req.URL.Path)
	g.out.Write(g.held.Bytes())
	g.held.Reset()
	g.out.Write(g.pending.Bytes())
	g.pending.Reset()
	g.state = gateReleased
}

// check runs Inspect on the tool calls assembled so far and, if they're
// blocked, replaces everything held with an error event. Reports whether
// it blocked. A check over budget fails open, like every other check.
func (g *toolCallGate) check() bool {
	body := g.asm.ResponseBody()
	res, ok := inspectBounded(g.cfg, g.inspector, g.req, body)
	if !ok {
		log.Printf("streamed tool-call detection skipped (budget exceeded): %s %s", g.req.Method, g.req.URL.Path)
		if block, reason := notifySkipped(g.inspector, g.req, "streamed response", len(body)); block {
			g.block(reason)
			return true
		}
		return false
	}
	if res.err != nil {
		log.Printf("streamed response detection finding: %s %s: %v", g.req.Method, g.req.URL.Path, res.err)
	}
	if !res.blocked {
		return false
	}
	g.block(res.err)
	return true
}

// block drops everything held and sends the client an error event in its
// place; the rest of the stream is then discarded.
func (g *toolCallGate) block(reason error) {
	g.held.Reset()
	g.pending.Reset()
	g.out.Write(sseBlockEvent(g.blockFormat(), reason))
	g.state = gateBlocked
}

// blockFormat picks the error event shape the client's SDK expects: the
// stream's own format if recognized, else the configured provider's.
func (g *toolCallGate) blockFormat() transport.StreamFormat {
	if f := g.asm.Format(); f != transport.FormatUnknown {
		return f
	}
	if g.provider == transport.Anthropic {
		return transport.FormatAnthropic
	}
	return transport.FormatChat
}

// sseBlockEvent is the in-stream counterpart of blockedBody: headers (and
// any text already streamed) have gone out by the time a tool call can be
// checked, so a block has to be an error event rather than a 403. Shaped
// the way each API reports a mid-stream error, so SDKs raise it: Anthropic
// an error event; OpenAI (Chat Completions and Responses alike) a data
// event with an "error" object.
func sseBlockEvent(format transport.StreamFormat, reason error) []byte {
	if format == transport.FormatAnthropic {
		data, _ := json.Marshal(map[string]any{
			"type": "error",
			"error": map[string]string{
				"type":    "wrightside_policy_block",
				"message": blockMessage(reason),
			},
		})
		return append(append([]byte("event: error\ndata: "), data...), "\n\n"...)
	}
	return append(append([]byte("data: "), blockedBody(reason)...), "\n\n"...)
}

// sseEventLen finds the first complete SSE event in b: an event ends at a
// blank line, and a line ends at \n, \r\n or a lone \r, as in the SSE spec
// and the SDKs' parsers. It returns the event's length including that
// blank line, or 0 and the offset to resume scanning from once more bytes
// arrive (the start of the last incomplete line, so a large event isn't
// rescanned from the top on every read). from is a previous resume offset.
func sseEventLen(b []byte, from int) (n, resume int) {
	start := from
	for i := from; i < len(b); i++ {
		var next int
		switch b[i] {
		case '\n':
			next = i + 1
		case '\r':
			if i+1 == len(b) {
				// \r last: can't tell \r from \r\n yet.
				return 0, start
			}
			next = i + 1
			if b[i+1] == '\n' {
				next++
			}
		default:
			continue
		}
		if i == start {
			return next, 0
		}
		start = next
		i = next - 1
	}
	return 0, start
}

// sseFields returns an event's event: field and its data: lines' values
// joined with \n, per the SSE spec. ok is false for an event with no data
// line. A leading byte-order mark is ignored, as SDKs decoding UTF-8 do.
func sseFields(ev []byte) (event string, data []byte, ok bool) {
	ev = bytes.TrimPrefix(ev, []byte("\xEF\xBB\xBF"))
	for len(ev) > 0 {
		var line []byte
		i := bytes.IndexAny(ev, "\r\n")
		if i < 0 {
			line, ev = ev, nil
		} else {
			line = ev[:i]
			next := i + 1
			if ev[i] == '\r' && next < len(ev) && ev[next] == '\n' {
				next++
			}
			ev = ev[next:]
		}
		name, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(name) {
		case "event":
			event = string(value)
		case "data":
			if ok {
				data = append(data, '\n')
			}
			data = append(data, value...)
			ok = true
		}
	}
	return event, data, ok
}
