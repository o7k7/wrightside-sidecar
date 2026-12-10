package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// newDirector rewrites an inbound request (originally addressed to the
// sidecar, via OPENAI_BASE_URL/ANTHROPIC_BASE_URL pointing here) so it goes
// to the real upstream provider instead. Path, query and headers (including
// the customer's Authorization) pass through unmodified, except
// wrightSide's own headers and Accept-Encoding.
//
// Accept-Encoding is dropped so Go's transport negotiates compression with
// the provider itself and hands back a decompressed body. Passed through,
// a client asking for gzip (most SDKs do by default) would get a body the
// response checks and token accounting can't parse, and they would
// silently see nothing. The sidecar-to-agent hop is local, so serving it
// uncompressed costs nothing. A client asking for identity keeps it (the
// transport then leaves compression off end to end).
func newDirector(cfg Config) func(*http.Request) {
	upstream := cfg.Upstream
	return func(req *http.Request) {
		req.URL.Scheme = upstream.Scheme
		req.URL.Host = upstream.Host
		req.Host = upstream.Host
		req.Header.Del("X-WrightSide-Session")
		req.Header.Del("X-WrightSide-Parent-Session")
		req.Header.Del("X-WrightSide-Agent-Role")
		if !strings.EqualFold(strings.TrimSpace(req.Header.Get("Accept-Encoding")), "identity") {
			req.Header.Del("Accept-Encoding")
		}
	}
}

// stashWrightSideHeaders copies WrightSide-specific headers into r's context
// and returns the updated request. Called before ServeHTTP hands off to the
// reverse proxy — the director strips these headers from the outgoing clone,
// but context is inherited by the clone so resp.Request still carries them.
func stashWrightSideHeaders(r *http.Request) *http.Request {
	ctx := r.Context()
	if s := r.Header.Get("X-WrightSide-Session"); s != "" {
		ctx = context.WithValue(ctx, CtxSession, s)
	}
	if s := r.Header.Get("X-WrightSide-Parent-Session"); s != "" {
		ctx = context.WithValue(ctx, CtxParentSession, s)
	}
	if s := r.Header.Get("X-WrightSide-Agent-Role"); s != "" {
		ctx = context.WithValue(ctx, CtxRole, s)
	}
	return r.WithContext(ctx)
}

// CallerKey returns the credential a request was sent with, which is what
// tells one caller from another when no session header is set: the
// Authorization header (OpenAI), or x-api-key (Anthropic) or api-key
// (Azure OpenAI). Empty if the request carries none.
func CallerKey(r *http.Request) string {
	for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key"} {
		if v := r.Header.Get(h); v != "" {
			return v
		}
	}
	return ""
}

// withConversationSession gives a request that came without a session
// header a session of its own conversation: the caller's credential plus
// the conversation's first user message (transport.ConversationFingerprint).
// Without this every request made with one API key would share a single
// session, and budgets and loop counts would add up across conversations
// that have nothing to do with each other. A request with the header, or
// one that isn't a conversation, is returned unchanged.
func withConversationSession(r *http.Request, body []byte) *http.Request {
	if s, _ := r.Context().Value(CtxSession).(string); s != "" {
		return r
	}
	fp, ok := transport.ConversationFingerprint(body)
	if !ok {
		return r
	}
	sum := sha256.Sum256([]byte(CallerKey(r) + "\x00" + fp))
	session := "auto-" + hex.EncodeToString(sum[:8])
	return r.WithContext(context.WithValue(r.Context(), CtxSession, session))
}
