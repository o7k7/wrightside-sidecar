package proxy

import (
	"context"
	"net/http"
)

// newDirector rewrites an inbound request (originally addressed to the
// sidecar, via OPENAI_BASE_URL/ANTHROPIC_BASE_URL pointing here) so it goes
// to the real upstream provider instead. Path, query and headers (including
// the customer's Authorization) pass through unmodified.
func newDirector(cfg Config) func(*http.Request) {
	upstream := cfg.Upstream
	return func(req *http.Request) {
		req.URL.Scheme = upstream.Scheme
		req.URL.Host = upstream.Host
		req.Host = upstream.Host
		req.Header.Del("X-WrightSide-Session")
		req.Header.Del("X-WrightSide-Parent-Session")
		req.Header.Del("X-WrightSide-Agent-Role")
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
