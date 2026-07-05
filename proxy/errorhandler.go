package proxy

import (
	"errors"
	"log"
	"net/http"
)

// newErrorHandler reports proxy-level failures (e.g. upstream unreachable)
// without ever panicking or hanging the request. This is distinct from
// detection fail-open: a dead upstream means the agent's call genuinely
// failed, so we surface a 502 rather than fabricate a response — but we
// always respond, and we always log with enough context to debug.
func newErrorHandler() func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, http.ErrAbortHandler) {
			return
		}
		log.Printf("proxy error: %s %s: %v", r.Method, r.URL.Path, err)
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}
}
