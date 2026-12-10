package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// slowDetector never answers within the budget and records being told so.
type slowDetector struct {
	mu      sync.Mutex
	skipped []string
	done    chan struct{}
}

func (d *slowDetector) Detect(ctx context.Context, _ *http.Request, _ []byte) (bool, []byte, error) {
	<-ctx.Done()
	return true, nil, nil // too late to block anything
}

func (d *slowDetector) DetectionSkipped(_ *http.Request, stage string, size int) {
	d.mu.Lock()
	d.skipped = append(d.skipped, stage)
	d.mu.Unlock()
	close(d.done)
}

// A check that runs out of budget fails open, and the detector is told, so
// the gap can be reported instead of living only in the sidecar's log.
func TestProxy_SkippedRequestCheckIsObserved(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	det := &slowDetector{done: make(chan struct{})}
	h := New(Config{Upstream: u, DetectionTimeout: 5 * time.Millisecond}, det, nil, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[]}`)))

	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("request was not forwarded: %d %q", rec.Code, rec.Body.String())
	}
	select {
	case <-det.done:
	case <-time.After(time.Second):
		t.Fatal("DetectionSkipped was not called")
	}
	det.mu.Lock()
	defer det.mu.Unlock()
	if len(det.skipped) != 1 || det.skipped[0] != "request" {
		t.Fatalf("skipped = %v", det.skipped)
	}
}
