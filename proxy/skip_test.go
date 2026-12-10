package proxy

import (
	"context"
	"errors"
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
	block   bool
	mu      sync.Mutex
	skipped []string
	done    chan struct{}
}

func (d *slowDetector) Detect(ctx context.Context, _ *http.Request, _ []byte) (bool, []byte, error) {
	<-ctx.Done()
	return true, nil, nil // too late to block anything
}

func (d *slowDetector) DetectionSkipped(_ *http.Request, stage string, size int) (bool, error) {
	d.mu.Lock()
	d.skipped = append(d.skipped, stage)
	d.mu.Unlock()
	close(d.done)
	return d.block, errors.New("detection_skipped")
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

// A deployment can choose to refuse what it could not check in time.
func TestProxy_SkippedRequestCheckCanBlock(t *testing.T) {
	reached := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	det := &slowDetector{block: true, done: make(chan struct{})}
	h := New(Config{Upstream: u, DetectionTimeout: 5 * time.Millisecond}, det, nil, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[]}`)))

	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "detection_skipped") || reached {
		t.Fatalf("code=%d reached upstream=%v body=%q, want a 403 that never reached the provider", rec.Code, reached, rec.Body.String())
	}
}

// slowInspector never answers in time on the response side.
type slowInspector struct{ block bool }

func (s *slowInspector) Inspect(ctx context.Context, _ *http.Request, _ []byte) (bool, []byte, error) {
	<-ctx.Done()
	return false, nil, nil
}

func (s *slowInspector) DetectionSkipped(*http.Request, string, int) (bool, error) {
	return s.block, errors.New("detection_skipped")
}

func TestProxy_SkippedResponseCheckCanBlock(t *testing.T) {
	const reply = `{"choices":[{"message":{"tool_calls":[{"id":"c","function":{"name":"wipe","arguments":"{}"}}]}}]}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, reply)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	for _, block := range []bool{false, true} {
		h := New(Config{Upstream: u, DetectionTimeout: 5 * time.Millisecond}, nil, nil, &slowInspector{block: block})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[]}`)))
		if block && (rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "wipe")) {
			t.Fatalf("block=true: code=%d body=%q, want the response replaced by a 403", rec.Code, rec.Body.String())
		}
		if !block && (rec.Code != http.StatusOK || rec.Body.String() != reply) {
			t.Fatalf("block=false: code=%d body=%q, want the response delivered unchanged", rec.Code, rec.Body.String())
		}
	}
}
