package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/o7k7/wrightside-sidecar/detect"
)

const (
	bufferSize    = 1024
	batchSize     = 50
	flushInterval = 2 * time.Second
)

// Emitter satisfies detect.Reporter structurally (Report(findings []Finding))
// without detect needing to import this package. It never blocks the
// caller: Report does a non-blocking channel send and drops on backpressure,
// exactly like the telemetry channel pattern used for async event emission
// elsewhere in the proxy.
type Emitter struct {
	cfg     Config
	ch      chan Event
	client  *http.Client
	file    *fileSink
	dropped atomic.Int64
}

func NewEmitter(cfg Config) *Emitter {
	e := &Emitter{
		cfg:    cfg,
		ch:     make(chan Event, bufferSize),
		client: &http.Client{Timeout: 5 * time.Second},
	}
	if cfg.File != "" {
		e.file = newFileSink(cfg.File)
	}
	if e.enabled() {
		go e.run()
	}
	return e
}

// enabled reports whether findings have anywhere to go.
func (e *Emitter) enabled() bool {
	return e.cfg.Endpoint != "" || e.file != nil
}

// Report converts findings to events and queues them for the control
// plane and the events file, whichever are configured. With neither, or
// when the buffer is full, events are dropped — telemetry must never apply
// backpressure to the request path.
func (e *Emitter) Report(findings []detect.Finding) {
	if !e.enabled() {
		return
	}
	for _, f := range findings {
		select {
		case e.ch <- eventFromFinding(f):
		default:
			e.dropped.Add(1)
			log.Printf("telemetry: dropped event (buffer full): %s/%s", f.Type, f.SessionID)
		}
	}
}

// Dropped reports how many events have been discarded due to backpressure.
func (e *Emitter) Dropped() int64 {
	return e.dropped.Load()
}

func (e *Emitter) run() {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	batch := make([]Event, 0, batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if e.file != nil {
			e.file.write(batch)
		}
		if e.cfg.Endpoint != "" {
			e.ship(batch)
		}
		batch = batch[:0]
	}

	for {
		select {
		case evt, ok := <-e.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, evt)
			if len(batch) >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (e *Emitter) ship(batch []Event) {
	body, err := json.Marshal(batch)
	if err != nil {
		log.Printf("telemetry: marshal error: %v", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.Endpoint+"/v1/events", bytes.NewReader(body))
	if err != nil {
		log.Printf("telemetry: build request error: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.cfg.APIKey)

	resp, err := e.client.Do(req)
	if err != nil {
		log.Printf("telemetry: ship failed (%d events): %v", len(batch), err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("telemetry: control plane rejected batch: status %d", resp.StatusCode)
	}
}
