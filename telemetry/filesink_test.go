package telemetry

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/o7k7/wrightside-sidecar/detect"
)

func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	var events []Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line is not an event: %q", sc.Text())
		}
		events = append(events, e)
	}
	return events
}

// With no control plane, findings used to reach the log and nothing else.
func TestEmitter_WritesEventsFileWithoutControlPlane(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	e := NewEmitter(Config{File: path})
	e.Report([]detect.Finding{
		{Type: "unauthorized_tool", Severity: detect.SeverityHigh, Tool: "delete_db", SessionID: "s1"},
		{Type: "recursive_loop", Severity: detect.SeverityHigh, Tool: "poll", SessionID: "s1", Detail: "repeated call 4 times"},
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			if events := readEvents(t, path); len(events) == 2 {
				if events[0].Type != "unauthorized_tool" || events[0].Tool != "delete_db" || events[1].Detail != "repeated call 4 times" || events[0].Timestamp.IsZero() {
					t.Fatalf("events = %+v", events)
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("events were not written")
		}
		time.Sleep(20 * time.Millisecond)
	}

	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestEmitter_NothingConfiguredDropsQuietly(t *testing.T) {
	e := NewEmitter(Config{})
	e.Report([]detect.Finding{{Type: "x"}})
	if e.Dropped() != 0 || len(e.ch) != 0 {
		t.Fatal("with no destination, a finding should not be queued or counted as dropped")
	}
}

func TestFileSink_Rotates(t *testing.T) {
	old := maxEventsFileBytes
	maxEventsFileBytes = 300
	defer func() { maxEventsFileBytes = old }()

	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := newFileSink(path)
	for i := 0; i < 10; i++ {
		s.write([]Event{{SessionID: "s", Type: "unauthorized_tool", Severity: "high", Tool: "a_tool_name", Timestamp: time.Now()}})
	}
	cur, prev := readEvents(t, path), readEvents(t, path+".1")
	if len(cur) == 0 || len(prev) == 0 {
		t.Fatalf("expected events in both files, got %d current and %d rotated", len(cur), len(prev))
	}
	if info, _ := os.Stat(path); info.Size() > 300 {
		t.Fatalf("current file is %d bytes, over the limit", info.Size())
	}
}
