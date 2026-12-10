package detect

import (
	"fmt"
	"sync"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

// maxMemoItems bounds how many items one session can remember. Past it the
// session's memory is dropped and rebuilt from the next request, which
// costs one round of repeated reports rather than unbounded growth.
const maxMemoItems = 10_000

// CallMemo remembers, per session, which tool calls and tool results have
// already been processed. An agent sends the whole conversation again on
// every request, so without this every stateful check would count each
// old tool call once per turn (a loop counter tripping on a conversation
// that never repeated itself) and every finding would be reported again
// on every later request.
//
// It also keeps the findings a stateful check produced for an item, so a
// later request that still carries the item gets the same findings back
// (marked Replayed) without the check running, and so without its state
// changing, a second time.
//
// Exported so a Tier2Detector implementation can keep its own. Sessions
// idle past sessionTTL are evicted, like CostTracker's.
type CallMemo struct {
	mu       sync.Mutex
	sessions map[string]*memoSession
}

type memoSession struct {
	lastSeen time.Time
	items    map[string][]Finding
}

func NewCallMemo() *CallMemo {
	m := &CallMemo{sessions: make(map[string]*memoSession)}
	go m.evictLoop()
	return m
}

func (m *CallMemo) evictLoop() {
	ticker := time.NewTicker(evictInterval)
	defer ticker.Stop()
	for range ticker.C {
		m.evict(time.Now().Add(-sessionTTL))
	}
}

func (m *CallMemo) evict(cutoff time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.lastSeen.Before(cutoff) {
			delete(m.sessions, id)
		}
	}
}

// FirstSight records key for the session and reports whether this is the
// first time it has been seen. Check and record are one step, so two
// requests racing on the same item can't both count it.
func (m *CallMemo) FirstSight(sessionID, key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	s := m.sessions[sessionID]
	if s == nil {
		s = &memoSession{items: make(map[string][]Finding)}
		m.sessions[sessionID] = s
	}
	s.lastSeen = time.Now()
	if _, seen := s.items[key]; seen {
		return false
	}
	if len(s.items) >= maxMemoItems {
		s.items = make(map[string][]Finding)
	}
	s.items[key] = nil
	return true
}

// Remember attaches the findings a stateful check produced for key, to be
// handed back by Recall on later requests.
func (m *CallMemo) Remember(sessionID, key string, findings []Finding) {
	if len(findings) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[sessionID]; s != nil {
		s.items[key] = append([]Finding(nil), findings...)
	}
}

// Recall returns the findings remembered for key, marked Replayed.
func (m *CallMemo) Recall(sessionID, key string) []Finding {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil || len(s.items[key]) == 0 {
		return nil
	}
	out := make([]Finding, len(s.items[key]))
	for i, f := range s.items[key] {
		f.Replayed = true
		out[i] = f
	}
	return out
}

// CallKey identifies a tool call within a session. Providers give every
// call an ID; one without (the legacy function_call form) falls back to
// its position in the history plus its content, which stays the same from
// one request to the next because history is only ever appended to.
func CallKey(tc transport.ToolCall, position int) string {
	if tc.ID != "" {
		return "c:" + tc.ID
	}
	return fmt.Sprintf("c#%d:%s", position, hashCall(tc.Name, tc.Arguments))
}

// ResultKey identifies a tool result within a session, the same way.
func ResultKey(r transport.ToolResult, position int) string {
	if r.ID != "" {
		return "r:" + r.ID
	}
	return fmt.Sprintf("r#%d:%d", position, len(r.Content))
}
