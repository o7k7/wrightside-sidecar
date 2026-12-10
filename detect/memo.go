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

// CallKeys returns one key per tool call, identifying it within a session
// across requests. Each request carries the whole history, so the same
// call must get the same key every time it is sent, and two different
// calls must never share one.
//
// The provider's call ID does most of the work, but it is not trusted to
// be unique: the big providers issue unique IDs, some OpenAI-compatible
// servers restart at "call_0" in every response, and the legacy
// function_call form has none. So the key is the ID, the tool name, the
// size of the arguments, and which occurrence of that combination this is
// within the history. History is only ever appended to, so the n-th
// occurrence stays the n-th occurrence from one request to the next.
// (A client that drops its oldest messages shifts that count for calls
// that are otherwise indistinguishable; with unique IDs nothing shifts.)
func CallKeys(calls []transport.ToolCall) []string {
	keys := make([]string, len(calls))
	seen := make(map[string]int, len(calls))
	for i, tc := range calls {
		base := fmt.Sprintf("c:%s:%s:%d", tc.ID, tc.Name, len(tc.Arguments))
		keys[i] = fmt.Sprintf("%s#%d", base, seen[base])
		seen[base]++
	}
	return keys
}

// ResultKeys does the same for tool results, by the ID of the call they
// answer, their length and their occurrence.
func ResultKeys(results []transport.ToolResult) []string {
	keys := make([]string, len(results))
	seen := make(map[string]int, len(results))
	for i, r := range results {
		base := fmt.Sprintf("r:%s:%d", r.ID, len(r.Content))
		keys[i] = fmt.Sprintf("%s#%d", base, seen[base])
		seen[base]++
	}
	return keys
}
