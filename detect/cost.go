package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/o7k7/wrightside-sidecar/transport"
)

const (
	sessionTTL    = 4 * time.Hour
	evictInterval = 15 * time.Minute
	loopWindow    = 20
)

// CostTracker holds the stateful, per-session counters behind cost-runaway
// and infinite-loop detection: cumulative token usage, repeated-call
// hashes, and sub-agent fan-out. All state is in-memory and keyed by
// session ID; a multi-instance deployment would back this with Redis
// instead, but a single sidecar process doesn't need that yet.
type CostTracker struct {
	mu       sync.Mutex
	tokens   map[string]int
	loops    map[string]*loopState
	fanout   map[string]map[string]struct{}
	lastSeen map[string]time.Time
}

// loopState tracks a sliding window of the last loopWindow call hashes per
// session. counts[h] is the number of times hash h appears in the window,
// so alternating patterns like A B A B are detected just like consecutive
// repeats.
type loopState struct {
	buf    [loopWindow]string
	head   int
	size   int
	counts map[string]int
}

func (s *loopState) add(hash string) int {
	if s.counts == nil {
		s.counts = make(map[string]int)
	}
	if s.size == loopWindow {
		oldest := s.buf[s.head]
		if s.counts[oldest]--; s.counts[oldest] == 0 {
			delete(s.counts, oldest)
		}
	} else {
		s.size++
	}
	s.buf[s.head] = hash
	s.head = (s.head + 1) % loopWindow
	s.counts[hash]++
	return s.counts[hash]
}

func NewCostTracker() *CostTracker {
	c := &CostTracker{
		tokens:   make(map[string]int),
		loops:    make(map[string]*loopState),
		fanout:   make(map[string]map[string]struct{}),
		lastSeen: make(map[string]time.Time),
	}
	go c.evictLoop()
	return c
}

func (c *CostTracker) evictLoop() {
	ticker := time.NewTicker(evictInterval)
	defer ticker.Stop()
	for range ticker.C {
		c.evict()
	}
}

func (c *CostTracker) evict() {
	cutoff := time.Now().Add(-sessionTTL)
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, t := range c.lastSeen {
		if t.Before(cutoff) {
			delete(c.tokens, id)
			delete(c.loops, id)
			delete(c.fanout, id)
			delete(c.lastSeen, id)
		}
	}
}

func (c *CostTracker) touch(sessionID string) {
	c.lastSeen[sessionID] = time.Now()
}

// CheckTokenUsage adds tokens to the session's running total and flags it
// once the configured budget is exceeded. budget <= 0 disables the check.
func (c *CostTracker) CheckTokenUsage(sessionID string, tokens, budget int) []Finding {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.tokens[sessionID] += tokens
	total := c.tokens[sessionID]
	c.touch(sessionID)

	if budget > 0 && total >= budget {
		return []Finding{{
			Type:      "token_budget_exceeded",
			Severity:  SeverityHigh,
			SessionID: sessionID,
			Detail:    fmt.Sprintf("%d/%d tokens", total, budget),
		}}
	}
	return nil
}

// IsOverBudget reports whether sessionID's cumulative usage already
// exceeds budget, without modifying it. CheckTokenUsage only learns a
// session's usage after its response comes back, which is too late to
// block that same request — this lets the request path block the *next*
// request in an already-over-budget session instead. budget <= 0 always
// reports false (check disabled).
func (c *CostTracker) IsOverBudget(sessionID string, budget int) bool {
	if budget <= 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tokens[sessionID] >= budget
}

// CheckLoop hashes a tool call's (name, normalized args) and flags a
// session whose most recent calls keep repeating the same hash without any
// change in state — a recursive loop burning tokens with no progress.
// threshold <= 0 disables the check.
func (c *CostTracker) CheckLoop(sessionID string, tc transport.ToolCall, threshold int) []Finding {
	hash := hashCall(tc.Name, tc.Arguments)

	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.loops[sessionID]
	if st == nil {
		st = &loopState{}
		c.loops[sessionID] = st
	}
	count := st.add(hash)
	c.touch(sessionID)

	if threshold > 0 && count >= threshold {
		return []Finding{{
			Type:      "recursive_loop",
			Severity:  SeverityHigh,
			Tool:      tc.Name,
			SessionID: sessionID,
			Detail:    fmt.Sprintf("repeated call %d times in last %d calls", count, st.size),
		}}
	}
	return nil
}

// CheckFanout records a sub-agent session under its parent and flags
// explosive spawning. maxFanout <= 0 disables the check.
func (c *CostTracker) CheckFanout(parentSessionID, childSessionID string, maxFanout int) []Finding {
	if parentSessionID == "" {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	children := c.fanout[parentSessionID]
	if children == nil {
		children = make(map[string]struct{})
		c.fanout[parentSessionID] = children
	}
	children[childSessionID] = struct{}{}
	c.touch(parentSessionID)

	if maxFanout > 0 && len(children) > maxFanout {
		return []Finding{{
			Type:      "subagent_fanout_explosion",
			Severity:  SeverityHigh,
			SessionID: parentSessionID,
			Detail:    fmt.Sprintf("%d sub-agent sessions spawned", len(children)),
		}}
	}
	return nil
}

// hashCall normalizes arguments (re-marshaling sorts object keys) before
// hashing, so semantically identical calls hash the same regardless of key
// order in the original payload.
func hashCall(name string, args json.RawMessage) string {
	canon := canonicalizeArgs(args)
	sum := sha256.Sum256([]byte(name + "|" + canon))
	return hex.EncodeToString(sum[:8])
}

func canonicalizeArgs(raw json.RawMessage) string {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(b)
}
