package detect

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/o7k7/wrightside-sidecar/transport"
)

func TestCheckTokenUsage_BelowBudget(t *testing.T) {
	ct := NewCostTracker()
	findings := ct.CheckTokenUsage("s1", 50, 100)
	if len(findings) != 0 {
		t.Fatalf("below budget: got %v", findings)
	}
}

func TestCheckTokenUsage_AtBudget(t *testing.T) {
	ct := NewCostTracker()
	ct.CheckTokenUsage("s1", 50, 100)
	findings := ct.CheckTokenUsage("s1", 50, 100)
	if len(findings) != 1 || findings[0].Type != "token_budget_exceeded" {
		t.Fatalf("at budget: expected token_budget_exceeded, got %v", findings)
	}
}

func TestCheckTokenUsage_Accumulates(t *testing.T) {
	ct := NewCostTracker()
	for i := 0; i < 5; i++ {
		ct.CheckTokenUsage("s1", 10, 100)
	}
	// 50 tokens so far, add 60 → total 110 > 100
	findings := ct.CheckTokenUsage("s1", 60, 100)
	if len(findings) != 1 || findings[0].Type != "token_budget_exceeded" {
		t.Fatalf("accumulation: expected token_budget_exceeded, got %v", findings)
	}
}

func TestCheckTokenUsage_DisabledBudget(t *testing.T) {
	ct := NewCostTracker()
	if len(ct.CheckTokenUsage("s1", 999999, 0)) != 0 {
		t.Fatal("budget=0 should disable check")
	}
}

func TestCheckTokenUsage_SessionIsolation(t *testing.T) {
	ct := NewCostTracker()
	ct.CheckTokenUsage("s1", 90, 100)
	// s2 starts fresh; should not be over budget
	if len(ct.CheckTokenUsage("s2", 5, 100)) != 0 {
		t.Fatal("sessions should not share token counters")
	}
}

func TestIsOverBudget(t *testing.T) {
	ct := NewCostTracker()
	ct.CheckTokenUsage("s1", 150, 100)
	if !ct.IsOverBudget("s1", 100) {
		t.Fatal("expected over budget")
	}
	if ct.IsOverBudget("s1", 0) {
		t.Fatal("budget=0 should always return false")
	}
	if ct.IsOverBudget("unknown", 100) {
		t.Fatal("unknown session should not be over budget")
	}
}

func TestCheckLoop_DetectsAtThreshold(t *testing.T) {
	ct := NewCostTracker()
	tc := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"cmd":"ls"}`)}
	for i := 0; i < 3; i++ {
		if f := ct.CheckLoop("s1", tc, 4); len(f) != 0 {
			t.Fatalf("premature loop detection at repeat %d", i+1)
		}
	}
	findings := ct.CheckLoop("s1", tc, 4)
	if len(findings) != 1 || findings[0].Type != "recursive_loop" {
		t.Fatalf("expected recursive_loop at threshold=4, got %v", findings)
	}
}

func TestCheckLoop_SlidingWindowAlternating(t *testing.T) {
	ct := NewCostTracker()
	tc1 := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"cmd":"ls"}`)}
	tc2 := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"cmd":"pwd"}`)}
	// A B A B A B — tc1 appears 3 times, tc2 appears 3 times; threshold=4 not yet hit
	seq := []transport.ToolCall{tc1, tc2, tc1, tc2, tc1, tc2}
	for i, tc := range seq {
		if f := ct.CheckLoop("s1", tc, 4); len(f) != 0 {
			t.Fatalf("premature detection at call %d: %v", i, f)
		}
	}
	// 7th call: tc1 appears 4th time in window → fires
	findings := ct.CheckLoop("s1", tc1, 4)
	if len(findings) != 1 || findings[0].Type != "recursive_loop" {
		t.Fatalf("expected recursive_loop for alternating A/B pattern, got %v", findings)
	}
}

func TestCheckLoop_ArgOrderNormalized(t *testing.T) {
	ct := NewCostTracker()
	// Same logical args, different key order — should hash the same
	tc1 := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"a":1,"b":2}`)}
	tc2 := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"b":2,"a":1}`)}
	for i := 0; i < 3; i++ {
		ct.CheckLoop("s1", tc1, 4)
	}
	findings := ct.CheckLoop("s1", tc2, 4)
	if len(findings) != 1 || findings[0].Type != "recursive_loop" {
		t.Fatalf("different key order should hash same → loop detected, got %v", findings)
	}
}

func TestCheckLoop_DisabledThreshold(t *testing.T) {
	ct := NewCostTracker()
	tc := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"cmd":"ls"}`)}
	for i := 0; i < 20; i++ {
		if f := ct.CheckLoop("s1", tc, 0); len(f) != 0 {
			t.Fatal("threshold=0 should disable check")
		}
	}
}

func TestCheckFanout_ExceedsMax(t *testing.T) {
	ct := NewCostTracker()
	for i := 0; i < 10; i++ {
		ct.CheckFanout("parent", fmt.Sprintf("child-%d", i), 10)
	}
	findings := ct.CheckFanout("parent", "child-overflow", 10)
	if len(findings) != 1 || findings[0].Type != "subagent_fanout_explosion" {
		t.Fatalf("expected subagent_fanout_explosion, got %v", findings)
	}
}

func TestCheckFanout_DuplicateChild(t *testing.T) {
	ct := NewCostTracker()
	for i := 0; i < 5; i++ {
		ct.CheckFanout("parent", "same-child", 3)
	}
	// same child ID should not inflate count
	if f := ct.CheckFanout("parent", "same-child", 3); len(f) != 0 {
		t.Fatalf("duplicate child should not trigger fanout explosion, got %v", f)
	}
}

func TestCheckFanout_EmptyParent(t *testing.T) {
	ct := NewCostTracker()
	if f := ct.CheckFanout("", "child", 10); len(f) != 0 {
		t.Fatalf("empty parentSessionID should be no-op, got %v", f)
	}
}

func TestCheckFanout_DisabledMax(t *testing.T) {
	ct := NewCostTracker()
	for i := 0; i < 100; i++ {
		if f := ct.CheckFanout("parent", fmt.Sprintf("child-%d", i), 0); len(f) != 0 {
			t.Fatal("maxFanout=0 should disable check")
		}
	}
}

func TestCostTracker_ConcurrentSafety(t *testing.T) {
	ct := NewCostTracker()
	tc := transport.ToolCall{Name: "bash", Arguments: json.RawMessage(`{"cmd":"ls"}`)}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sess := fmt.Sprintf("sess-%d", id%10)
			ct.CheckTokenUsage(sess, 10, 1000)
			ct.IsOverBudget(sess, 1000)
			ct.CheckLoop(sess, tc, 4)
			ct.CheckFanout("root", sess, 200)
		}(i)
	}
	wg.Wait()
}
