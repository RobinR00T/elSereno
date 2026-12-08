package review

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	f1 = "11111111-1111-1111-1111-111111111111"
	f2 = "22222222-2222-2222-2222-222222222222"
	f3 = "33333333-3333-3333-3333-333333333333"
)

func newStore() (*MemStore, *time.Time) {
	t0 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	clock := t0
	m := NewMemStore([]FindingInfo{
		{ID: f1, TargetID: "t1", Protocol: "vnc", Severity: "high", Score: 75, Address: "192.0.2.10", Port: 5900, CreatedAt: t0},
		{ID: f2, TargetID: "t2", Protocol: "modbus", Severity: "medium", Score: 50, Address: "192.0.2.11", Port: 502, CreatedAt: t0},
	})
	m.now = func() time.Time { return clock }
	return m, &clock
}

func TestAgentCannotDecide(t *testing.T) {
	m, _ := newStore()
	_, err := m.Append(context.Background(), Event{FindingID: f1, Kind: KindDecision, Status: StatusFixed, Actor: "mcp:x", Source: SourceMCP})
	if !errors.Is(err, ErrAgentDecision) {
		t.Fatalf("want ErrAgentDecision, got %v", err)
	}
}

func TestValidate(t *testing.T) {
	ok := Event{FindingID: f1, Kind: KindProposal, Status: StatusFixed, Actor: "a", Source: SourceMCP}
	cases := map[string]func(*Event){
		"bad finding": func(e *Event) { e.FindingID = "x' OR 1=1" },
		"bad status":  func(e *Event) { e.Status = "closed" },
		"long reason": func(e *Event) { e.Reason = strings.Repeat("é", MaxReason+1) },
		"bad utf8":    func(e *Event) { e.Reason = "\xff" },
		"no actor":    func(e *Event) { e.Actor = "" },
		"bad source":  func(e *Event) { e.Source = "cli" },
		"proposal decides": func(e *Event) {
			one := int64(1)
			e.Decides = &one
		},
	}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range cases {
		e := ok
		mut(&e)
		if e.Validate() == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := ParseStatus("fixed"); err != nil {
		t.Fatal(err)
	}
}

func TestProposeDecideFlow(t *testing.T) {
	ctx := context.Background()
	m, clock := newStore()
	p, err := Propose(ctx, m, f1, StatusFalsePositive, "honeypot banner", "mcp:claude")
	if err != nil {
		t.Fatal(err)
	}
	if pend, _ := m.Pending(ctx, 0); len(pend) != 1 || pend[0].Current != StatusOpen || pend[0].Address != "192.0.2.10" {
		t.Fatalf("pending %+v", pend)
	}
	pos, _ := m.Posture(ctx)
	if pos.Open != 2 || pos.Pending != 1 {
		t.Fatalf("posture %+v", pos)
	}
	// A proposal changes nothing; a decision on another finding's
	// proposal is refused.
	if _, err := Decide(ctx, m, f2, StatusAccepted, "", "ana", &p.ID); !errors.Is(err, ErrUnknownProposal) {
		t.Fatalf("cross-finding decision: %v", err)
	}
	*clock = clock.Add(time.Minute)
	if _, err := Decide(ctx, m, f1, StatusFalsePositive, "confirmed honeypot", "ana", &p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Decide(ctx, m, f1, StatusOpen, "", "luis", &p.ID); !errors.Is(err, ErrProposalReviewed) {
		t.Fatalf("second answer: %v", err)
	}
	h, _ := m.History(ctx, f1)
	if Current(h) != StatusFalsePositive || len(h) != 2 {
		t.Fatalf("history %+v", h)
	}
	if pend, _ := m.Pending(ctx, 0); len(pend) != 0 {
		t.Fatalf("still pending %+v", pend)
	}
	pos, _ = m.Posture(ctx)
	if pos.Open != 1 || pos.Counts["high"][StatusFalsePositive] != 1 || pos.Pending != 0 {
		t.Fatalf("posture %+v", pos)
	}
}

func TestFixedReopensWhenSeenAgain(t *testing.T) {
	ctx := context.Background()
	m, clock := newStore()
	if _, err := Decide(ctx, m, f2, StatusFixed, "patched", "ana", nil); err != nil {
		t.Fatal(err)
	}
	if pos, _ := m.Posture(ctx); pos.Counts["medium"][StatusFixed] != 1 {
		t.Fatalf("posture %+v", pos)
	}
	// A rescan after the decision sees the same target and protocol.
	*clock = clock.Add(time.Hour)
	m.findings[f3] = FindingInfo{ID: f3, TargetID: "t2", Protocol: "modbus", Severity: "medium", Score: 50, CreatedAt: *clock}
	if pos, _ := m.Posture(ctx); pos.Counts["medium"][StatusOpen] != 1 || pos.Open != 2 {
		t.Fatalf("fixed must reopen: %+v", pos)
	}
	// Accepted carries across rescans.
	if _, err := Decide(ctx, m, f3, StatusAccepted, "compensating control", "ana", nil); err != nil {
		t.Fatal(err)
	}
	if pos, _ := m.Posture(ctx); pos.Counts["medium"][StatusAccepted] != 1 {
		t.Fatalf("posture %+v", pos)
	}
}

func TestNilStore(t *testing.T) {
	if _, err := Propose(context.Background(), nil, f1, StatusFixed, "", "x"); !errors.Is(err, ErrNoStore) {
		t.Fatal(err)
	}
}
