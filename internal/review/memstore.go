package review

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"
)

// FindingInfo is what MemStore needs to know about a finding.
type FindingInfo struct {
	ID        string
	TargetID  string
	Protocol  string
	Severity  string
	Score     int
	Address   string
	Port      int
	CreatedAt time.Time
}

// MemStore is an in-memory Store with the same rules as PGStore,
// including the ones migration 00023 enforces. It backs tests and
// demos; it keeps nothing across restarts.
type MemStore struct {
	mu       sync.Mutex
	findings map[string]FindingInfo
	events   []Event
	now      func() time.Time
}

// NewMemStore returns a MemStore over the given findings.
func NewMemStore(findings []FindingInfo) *MemStore {
	m := &MemStore{findings: map[string]FindingInfo{}, now: time.Now}
	for _, f := range findings {
		m.findings[f.ID] = f
	}
	return m
}

// Append implements Store.
func (m *MemStore) Append(_ context.Context, e Event) (Event, error) {
	if err := e.Validate(); err != nil {
		return Event{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.findings[e.FindingID]; !ok {
		return Event{}, ErrUnknownFinding
	}
	if e.Decides != nil {
		i := slices.IndexFunc(m.events, func(p Event) bool { return p.ID == *e.Decides })
		if i < 0 || m.events[i].FindingID != e.FindingID || m.events[i].Kind != KindProposal {
			return Event{}, ErrUnknownProposal
		}
		if slices.ContainsFunc(m.events, func(d Event) bool { return d.Decides != nil && *d.Decides == *e.Decides }) {
			return Event{}, ErrProposalReviewed
		}
	}
	e.ID = int64(len(m.events) + 1)
	e.CreatedAt = m.now().UTC()
	m.events = append(m.events, e)
	return e, nil
}

// History implements Store.
func (m *MemStore) History(_ context.Context, findingID string) ([]Event, error) {
	if !uuidRE.MatchString(findingID) {
		return nil, ErrBadFinding
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Event
	for _, e := range m.events {
		if e.FindingID == findingID {
			out = append(out, e)
		}
	}
	return out, nil
}

// effective is Effective over every finding of l's target and protocol.
// The caller holds mu.
func (m *MemStore) effective(l FindingInfo) Status {
	for i := len(m.events) - 1; i >= 0; i-- {
		d := m.events[i]
		f := m.findings[d.FindingID]
		if d.Kind == KindDecision && f.TargetID == l.TargetID && f.Protocol == l.Protocol {
			return Effective(d, l.CreatedAt)
		}
	}
	return StatusOpen
}

func (m *MemStore) undecided(e Event, after int) bool {
	if e.Kind != KindProposal {
		return false
	}
	for _, d := range m.events[after+1:] {
		if d.FindingID == e.FindingID && d.Kind == KindDecision {
			return false
		}
	}
	return true
}

// Pending implements Store.
func (m *MemStore) Pending(_ context.Context, limit int) ([]Pending, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Pending
	for i, e := range m.events {
		if !m.undecided(e, i) {
			continue
		}
		f := m.findings[e.FindingID]
		out = append(out, Pending{Proposal: e, Protocol: f.Protocol, Severity: f.Severity,
			Score: f.Score, Address: f.Address, Port: f.Port, Current: m.effective(f)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if n := clampLimit(limit); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

// Posture implements Store.
func (m *MemStore) Posture(_ context.Context) (Posture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	latest := map[[2]string]FindingInfo{}
	for _, f := range m.findings {
		k := [2]string{f.TargetID, f.Protocol}
		if cur, ok := latest[k]; !ok || f.CreatedAt.After(cur.CreatedAt) || (f.CreatedAt.Equal(cur.CreatedAt) && f.ID > cur.ID) {
			latest[k] = f
		}
	}
	p := Posture{Counts: map[string]map[Status]int{}}
	for _, f := range latest {
		p.add(f.Severity, m.effective(f), 1)
	}
	for i, e := range m.events {
		if m.undecided(e, i) {
			p.Pending++
		}
	}
	return p, nil
}
