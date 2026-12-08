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
	Factors   map[string]int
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

// latest is the newest finding per target and protocol, and the first
// time each pair was seen. The caller holds mu.
func (m *MemStore) latest() (map[[2]string]FindingInfo, map[[2]string]FindingInfo) {
	latest := map[[2]string]FindingInfo{}
	first := map[[2]string]FindingInfo{}
	for _, f := range m.findings {
		k := [2]string{f.TargetID, f.Protocol}
		if cur, ok := latest[k]; !ok || f.CreatedAt.After(cur.CreatedAt) || (f.CreatedAt.Equal(cur.CreatedAt) && f.ID > cur.ID) {
			latest[k] = f
		}
		if cur, ok := first[k]; !ok || f.CreatedAt.Before(cur.CreatedAt) || (f.CreatedAt.Equal(cur.CreatedAt) && f.ID < cur.ID) {
			first[k] = f
		}
	}
	return latest, first
}

// Exposures implements Store.
func (m *MemStore) Exposures(_ context.Context, onlyOpen bool, limit int) ([]Exposure, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	latest, first := m.latest()
	var out []Exposure
	for k, f := range latest {
		st := m.effective(f)
		if onlyOpen && st != StatusOpen {
			continue
		}
		out = append(out, Exposure{FindingID: f.ID, Protocol: f.Protocol, Severity: f.Severity,
			Score: f.Score, Address: f.Address, Port: f.Port, CreatedAt: f.CreatedAt,
			FirstSeen: first[k].CreatedAt, Factors: f.Factors, Status: st})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].FindingID < out[j].FindingID
	})
	if n := ClampExport(limit); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

// Trend implements Store.
func (m *MemStore) Trend(ctx context.Context, days int) (Trend, error) {
	days = ClampTrendDays(days)
	start := windowStart(m.now(), days)
	p, err := m.Posture(ctx)
	if err != nil {
		return Trend{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	series, idx := emptySeries(start, days)
	_, first := m.latest()
	for _, f := range first {
		if i, ok := idx[f.CreatedAt.UTC().Format(time.DateOnly)]; ok {
			series[i].New[f.Severity]++
		}
	}
	fixedAt := map[[2]string]time.Time{}
	for _, e := range m.events {
		if e.Kind != KindDecision || e.Status != StatusFixed {
			continue
		}
		if i, ok := idx[e.CreatedAt.UTC().Format(time.DateOnly)]; ok {
			series[i].Fixed++
		}
		f := m.findings[e.FindingID]
		k := [2]string{f.TargetID, f.Protocol}
		if t, ok := fixedAt[k]; !ok || e.CreatedAt.Before(t) {
			fixedAt[k] = e.CreatedAt
		}
	}
	sum := map[string]float64{}
	mttr := map[string]MTTR{}
	for k, t := range fixedAt {
		if t.Before(start) {
			continue
		}
		f := first[k]
		x := mttr[f.Severity]
		x.Samples++
		mttr[f.Severity] = x
		sum[f.Severity] += t.Sub(f.CreatedAt).Hours()
	}
	for sev, x := range mttr {
		x.Hours = sum[sev] / float64(x.Samples)
		mttr[sev] = x
	}
	return Trend{Days: days, Series: series, MTTR: mttr, Open: p.Open}, nil
}

// Posture implements Store.
func (m *MemStore) Posture(_ context.Context) (Posture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	latest, _ := m.latest()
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
