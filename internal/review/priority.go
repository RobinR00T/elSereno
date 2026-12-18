package review

import (
	"math"
	"sort"

	"local/elsereno/internal/core"
)

// Where a term of the rubric came from.
const (
	FromMeasured    = "measured"     // an Evidence record
	FromAssumed     = "assumed"      // no measurement: taken as the worst case
	FromImpactClass = "impact_class" // the finding's impact_class factor
	FromScore       = "score"        // no impact_class factor: the score stands in
)

// Priority is the rubric
//
//	value = reliability x exposed x importance
//
// for one exposure. It orders what to fix first; it is not a score and
// has no fixed range (exposed is a count).
type Priority struct {
	Value float64 `json:"value"`
	// Reliability is how often exploitation works, in (0, 1].
	Reliability float64 `json:"reliability"`
	// ReliabilityFrom is "measured" or "assumed". An unmeasured finding
	// is assumed fully reliable: difficulty nobody measured never
	// lowers a priority.
	ReliabilityFrom string `json:"reliability_from"`
	// Exposed is how many targets in the same listing show this
	// protocol with the same status: how many systems share the fix.
	Exposed int `json:"exposed"`
	// Importance is how much the system matters, in [0, 1].
	Importance     float64 `json:"importance"`
	ImportanceFrom string  `json:"importance_from"`
}

// Ranked is an exposure with its priority.
type Ranked struct {
	Exposure
	Priority Priority `json:"priority"`
}

// Reliability is the reliability the rubric uses for ev.
//
// No evidence: 1, assumed. Some successes: successes over attempts. No
// success in n attempts: the rule-of-three upper bound 3/n (capped at
// 1), because a handful of failed attempts does not show a rate of
// zero, only that the rate is probably below 3/n.
func Reliability(ev *Evidence) (float64, string) {
	if ev == nil || ev.Attempts <= 0 {
		return 1, FromAssumed
	}
	if ev.Successes == 0 {
		return math.Min(1, 3/float64(ev.Attempts)), FromMeasured
	}
	return ev.Rate(), FromMeasured
}

func importance(e Exposure) (float64, string) {
	if v, ok := e.Factors["impact_class"]; ok {
		return clamp01(float64(v) / 100), FromImpactClass
	}
	return clamp01(float64(e.Score) / 100), FromScore
}

func clamp01(v float64) float64 { return math.Max(0, math.Min(1, v)) }

// Prioritise ranks rows by the rubric, highest first; ties go to the
// higher score, then to the finding id. Exposed counts within rows, so
// pass the whole listing (Exposures with onlyOpen), not one page of it.
func Prioritise(rows []Exposure) []Ranked {
	type key struct {
		protocol string
		status   Status
	}
	exposed := map[key]int{}
	for _, e := range rows {
		exposed[key{e.Protocol, e.Status}]++
	}
	out := make([]Ranked, 0, len(rows))
	for _, e := range rows {
		p := Priority{Exposed: exposed[key{e.Protocol, e.Status}]}
		p.Reliability, p.ReliabilityFrom = Reliability(e.Evidence)
		p.Importance, p.ImportanceFrom = importance(e)
		p.Value = math.Round(p.Reliability*float64(p.Exposed)*p.Importance*1000) / 1000
		out = append(out, Ranked{Exposure: e, Priority: p})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Priority.Value != b.Priority.Value {
			return a.Priority.Value > b.Priority.Value
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.FindingID < b.FindingID
	})
	return out
}

// IsParked reports whether e was set aside on difficulty nobody
// measured: accepted with basis difficulty_assumed, or accepted with no
// basis at all (which is every acceptance older than migration 00024).
func IsParked(e Exposure) bool {
	return e.Status == StatusAccepted && (e.Basis == BasisDifficultyAssumed || e.Basis == BasisUnstated)
}

// Parked returns the exposures of rows to look at again, oldest
// decision first: the longer an assumption has stood, the more the
// ways to exploit it have moved since.
func Parked(rows []Exposure) []Exposure {
	var out []Exposure
	for _, e := range rows {
		if IsParked(e) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].DecidedAt, out[j].DecidedAt
		switch {
		case a != nil && b != nil && !a.Equal(*b):
			return a.Before(*b)
		case (a == nil) != (b == nil):
			return a != nil
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].FindingID < out[j].FindingID
	})
	return out
}

// Chain is two or more exposures on one address that are still there
// (open, or parked on unmeasured difficulty). Each may look small alone;
// what one gives (a session, a credential, a reading) can be what the
// next one needed.
type Chain struct {
	Address string `json:"address"`
	// Combined is 100 x (1 - product of (1 - score/100)) over the
	// members: never below the highest member, and higher the more
	// members there are. A signal to review them together, not a
	// measurement that the chain works.
	Combined int    `json:"combined"`
	Severity string `json:"severity"`
	// Escalates is true when Severity is above every member's own.
	Escalates bool `json:"escalates"`
	// Parked counts the members that are parked.
	Parked  int        `json:"parked"`
	Members []Exposure `json:"members"`
}

// Chains groups rows by address. Pass the listing with every status:
// a parked member only shows up there.
func Chains(rows []Exposure) []Chain {
	by := map[string][]Exposure{}
	for _, e := range rows {
		if e.Status == StatusOpen || IsParked(e) {
			by[e.Address] = append(by[e.Address], e)
		}
	}
	var out []Chain
	for addr, ms := range by {
		if len(ms) < 2 {
			continue
		}
		sort.SliceStable(ms, func(i, j int) bool {
			if ms[i].Score != ms[j].Score {
				return ms[i].Score > ms[j].Score
			}
			return ms[i].FindingID < ms[j].FindingID
		})
		c := Chain{Address: addr, Members: ms}
		miss := 1.0
		for _, m := range ms {
			miss *= 1 - clamp01(float64(m.Score)/100)
			if IsParked(m) {
				c.Parked++
			}
		}
		c.Combined = int(math.Round(100 * (1 - miss)))
		sev := core.SeverityFromScore(c.Combined)
		c.Severity = string(sev)
		c.Escalates = sev != core.SeverityFromScore(ms[0].Score)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Combined != out[j].Combined {
			return out[i].Combined > out[j].Combined
		}
		return out[i].Address < out[j].Address
	})
	return out
}
