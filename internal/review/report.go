package review

import (
	"time"
)

// Exposure is the newest finding of one target and protocol with its
// effective status: what an export or a report lists. Every field is
// written by ElSereno (protocol, address, scores); no device text.
type Exposure struct {
	FindingID string         `json:"finding_id"`
	Protocol  string         `json:"protocol"`
	Severity  string         `json:"severity"`
	Score     int            `json:"score"`
	Address   string         `json:"address"`
	Port      int            `json:"port"`
	CreatedAt time.Time      `json:"created_at"`
	FirstSeen time.Time      `json:"first_seen"`
	Factors   map[string]int `json:"factors,omitempty"`
	Status    Status         `json:"status"`
	// Basis is the basis of the decision that gives Status; empty when
	// no decision applies or it stated none.
	Basis Basis `json:"basis,omitempty"`
	// DecidedAt is when that decision was taken; nil with no decision.
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	// Evidence is the newest exploitability measurement a person
	// recorded for this target and protocol, whatever it decided.
	Evidence *Evidence `json:"evidence,omitempty"`
	// Observations is how many scan findings were recorded for this
	// target and protocol, across runs.
	Observations int `json:"observations"`
	// FindingSHA256 is the hex SHA-256 observation hash of the newest
	// finding (what the plugin saw, hashed with the target); "" when the
	// stored hash is not 32 bytes.
	FindingSHA256 string `json:"finding_sha256,omitempty"`
}

// TrendDay is one UTC day of the trend: target/protocol pairs seen for
// the first time that day, by severity, and "fixed" decisions taken.
type TrendDay struct {
	Date  string         `json:"date"`
	New   map[string]int `json:"new"`
	Fixed int            `json:"fixed"`
}

// MTTR is the mean time to remediate of one severity: from the first
// time a target/protocol pair was seen to its first "fixed" decision,
// over the pairs fixed inside the window.
type MTTR struct {
	Hours   float64 `json:"hours"`
	Samples int     `json:"samples"`
}

// Trend is the window the dashboard draws.
type Trend struct {
	Days   int             `json:"days"`
	Series []TrendDay      `json:"series"`
	MTTR   map[string]MTTR `json:"mttr"`
	// Open is the backlog now: findings whose current status is open.
	Open int `json:"open"`
}

const (
	defaultTrendDays = 30
	maxTrendDays     = 365
	maxExport        = 5000
)

// ClampTrendDays bounds a requested window to [1, 365]; 0 or less is 30.
func ClampTrendDays(d int) int {
	if d <= 0 {
		return defaultTrendDays
	}
	return min(d, maxTrendDays)
}

// ClampExport bounds an export to [1, 5000]; 0 or less is 5000.
func ClampExport(n int) int {
	if n <= 0 {
		return maxExport
	}
	return min(n, maxExport)
}

// windowStart is the UTC midnight that opens a window of days ending today.
func windowStart(now time.Time, days int) time.Time {
	y, m, d := now.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
}

// emptySeries returns one zeroed day per date of the window, oldest first.
func emptySeries(start time.Time, days int) ([]TrendDay, map[string]int) {
	series := make([]TrendDay, days)
	idx := make(map[string]int, days)
	for i := range series {
		d := start.AddDate(0, 0, i).Format(time.DateOnly)
		series[i] = TrendDay{Date: d, New: map[string]int{}}
		idx[d] = i
	}
	return series, idx
}
