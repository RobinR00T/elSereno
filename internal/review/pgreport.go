package review

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Compile-time checks: both stores implement Store.
var (
	_ Store = PGStore{}
	_ Store = (*MemStore)(nil)
)

// firstSeenSQL is the first finding of every target and protocol.
const firstSeenSQL = `SELECT DISTINCT ON (target_id, protocol) target_id, protocol, severity, created_at
    FROM findings ORDER BY target_id, protocol, created_at, id`

// Exposures implements Store.
func (s PGStore) Exposures(ctx context.Context, onlyOpen bool, limit int) ([]Exposure, error) {
	q := `WITH l AS (
    SELECT DISTINCT ON (target_id, protocol) id, target_id, protocol, severity, score, created_at, factors
    FROM findings ORDER BY target_id, protocol, created_at DESC, id DESC),
fs AS (` + firstSeenSQL + `),
x AS (
    SELECT l.id, l.protocol, l.severity, l.score, host(t.address) AS address, t.port, l.created_at,
           fs.created_at AS first_seen, l.factors, ` + effectiveSQL + ` AS status
    FROM l JOIN targets t ON t.id = l.target_id
    JOIN fs ON fs.target_id = l.target_id AND fs.protocol = l.protocol)
SELECT id, protocol, severity, score, address, port, created_at, first_seen, factors, status
FROM x WHERE NOT $1 OR status = 'open'
ORDER BY score DESC, id
LIMIT $2`
	rows, err := s.Q.Query(ctx, q, onlyOpen, ClampExport(limit))
	if err != nil {
		return nil, fmt.Errorf("review: exposures: %w", err)
	}
	defer rows.Close()
	var out []Exposure
	for rows.Next() {
		var e Exposure
		var factors []byte
		var status string
		if err := rows.Scan(&e.FindingID, &e.Protocol, &e.Severity, &e.Score, &e.Address, &e.Port,
			&e.CreatedAt, &e.FirstSeen, &factors, &status); err != nil {
			return nil, fmt.Errorf("review: scan exposure: %w", err)
		}
		if len(factors) > 0 {
			if err := json.Unmarshal(factors, &e.Factors); err != nil {
				return nil, fmt.Errorf("review: factors of %s: %w", e.FindingID, err)
			}
		}
		e.Status = Status(status)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Trend implements Store.
func (s PGStore) Trend(ctx context.Context, days int) (Trend, error) {
	days = ClampTrendDays(days)
	start := windowStart(time.Now(), days)
	series, idx := emptySeries(start, days)
	tr := Trend{Days: days, Series: series, MTTR: map[string]MTTR{}}
	if err := s.trendNew(ctx, start, series, idx); err != nil {
		return Trend{}, fmt.Errorf("review: trend new: %w", err)
	}
	if err := s.trendFixed(ctx, start, series, idx); err != nil {
		return Trend{}, fmt.Errorf("review: trend fixed: %w", err)
	}
	if err := s.trendMTTR(ctx, start, tr.MTTR); err != nil {
		return Trend{}, fmt.Errorf("review: trend mttr: %w", err)
	}
	p, err := s.Posture(ctx)
	if err != nil {
		return Trend{}, err
	}
	tr.Open = p.Open
	return tr, nil
}

// trendNew counts the pairs first seen each day, by severity.
func (s PGStore) trendNew(ctx context.Context, start time.Time, series []TrendDay, idx map[string]int) error {
	q := `WITH fs AS (` + firstSeenSQL + `)
SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), severity, count(*)
FROM fs WHERE created_at >= $1 GROUP BY 1, 2`
	return s.eachRow(ctx, q, start, func(scan func(...any) error) error {
		var d, sev string
		var n int
		if err := scan(&d, &sev, &n); err != nil {
			return err
		}
		if i, ok := idx[d]; ok {
			series[i].New[sev] += n
		}
		return nil
	})
}

// trendFixed counts the "fixed" decisions taken each day.
func (s PGStore) trendFixed(ctx context.Context, start time.Time, series []TrendDay, idx map[string]int) error {
	q := `SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), count(*)
FROM finding_review_events
WHERE kind = 'decision' AND status = 'fixed' AND created_at >= $1 GROUP BY 1`
	return s.eachRow(ctx, q, start, func(scan func(...any) error) error {
		var d string
		var n int
		if err := scan(&d, &n); err != nil {
			return err
		}
		if i, ok := idx[d]; ok {
			series[i].Fixed += n
		}
		return nil
	})
}

// trendMTTR averages first sighting to first "fixed" decision per
// severity, over the pairs fixed inside the window.
func (s PGStore) trendMTTR(ctx context.Context, start time.Time, out map[string]MTTR) error {
	q := `WITH fs AS (` + firstSeenSQL + `),
fix AS (
    SELECT f.target_id, f.protocol, min(d.created_at) AS fixed_at
    FROM finding_review_events d JOIN findings f ON f.id = d.finding_id
    WHERE d.kind = 'decision' AND d.status = 'fixed' GROUP BY 1, 2)
SELECT fs.severity, avg(extract(epoch FROM fix.fixed_at - fs.created_at))::float8 / 3600, count(*)
FROM fs JOIN fix ON fix.target_id = fs.target_id AND fix.protocol = fs.protocol
WHERE fix.fixed_at >= $1 GROUP BY 1`
	return s.eachRow(ctx, q, start, func(scan func(...any) error) error {
		var sev string
		var m MTTR
		if err := scan(&sev, &m.Hours, &m.Samples); err != nil {
			return err
		}
		out[sev] = m
		return nil
	})
}

// eachRow runs q with one argument and calls fn per row.
func (s PGStore) eachRow(ctx context.Context, q string, arg any, fn func(scan func(...any) error) error) error {
	rows, err := s.Q.Query(ctx, q, arg)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}
