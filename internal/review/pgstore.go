package review

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"local/elsereno/internal/repo"
)

// PGStore keeps review events in Postgres (migrations 00023 and 00024).
type PGStore struct{ Q repo.Querier }

// Postgres error codes mapped to review errors.
const (
	pgForeignKey = "23503"
	pgUnique     = "23505"
	pgCheck      = "23514"
)

const insertSQL = `INSERT INTO finding_review_events
    (finding_id, kind, status, reason, actor, source, decides, basis, evidence)
SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb
WHERE $7::bigint IS NULL OR EXISTS (
    SELECT 1 FROM finding_review_events p
    WHERE p.id = $7 AND p.finding_id = $1 AND p.kind = 'proposal')
RETURNING id, created_at`

// Append implements Store.
func (s PGStore) Append(ctx context.Context, e Event) (Event, error) {
	if err := e.Validate(); err != nil {
		return Event{}, err
	}
	evidence, err := encodeEvidence(e.Evidence)
	if err != nil {
		return Event{}, err
	}
	err = s.Q.QueryRow(ctx, insertSQL, e.FindingID, string(e.Kind), string(e.Status),
		e.Reason, e.Actor, string(e.Source), e.Decides, string(e.Basis), evidence).Scan(&e.ID, &e.CreatedAt)
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Event{}, ErrUnknownProposal
	case errors.As(err, &pgErr) && pgErr.Code == pgForeignKey:
		return Event{}, ErrUnknownFinding
	case errors.As(err, &pgErr) && pgErr.Code == pgUnique:
		return Event{}, ErrProposalReviewed
	case errors.As(err, &pgErr) && pgErr.Code == pgCheck:
		return Event{}, fmt.Errorf("review: refused by the database: %s", pgErr.ConstraintName)
	case err != nil:
		return Event{}, fmt.Errorf("review: append: %w", err)
	}
	return e, nil
}

// encodeEvidence returns ev as the text of a JSONB value, or nil.
func encodeEvidence(ev *Evidence) (*string, error) {
	if ev == nil {
		return nil, nil
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, fmt.Errorf("review: encode evidence: %w", err)
	}
	s := string(b)
	return &s, nil
}

// decodeEvidence reads a JSONB evidence column; nil or empty is none.
func decodeEvidence(raw []byte) (*Evidence, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var ev Evidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("review: decode evidence: %w", err)
	}
	return &ev, nil
}

const historySQL = `SELECT id, finding_id, kind, status, reason, actor, source, decides, created_at, basis, evidence
FROM finding_review_events WHERE finding_id = $1 ORDER BY id`

// History implements Store.
func (s PGStore) History(ctx context.Context, findingID string) ([]Event, error) {
	if !uuidRE.MatchString(findingID) {
		return nil, ErrBadFinding
	}
	rows, err := s.Q.Query(ctx, historySQL, findingID)
	if err != nil {
		return nil, fmt.Errorf("review: history: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var kind, status, source, basis string
		var evidence []byte
		if err := rows.Scan(&e.ID, &e.FindingID, &kind, &status, &e.Reason, &e.Actor, &source, &e.Decides,
			&e.CreatedAt, &basis, &evidence); err != nil {
			return nil, fmt.Errorf("review: scan history: %w", err)
		}
		e.Kind, e.Status, e.Source, e.Basis = Kind(kind), Status(status), Source(source), Basis(basis)
		if e.Evidence, err = decodeEvidence(evidence); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// effectiveSQL is Effective (effective.go) in SQL: the newest decision
// on any finding of the same target and protocol as the finding aliased
// l, with "fixed" reverting to open when l was seen after it.
const effectiveSQL = `COALESCE((
    SELECT CASE WHEN d.status = 'fixed' AND d.created_at < l.created_at THEN 'open' ELSE d.status END
    FROM finding_review_events d JOIN findings f2 ON f2.id = d.finding_id
    WHERE f2.target_id = l.target_id AND f2.protocol = l.protocol AND d.kind = 'decision'
    ORDER BY d.id DESC LIMIT 1), 'open')`

const undecidedSQL = `e.kind = 'proposal' AND NOT EXISTS (
    SELECT 1 FROM finding_review_events d
    WHERE d.finding_id = e.finding_id AND d.kind = 'decision' AND d.id > e.id)`

// Pending implements Store.
func (s PGStore) Pending(ctx context.Context, limit int) ([]Pending, error) {
	limit = clampLimit(limit)
	q := `SELECT e.id, e.finding_id, e.status, e.reason, e.actor, e.created_at,
       l.protocol, l.severity, l.score, host(t.address), t.port, ` + effectiveSQL + `,
       e.basis, e.evidence
FROM finding_review_events e
JOIN findings l ON l.id = e.finding_id
JOIN targets t ON t.id = l.target_id
WHERE ` + undecidedSQL + `
ORDER BY l.score DESC, e.id
LIMIT $1`
	rows, err := s.Q.Query(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("review: pending: %w", err)
	}
	defer rows.Close()
	var out []Pending
	for rows.Next() {
		var p Pending
		var status, current, basis string
		var evidence []byte
		if err := rows.Scan(&p.Proposal.ID, &p.Proposal.FindingID, &status, &p.Proposal.Reason,
			&p.Proposal.Actor, &p.Proposal.CreatedAt, &p.Protocol, &p.Severity, &p.Score,
			&p.Address, &p.Port, &current, &basis, &evidence); err != nil {
			return nil, fmt.Errorf("review: scan pending: %w", err)
		}
		p.Proposal.Basis = Basis(basis)
		if p.Proposal.Evidence, err = decodeEvidence(evidence); err != nil {
			return nil, err
		}
		p.Proposal.Kind, p.Proposal.Source = KindProposal, SourceMCP
		p.Proposal.Status, p.Current = Status(status), Status(current)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Posture implements Store.
func (s PGStore) Posture(ctx context.Context) (Posture, error) {
	q := `WITH l AS (
    SELECT DISTINCT ON (target_id, protocol) id, target_id, protocol, severity, created_at
    FROM findings ORDER BY target_id, protocol, created_at DESC, id DESC)
SELECT l.severity, ` + effectiveSQL + ` AS status, count(*) FROM l GROUP BY 1, 2`
	rows, err := s.Q.Query(ctx, q)
	if err != nil {
		return Posture{}, fmt.Errorf("review: posture: %w", err)
	}
	defer rows.Close()
	p := Posture{Counts: map[string]map[Status]int{}}
	for rows.Next() {
		var sev, status string
		var n int
		if err := rows.Scan(&sev, &status, &n); err != nil {
			return Posture{}, fmt.Errorf("review: scan posture: %w", err)
		}
		p.add(sev, Status(status), n)
	}
	if err := rows.Err(); err != nil {
		return Posture{}, err
	}
	err = s.Q.QueryRow(ctx, `SELECT count(*) FROM finding_review_events e WHERE `+undecidedSQL).Scan(&p.Pending)
	if err != nil {
		return Posture{}, fmt.Errorf("review: count pending: %w", err)
	}
	return p, nil
}

func (p *Posture) add(sev string, st Status, n int) {
	if p.Counts[sev] == nil {
		p.Counts[sev] = map[Status]int{}
	}
	p.Counts[sev][st] += n
	if st == StatusOpen {
		p.Open += n
	}
}

const (
	defaultLimit = 50
	maxLimit     = 200
)

func clampLimit(n int) int {
	if n <= 0 {
		return defaultLimit
	}
	return min(n, maxLimit)
}

// EffectiveSQLForTest exposes the SQL form of Effective to the
// integration test, which checks it against a real Postgres.
const EffectiveSQLForTest = effectiveSQL
