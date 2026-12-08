//go:build integration

package integration_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"local/elsereno/internal/config"
	"local/elsereno/internal/db"
	"local/elsereno/internal/review"
)

func randUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// TestReviewStoreOnPostgres runs the review rules against migration
// 00023: the database refuses an assistant decision even when the Go
// validation is bypassed, a proposal is answered once, history cannot be
// edited, and "fixed" reopens when the same target and protocol is seen
// again.
func TestReviewStoreOnPostgres(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" && os.Getenv("ELSERENO_TEST_DB") == "" {
		t.Skip("set DATABASE_URL or ELSERENO_TEST_DB to enable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.New(ctx, dsn(), config.TLSAuto, 4)
	if err != nil {
		t.Fatalf("db.New: %v", err)
	}
	defer pool.Close()
	if err := db.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	run, target, f1, f2 := randUUID(t), randUUID(t), randUUID(t), randUUID(t)
	t0 := time.Now().UTC().Add(-time.Hour)
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	mustExec(`INSERT INTO runs (id, started_at, status) VALUES ($1, $2, 'done')`, run, t0)
	mustExec(`INSERT INTO targets (id, address, port) VALUES ($1, '192.0.2.77'::inet, 5900)`, target)
	insertFinding := func(id string, at time.Time) {
		mustExec(`INSERT INTO findings (id, run_id, target_id, protocol, severity, score, finding_hash, created_at, factors)
VALUES ($1, $2, $3, 'vnc', 'high', 75, '\x00'::bytea, $4, '{}'::jsonb)`, id, run, target, at)
	}
	insertFinding(f1, t0)

	s := review.PGStore{Q: pool}
	p, err := review.Propose(ctx, s, f1, review.StatusFixed, "patched?", "mcp:test")
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	// The database refuses an assistant decision on its own.
	_, err = pool.Exec(ctx, `INSERT INTO finding_review_events (finding_id, kind, status, actor, source)
VALUES ($1, 'decision', 'fixed', 'mcp:test', 'mcp')`, f1)
	if err == nil {
		t.Fatal("database accepted an assistant decision")
	}
	// Append-only.
	if _, err := pool.Exec(ctx, `UPDATE finding_review_events SET status = 'accepted' WHERE id = $1`, p.ID); err == nil {
		t.Fatal("database allowed editing review history")
	}
	if _, err := review.Propose(ctx, s, randUUID(t), review.StatusFixed, "", "mcp:test"); !errors.Is(err, review.ErrUnknownFinding) {
		t.Fatalf("unknown finding: %v", err)
	}
	pend, err := s.Pending(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range pend {
		if x.Proposal.ID == p.ID {
			found = x.Address == "192.0.2.77" && x.Port == 5900 && x.Current == review.StatusOpen
		}
	}
	if !found {
		t.Fatalf("proposal %d missing or wrong in pending: %+v", p.ID, pend)
	}
	if _, err := review.Decide(ctx, s, f1, review.StatusFixed, "", "ana", &p.ID); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if _, err := review.Decide(ctx, s, f1, review.StatusOpen, "", "luis", &p.ID); !errors.Is(err, review.ErrProposalReviewed) {
		t.Fatalf("second answer: %v", err)
	}
	h, err := s.History(ctx, f1)
	if err != nil || review.Current(h) != review.StatusFixed {
		t.Fatalf("history %+v %v", h, err)
	}
	// Seen again after "fixed": the newest finding of the pair is open.
	insertFinding(f2, time.Now().UTC().Add(time.Minute))
	var st string
	if err := pool.QueryRow(ctx, `SELECT `+review.EffectiveSQLForTest+` FROM findings l WHERE l.id = $1`, f2).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != string(review.StatusOpen) {
		t.Fatalf("fixed must reopen on a later finding, got %s", st)
	}
	if _, err := s.Posture(ctx); err != nil {
		t.Fatalf("posture: %v", err)
	}
}
