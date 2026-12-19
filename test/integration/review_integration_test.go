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
	"local/elsereno/internal/repo"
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
	// A fresh documentation-range address per run, so the test can run
	// again on the same database (targets are unique by address, port).
	var ab [2]byte
	if _, err := rand.Read(ab[:]); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("198.18.%d.%d", ab[0], ab[1])
	mustExec(`INSERT INTO targets (id, address, port) VALUES ($1, $2::inet, 5900)`, target, addr)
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
			found = x.Address == addr && x.Port == 5900 && x.Current == review.StatusOpen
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
	// Exposures: the pair's newest finding (f2), reopened, with the first
	// sighting of f1 and the address of the target.
	ex, err := s.Exposures(ctx, false, 5000)
	if err != nil {
		t.Fatalf("exposures: %v", err)
	}
	var mine *review.Exposure
	for i := range ex {
		if ex[i].FindingID == f2 {
			mine = &ex[i]
		}
	}
	if mine == nil || mine.Status != review.StatusOpen || mine.Address != addr || mine.Port != 5900 ||
		mine.FirstSeen.Sub(t0).Abs() > time.Microsecond || mine.Factors == nil {
		t.Fatalf("exposure of f2: %+v", mine)
	}
	// Both findings of the pair are observations; the stored one-byte
	// hash is not a SHA-256, so none is reported (and it is a data gap).
	if mine.Observations != 2 || mine.FindingSHA256 != "" {
		t.Fatalf("exposure observations/hash: %d %q", mine.Observations, mine.FindingSHA256)
	}
	// Migration 00024: the basis and the measurement are stored, read
	// back, and refused by the database when they contradict each other.
	if _, err := pool.Exec(ctx, `INSERT INTO finding_review_events (finding_id, kind, status, actor, source, basis)
VALUES ($1, 'decision', 'accepted', 'x', 'web', 'difficulty_measured')`, f2); err == nil {
		t.Fatal("database accepted a measured basis with no evidence")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO finding_review_events (finding_id, kind, status, actor, source, basis)
VALUES ($1, 'decision', 'open', 'x', 'web', 'other')`, f2); err == nil {
		t.Fatal("database accepted a basis on a status other than accepted")
	}
	ev := review.Evidence{Achieved: review.AchievedRead, Successes: 3, Attempts: 30,
		Deployments: "RealVNC 6.1, HMI image", Minutes: 60, HumanHelp: review.HelpGuided}
	if _, err := review.DecideWith(ctx, s, f2, review.StatusOpen, "lab", "ana", nil, review.Rationale{Evidence: &ev}); err != nil {
		t.Fatalf("decide with evidence: %v", err)
	}
	pp, err := review.ProposeWith(ctx, s, f2, review.StatusAccepted, "hard", "mcp:test",
		review.Rationale{Basis: review.BasisDifficultyAssumed})
	if err != nil {
		t.Fatalf("propose with basis: %v", err)
	}
	pend, err = s.Pending(ctx, 200)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	seen := false
	for _, x := range pend {
		if x.Proposal.ID == pp.ID {
			seen = x.Proposal.Basis == review.BasisDifficultyAssumed && x.Proposal.Evidence == nil
		}
	}
	if !seen {
		t.Fatalf("pending proposal lost its basis: %+v", pend)
	}
	if _, err := review.DecideWith(ctx, s, f2, review.StatusAccepted, "", "luis", &pp.ID,
		review.Rationale{Basis: review.BasisDifficultyAssumed}); err != nil {
		t.Fatalf("accept on assumed difficulty: %v", err)
	}
	h, err = s.History(ctx, f2)
	if err != nil || len(h) != 3 || h[0].Evidence == nil || *h[0].Evidence != ev || h[2].Basis != review.BasisDifficultyAssumed {
		t.Fatalf("history of f2: %+v %v", h, err)
	}
	ex, err = s.Exposures(ctx, false, 5000)
	if err != nil {
		t.Fatalf("exposures: %v", err)
	}
	mine = nil
	for i := range ex {
		if ex[i].FindingID == f2 {
			mine = &ex[i]
		}
	}
	if mine == nil || mine.Status != review.StatusAccepted || mine.Basis != review.BasisDifficultyAssumed ||
		mine.DecidedAt == nil || mine.Evidence == nil || *mine.Evidence != ev || !review.IsParked(*mine) {
		t.Fatalf("exposure of f2 after the acceptance: %+v", mine)
	}
	// Trend: the fix of today is counted and gives a high MTTR sample.
	tr, err := s.Trend(ctx, 2)
	if err != nil {
		t.Fatalf("trend: %v", err)
	}
	if len(tr.Series) != 2 || tr.Series[1].Fixed < 1 || tr.MTTR["high"].Samples < 1 || tr.MTTR["high"].Hours <= 0 {
		t.Fatalf("trend: %+v", tr)
	}
}

// TestAuditCadenceOnPostgres: the cadence query binds days as an int.
// Until 08-12-2026 it built the interval with `$1 || ' days'` and every
// call failed with "unable to encode 7 into text format".
func TestAuditCadenceOnPostgres(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" && os.Getenv("ELSERENO_TEST_DB") == "" {
		t.Skip("set DATABASE_URL or ELSERENO_TEST_DB to enable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.New(ctx, dsn(), config.TLSAuto, 2)
	if err != nil {
		t.Fatalf("db.New: %v", err)
	}
	defer pool.Close()
	if err := db.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	for _, et := range []string{"", "proxy_allowlist_reload"} {
		if _, err := repo.ListAuditCadence(ctx, pool, et, 7); err != nil {
			t.Fatalf("ListAuditCadence(%q, 7): %v", et, err)
		}
	}
}
