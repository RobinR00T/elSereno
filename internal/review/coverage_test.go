package review

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestExposureSourcesAndGaps(t *testing.T) {
	now := time.Now()
	bare := Exposure{Observations: 1}
	if got := strings.Join(bare.Sources(), ","); got != "scan" {
		t.Fatalf("bare sources = %q", got)
	}
	if got := strings.Join(bare.Gaps(), ","); got != "single observation,no human review,exploitability not measured,no SHA-256 observation hash" {
		t.Fatalf("bare gaps = %q", got)
	}
	full := Exposure{Observations: 2, DecidedAt: &now, Evidence: &Evidence{}, FindingSHA256: strings.Repeat("0", 64)}
	if got := strings.Join(full.Sources(), ","); got != "scan,rescan,review,measurement" {
		t.Fatalf("full sources = %q", got)
	}
	if len(full.Gaps()) != 0 {
		t.Fatalf("full gaps = %v", full.Gaps())
	}
	if hashHex([]byte{1, 2}) != "" || len(hashHex(make([]byte, 32))) != 64 {
		t.Fatal("hashHex must render only 32-byte hashes")
	}
}

// MemStore counts every finding of a target and protocol and carries the
// newest finding's hash, as PGStore does.
func TestMemStoreExposureObservations(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	h := make([]byte, 32)
	h[0] = 0xab
	s := NewMemStore([]FindingInfo{
		{ID: "a", TargetID: "t1", Protocol: "s7", Severity: "high", Score: 80, CreatedAt: t0},
		{ID: "b", TargetID: "t1", Protocol: "s7", Severity: "high", Score: 80, CreatedAt: t0.Add(time.Hour), Hash: h},
		{ID: "c", TargetID: "t2", Protocol: "s7", Severity: "low", Score: 10, CreatedAt: t0},
	})
	xs, err := s.Exposures(context.Background(), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Exposure{}
	for _, x := range xs {
		got[x.FindingID] = x
	}
	if got["b"].Observations != 2 || !strings.HasPrefix(got["b"].FindingSHA256, "ab") {
		t.Fatalf("t1: %+v", got["b"])
	}
	if got["c"].Observations != 1 || got["c"].FindingSHA256 != "" {
		t.Fatalf("t2: %+v", got["c"])
	}
}
