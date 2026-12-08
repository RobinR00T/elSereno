package review

import (
	"context"
	"testing"
	"time"
)

func TestExposuresAndTrend(t *testing.T) {
	ctx := context.Background()
	m, clock := newStore()
	// f1 (vnc, high) first seen 08-12 10:00; fixed by a person 30 h later.
	*clock = clock.Add(30 * time.Hour)
	if _, err := Decide(ctx, m, f1, StatusFixed, "patched", "ana", nil); err != nil {
		t.Fatal(err)
	}
	all, err := m.Exposures(ctx, false, 0)
	if err != nil || len(all) != 2 || all[0].FindingID != f1 || all[0].Status != StatusFixed || all[1].Status != StatusOpen {
		t.Fatalf("exposures: %+v %v", all, err)
	}
	open, _ := m.Exposures(ctx, true, 0)
	if len(open) != 1 || open[0].FindingID != f2 {
		t.Fatalf("open exposures: %+v", open)
	}

	tr, err := m.Trend(ctx, 3) // 07-12, 08-12, 09-12
	if err != nil {
		t.Fatal(err)
	}
	if tr.Days != 3 || len(tr.Series) != 3 || tr.Series[0].Date != "2026-12-07" || tr.Series[2].Date != "2026-12-09" {
		t.Fatalf("series dates: %+v", tr.Series)
	}
	if tr.Series[1].New["high"] != 1 || tr.Series[1].New["medium"] != 1 || tr.Series[2].Fixed != 1 {
		t.Fatalf("series counts: %+v", tr.Series)
	}
	if got := tr.MTTR["high"]; got.Samples != 1 || got.Hours != 30 {
		t.Fatalf("mttr high: %+v", got)
	}
	if _, ok := tr.MTTR["medium"]; ok || tr.Open != 1 {
		t.Fatalf("mttr medium or open: %+v open=%d", tr.MTTR, tr.Open)
	}
	// A window that ends before the fix has no MTTR sample: a 1-day
	// window today (09-12) still sees the fix, a later one does not.
	*clock = clock.Add(72 * time.Hour)
	tr, _ = m.Trend(ctx, 1)
	if len(tr.MTTR) != 0 || tr.Series[0].Fixed != 0 {
		t.Fatalf("old fix leaked into a later window: %+v", tr)
	}
}

func TestClamps(t *testing.T) {
	if ClampTrendDays(0) != 30 || ClampTrendDays(999) != 365 || ClampTrendDays(7) != 7 {
		t.Fatal("ClampTrendDays")
	}
	if ClampExport(0) != 5000 || ClampExport(9999) != 5000 || ClampExport(10) != 10 {
		t.Fatal("ClampExport")
	}
}
