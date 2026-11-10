package scanner

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"local/elsereno/internal/core"
)

func intp(v int) *int                     { return &v }
func durp(v time.Duration) *time.Duration { return &v }

func TestResolvePace(t *testing.T) {
	t.Parallel()
	d := PaceDefaults{MaxConcurrentTargets: 100, MaxConcurrentPerHost: 1}
	tests := []struct {
		name string
		req  PaceRequest
		d    PaceDefaults
		want EffectivePace
	}{
		{"empty request is normal over the config caps", PaceRequest{}, d,
			EffectivePace{Profile: "normal", MaxConcurrent: 100, MaxPerHost: 1, MaxRetries: 2}},
		{"no config caps leaves MaxConcurrent to the scanner default, floors per-host at 1", PaceRequest{}, PaceDefaults{},
			EffectivePace{Profile: "normal", MaxPerHost: 1, MaxRetries: 2}},
		{"profile names are case-insensitive", PaceRequest{Profile: " Safe "}, d,
			EffectivePace{Profile: "safe", MaxConcurrent: 16, MaxPerHost: 1, MinHostInterval: time.Second, RatePerSecond: 10, MaxRetries: 1}},
		{"omitted interval, rate and retries keep the profile's", PaceRequest{Profile: "fragile"}, d,
			EffectivePace{Profile: "fragile", MaxConcurrent: 4, MaxPerHost: 1, MinHostInterval: 10 * time.Second, RatePerSecond: 2}},
		{"explicit zeros turn the pause, the rate cap and retries off", PaceRequest{Profile: "safe",
			MinHostInterval: durp(0), RatePerSecond: intp(0), MaxRetries: intp(0)}, d,
			EffectivePace{Profile: "safe", MaxConcurrent: 16, MaxPerHost: 1}},
		{"explicit zero in-flight and per-host caps keep the profile's", PaceRequest{Profile: "aggressive",
			MaxConcurrent: intp(0), MaxPerHost: intp(0)}, d,
			EffectivePace{Profile: "aggressive", MaxConcurrent: 256, MaxPerHost: 4, MaxRetries: 2}},
		{"overrides beat the profile", PaceRequest{Profile: "safe", MaxConcurrent: intp(8), MaxPerHost: intp(2),
			MinHostInterval: durp(250 * time.Millisecond), RatePerSecond: intp(50), MaxRetries: intp(3)}, d,
			EffectivePace{Profile: "safe", MaxConcurrent: 8, MaxPerHost: 2, MinHostInterval: 250 * time.Millisecond, RatePerSecond: 50, MaxRetries: 3}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ResolvePace(tc.req, tc.d)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestResolvePaceRejects(t *testing.T) {
	t.Parallel()
	if _, err := ResolvePace(PaceRequest{Profile: "turbo"}, PaceDefaults{}); !errors.Is(err, ErrUnknownProfile) {
		t.Errorf("unknown profile: %v", err)
	}
	for name, req := range map[string]PaceRequest{
		"max concurrent": {MaxConcurrent: intp(-1)},
		"per host":       {MaxPerHost: intp(-1)},
		"rate":           {RatePerSecond: intp(-1)},
		"retries":        {MaxRetries: intp(-1)},
		"interval":       {MinHostInterval: durp(-time.Nanosecond)},
	} {
		if _, err := ResolvePace(req, PaceDefaults{}); !errors.Is(err, ErrInvalidPace) {
			t.Errorf("%s: %v, want ErrInvalidPace", name, err)
		}
	}
}

func TestEffectivePaceOptions(t *testing.T) {
	t.Parallel()
	e := EffectivePace{Profile: "safe", MaxConcurrent: 16, MaxPerHost: 1, MinHostInterval: time.Second, RatePerSecond: 10, MaxRetries: 1}
	pacer, limiter := e.NewPacer(), e.NewLimiter()
	o := e.Options(pacer, limiter, 3*time.Second)
	if o.MaxConcurrentTargets != 16 || o.MaxConcurrentPerHost != 1 || o.MinHostInterval != time.Second ||
		o.RatePerSecond != 10 || o.MaxRetries != 1 || o.ProbeTimeout != 3*time.Second || o.Pacer != pacer || o.Limiter != limiter {
		t.Fatalf("options %+v", o)
	}
	if pacer.MaxPerHost() != 1 || pacer.MinInterval() != time.Second {
		t.Fatalf("pacer %d %s", pacer.MaxPerHost(), pacer.MinInterval())
	}
	if limiter == nil || limiter.Limit() != rate.Limit(10) || limiter.Burst() != 10 {
		t.Fatalf("limiter %v", limiter)
	}
	if (EffectivePace{}).NewLimiter() != nil {
		t.Fatal("a pace without a rate cap has a limiter")
	}
}

func TestHostKey(t *testing.T) {
	t.Parallel()
	v4 := netip.MustParseAddr("192.0.2.10")
	mapped := netip.MustParseAddr("::ffff:192.0.2.10")
	if HostKey(v4) != HostKey(mapped) {
		t.Errorf("%q and %q are one host but get two keys", HostKey(v4), HostKey(mapped))
	}
	a := netip.MustParseAddr("fe80::1%eth0")
	b := netip.MustParseAddr("fe80::1%eth1")
	if HostKey(a) == HostKey(b) {
		t.Errorf("link-local addresses on two links share the key %q", HostKey(a))
	}
}

// A negative MaxRetries made withRetries run no attempt and then call
// Error() on a nil error.
func TestNegativeRetriesRunsOneAttempt(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	s := New(Options{MaxRetries: -1})
	_, errs := s.Run(context.Background(), []core.Target{{Address: netip.MustParseAddr("192.0.2.1"), Port: 502}},
		func(context.Context, core.Target) (*core.Finding, error) {
			calls.Add(1)
			return nil, core.ErrTimeout
		})
	var got []error
	for e := range errs {
		got = append(got, e)
	}
	if calls.Load() != 1 || len(got) != 1 || !errors.Is(got[0], core.ErrTimeout) {
		t.Fatalf("calls %d, errors %v", calls.Load(), got)
	}
}

// Two runs that share a pacer never have two probes in flight against
// one host, even when they run at the same time (two serve jobs). Each
// probe holds its slot until the other run has had time to start one;
// with a pacer per run both would be inside at once.
func TestSharedPacerAcrossConcurrentRuns(t *testing.T) {
	t.Parallel()
	pacer := NewHostPacer(1, 0)
	var inflight, peak atomic.Int32
	probe := func(ctx context.Context, _ core.Target) (*core.Finding, error) {
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		select {
		case <-time.After(30 * time.Millisecond):
		case <-ctx.Done():
		}
		inflight.Add(-1)
		return &core.Finding{ID: "seen"}, ctx.Err()
	}
	// The same host written two ways, one per run (Dedupe unmaps it
	// inside a run; HostKey keeps the two forms one budget elsewhere).
	targets := [][]core.Target{
		{{Address: netip.MustParseAddr("192.0.2.7"), Port: 502}, {Address: netip.MustParseAddr("192.0.2.7"), Port: 102}},
		{{Address: netip.MustParseAddr("::ffff:192.0.2.7"), Port: 502}, {Address: netip.MustParseAddr("::ffff:192.0.2.7"), Port: 44818}},
	}
	var wg sync.WaitGroup
	for _, ts := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, e := New(Options{MaxConcurrentTargets: 8, Pacer: pacer}).Run(context.Background(), ts, probe)
			for f != nil || e != nil {
				select {
				case _, ok := <-f:
					if !ok {
						f = nil
					}
				case _, ok := <-e:
					if !ok {
						e = nil
					}
				}
			}
		}()
	}
	wg.Wait()
	if p := peak.Load(); p != 1 {
		t.Fatalf("peak %d probes in flight against one host, want 1", p)
	}
}

// A shared limiter is the one the run draws from: after one probe its
// single token is spent.
func TestSharedLimiterIsUsed(t *testing.T) {
	t.Parallel()
	l := rate.NewLimiter(rate.Every(time.Hour), 1)
	f, e := New(Options{RatePerSecond: 1000, Limiter: l}).Run(context.Background(),
		[]core.Target{{Address: netip.MustParseAddr("192.0.2.1"), Port: 502}},
		func(context.Context, core.Target) (*core.Finding, error) { return nil, nil })
	for range f {
	}
	for range e {
	}
	if tok := l.Tokens(); tok >= 1 {
		t.Fatalf("shared limiter still has %.2f tokens: the run used its own", tok)
	}
}
