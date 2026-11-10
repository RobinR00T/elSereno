//go:build !mini

package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"local/elsereno/internal/scanner"
	"local/elsereno/internal/scanorch"
)

// hostCounter is a set of loopback listeners (one host, several ports)
// that records how many connections are open at once and when each was
// accepted. Each connection is held for hold, then closed.
type hostCounter struct {
	inflight, peak atomic.Int32
	mu             sync.Mutex
	accepts        []time.Time
}

func (h *hostCounter) listen(t *testing.T, n int, hold time.Duration) []string {
	t.Helper()
	addrs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				h.mu.Lock()
				h.accepts = append(h.accepts, time.Now())
				h.mu.Unlock()
				cur := h.inflight.Add(1)
				for {
					p := h.peak.Load()
					if cur <= p || h.peak.CompareAndSwap(p, cur) {
						break
					}
				}
				go func() {
					time.Sleep(hold)
					h.inflight.Add(-1)
					_ = c.Close()
				}()
			}
		}()
		addrs = append(addrs, ln.Addr().String())
	}
	return addrs
}

// runJobsAtOnce runs one job per list through r at the same time, as a
// --scan-pool of len(lists) workers would.
func runJobsAtOnce(t *testing.T, r *defaultScanRunner, lists ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i, l := range lists {
		wg.Add(1)
		go func() {
			defer wg.Done()
			job := scanorch.Job{ID: fmt.Sprintf("job-%d", i), Input: "list:" + l, Plugins: []string{"banner"}}
			if _, _, err := r.Run(ctx, job, nil); err != nil {
				t.Errorf("job %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func servePace(t *testing.T, req scanner.PaceRequest) pacing {
	t.Helper()
	e, err := scanner.ResolvePace(req, scanner.PaceDefaults{MaxConcurrentTargets: 100, MaxConcurrentPerHost: 1})
	if err != nil {
		t.Fatal(err)
	}
	return pacingFrom(e)
}

// Two serve jobs at once against one host share its per-host budget.
// Before 2026-11-10 every plugin run of every job built its own
// scanner and pacer, so two jobs put two probes on the host at once
// (the mutant without the shared pacer fails here with peak 2).
func TestServeJobsShareHostBudget(t *testing.T) {
	var h hostCounter
	addrs := h.listen(t, 4, 60*time.Millisecond)
	r := newServeScanRunner(servePace(t, scanner.PaceRequest{}), nil, nil)
	runJobsAtOnce(t, r, writeList(t, addrs[:2]), writeList(t, addrs[2:]))
	h.mu.Lock()
	got := len(h.accepts)
	h.mu.Unlock()
	if got != 4 {
		t.Fatalf("%d connections, want 4", got)
	}
	if p := h.peak.Load(); p != 1 {
		t.Fatalf("peak %d connections at once against one host, want 1 (scanner.max_concurrent_per_host)", p)
	}
}

// --inter-probe-delay on serve spaces the probe starts on a host
// across jobs, not only inside one.
func TestServeJobsShareHostPause(t *testing.T) {
	const gap = 80 * time.Millisecond
	var h hostCounter
	addrs := h.listen(t, 2, 5*time.Millisecond)
	r := newServeScanRunner(servePace(t, scanner.PaceRequest{MinHostInterval: durPtr(gap)}), nil, nil)
	runJobsAtOnce(t, r, writeList(t, addrs[:1]), writeList(t, addrs[1:]))
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.accepts) != 2 {
		t.Fatalf("%d connections, want 2", len(h.accepts))
	}
	sort.Slice(h.accepts, func(i, j int) bool { return h.accepts[i].Before(h.accepts[j]) })
	// The pacer spaces the dial starts; the accept on the server side
	// can land a little earlier or later, hence the margin.
	if d := h.accepts[1].Sub(h.accepts[0]); d < gap-20*time.Millisecond {
		t.Fatalf("two jobs hit the host %s apart, want about %s", d, gap)
	}
}

func durPtr(d time.Duration) *time.Duration { return &d }

// serve, scan and the TUI build their scanner from the same resolved
// pace: the same profile and flags give the same limits.
func TestEntryPointsBuildSameOptions(t *testing.T) {
	t.Parallel()
	for _, name := range scanner.ProfileNames() {
		p := servePace(t, scanner.PaceRequest{Profile: name})
		e := p.effective()
		want := e.Options(nil, nil, 0)
		for entry, got := range map[string]scanner.Options{"serve": serveScanOptions(p), "tui": tuiScanOptions(p)} {
			if got.Pacer == nil || got.Pacer.MaxPerHost() != e.MaxPerHost || got.Pacer.MinInterval() != e.MinHostInterval {
				t.Errorf("%s/%s: pacer %+v", name, entry, got.Pacer)
			}
			if (e.RatePerSecond > 0) != (got.Limiter != nil) {
				t.Errorf("%s/%s: limiter %v for rate %d", name, entry, got.Limiter, e.RatePerSecond)
			}
			got.Pacer, got.Limiter = nil, nil
			if got != want {
				t.Errorf("%s/%s:\n got  %+v\n want %+v", name, entry, got, want)
			}
		}
	}
}

// serve and tui take the same three pacing flags as scan.
func TestServeAndTUITakePacingFlags(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		help string
	}{{"serve", newServeCmd().Flags().FlagUsages()}, {"tui", newTUICmd().Flags().FlagUsages()}} {
		for _, f := range []string{"--profile", "--inter-probe-delay", "--max-conns-per-host"} {
			if !strings.Contains(c.help, f) {
				t.Errorf("%s lacks %s", c.name, f)
			}
		}
	}
}

// A pacing flag without --input would pace nothing: refused, exit 64.
func TestTUIPacingFlagNeedsInput(t *testing.T) {
	t.Parallel()
	cmd := newTUICmd()
	if err := cmd.ParseFlags([]string{"--profile", "fragile"}); err != nil {
		t.Fatal(err)
	}
	var a pickFeedArgs
	a.pacingFlags.profile = "fragile"
	err := resolveTUIPacing(cmd, &a)
	if err == nil || exitCode(err) != 64 {
		t.Fatalf("err %v (exit %d), want exit 64", err, exitCode(err))
	}
}
