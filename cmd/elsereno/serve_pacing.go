//go:build !mini

package main

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"local/elsereno/internal/config"
	"local/elsereno/internal/scanner"
	"local/elsereno/internal/scope"
)

// serveScanPaceHelp closes serve's long help.
var serveScanPaceHelp = "Scan jobs (dashboard, API, schedules) run with --profile, " +
	"--inter-probe-delay and --max-conns-per-host, resolved as in scan. One " +
	"per-host budget (slots and pause) and one overall rate are shared by every " +
	"job of the process, so jobs that run at once against one host do not add " +
	"their caps up; the in-flight cap applies per plugin run of a job. Two serve " +
	"processes do not share a budget.\n\n" + profilesHelp()

// serveScanOptions is the scanner configuration every dashboard, API
// and scheduled scan job of one serve process shares. It is built once
// at startup from serve's --profile, --inter-probe-delay and
// --max-conns-per-host and the config's scanner caps, with the same
// resolver scan uses, so the same flags give the same pace on both.
//
// The HostPacer and the rate limiter are process-wide: two jobs that
// run at once (--scan-pool 2) against the same host share its per-host
// slots and its pause, and share the overall rate. The in-flight cap
// (MaxConcurrent) stays per plugin run of a job, as in scan. The budget
// covers one process only: two serve processes against the same range
// each keep their own (serve has no cross-instance coordination).
func serveScanOptions(p pacing) scanner.Options {
	e := p.effective()
	return e.Options(e.NewPacer(), e.NewLimiter(), 0)
}

// newServeScanRunner builds the job runner serve hands to its worker
// pool.
func newServeScanRunner(p pacing, sc *scope.Scope, rec runRecorder) *defaultScanRunner {
	sopts := serveScanOptions(p)
	return &defaultScanRunner{sopts: &sopts, scope: sc, recorder: rec}
}

// resolveScanPace fills o.scanner and o.pace from the config and the
// pacing flags, with the resolver scan uses (errors exit 64).
func (o *serveOpts) resolveScanPace(cmd *cobra.Command, cfg config.ScannerConfig) error {
	o.scanner = cfg
	p, err := resolvePacing(cmd, o.pacingFlags, cfg, pacingOverrides{})
	if err != nil {
		return err
	}
	o.pace = p
	return nil
}

// jobPace is the pace runServe resolved, or, for a serveOpts built by
// hand (tests), the default profile over the config's caps.
func (o serveOpts) jobPace() pacing {
	if o.pace.profile != "" {
		return o.pace
	}
	e, err := scanner.ResolvePace(scanner.PaceRequest{}, scanner.PaceDefaults{
		MaxConcurrentTargets: o.scanner.MaxConcurrentTargets,
		MaxConcurrentPerHost: o.scanner.MaxConcurrentPerHost,
	})
	if err != nil { // unreachable: the default profile always resolves
		e = scanner.EffectivePace{Profile: scanner.DefaultProfile, MaxConcurrent: 100, MaxPerHost: 1}
	}
	return pacingFrom(e)
}

// printServePace tells the operator the pace scan jobs run with.
func printServePace(w io.Writer, p pacing) {
	_, _ = fmt.Fprintf(w, "elsereno serve: scan jobs: %s (per-host slots, pause and rate shared by every job of this process)\n", p)
}
