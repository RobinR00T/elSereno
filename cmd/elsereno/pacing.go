package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"local/elsereno/internal/config"
	"local/elsereno/internal/core"
	"local/elsereno/internal/scanner"
)

// pacingFlags are the pace controls shared by the commands that probe
// many targets (scan, discover): a named profile plus two per-host
// overrides. Each command keeps its own global caps (scan --rate,
// --max-concurrent, --retries; discover --parallel), which also
// override the profile when given.
type pacingFlags struct {
	profile         string
	interProbeDelay time.Duration
	maxPerHost      int
}

func addPacingFlags(cmd *cobra.Command, p *pacingFlags) {
	cmd.Flags().StringVar(&p.profile, "profile", scanner.DefaultProfile,
		"pacing profile: "+strings.Join(scanner.ProfileNames(), " | ")+"; explicit flags override it (the command's long help lists what each one sets)")
	cmd.Flags().DurationVar(&p.interProbeDelay, "inter-probe-delay", 0,
		"minimum gap between the start of two probes against the same host (overrides the profile; 0 turns the pause off)")
	cmd.Flags().IntVar(&p.maxPerHost, "max-conns-per-host", 0,
		"probes in flight against one host (overrides the profile and scanner.max_concurrent_per_host; 0 = the profile's)")
}

// pacing is the pace a command runs with, after profile, config and
// explicit flags are combined (explicit flag > profile > config).
type pacing struct {
	profile       string
	maxConcurrent int
	maxPerHost    int
	interval      time.Duration
	ratePerSec    int
	retries       int
}

// pacingOverrides carries the command's own global flags and whether
// the operator set them.
type pacingOverrides struct {
	maxConcurrent    int
	maxConcurrentSet bool
	ratePerSec       int
	rateSet          bool
	retries          int
	retriesSet       bool
}

// resolvePacing turns the command's flags into a scanner.PaceRequest
// (a flag the operator did not set stays nil, so an explicit 0 differs
// from an absent flag) and resolves it with scanner.ResolvePace, the
// same resolver serve and the TUI use. Errors are usage errors (64).
func resolvePacing(cmd *cobra.Command, pf pacingFlags, cfg config.ScannerConfig, o pacingOverrides) (pacing, error) {
	req := scanner.PaceRequest{Profile: pf.profile}
	if o.maxConcurrentSet {
		req.MaxConcurrent = &o.maxConcurrent
	}
	if o.rateSet {
		req.RatePerSecond = &o.ratePerSec
	}
	if o.retriesSet {
		req.MaxRetries = &o.retries
	}
	if cmd.Flags().Changed("max-conns-per-host") {
		req.MaxPerHost = &pf.maxPerHost
	}
	if cmd.Flags().Changed("inter-probe-delay") {
		req.MinHostInterval = &pf.interProbeDelay
	}
	e, err := scanner.ResolvePace(req, scanner.PaceDefaults{
		MaxConcurrentTargets: cfg.MaxConcurrentTargets,
		MaxConcurrentPerHost: cfg.MaxConcurrentPerHost,
	})
	if err != nil {
		return pacing{}, fail(core.ExitUsage, err)
	}
	return pacingFrom(e), nil
}

func pacingFrom(e scanner.EffectivePace) pacing {
	return pacing{
		profile:       e.Profile,
		maxConcurrent: e.MaxConcurrent,
		maxPerHost:    e.MaxPerHost,
		interval:      e.MinHostInterval,
		ratePerSec:    e.RatePerSecond,
		retries:       e.MaxRetries,
	}
}

// effective is the scanner-side form of p.
func (p pacing) effective() scanner.EffectivePace {
	return scanner.EffectivePace{
		Profile:         p.profile,
		MaxConcurrent:   p.maxConcurrent,
		MaxPerHost:      p.maxPerHost,
		MinHostInterval: p.interval,
		RatePerSecond:   p.ratePerSec,
		MaxRetries:      p.retries,
	}
}

// String is the line printed to stderr when a run starts, so the
// operator sees the pace actually applied.
func (p pacing) String() string { return p.effective().String() }

// profilesHelp renders the profile table for a command's long help.
func profilesHelp() string {
	var b strings.Builder
	b.WriteString("Pacing profiles (--profile; explicit flags override them):\n")
	for _, p := range scanner.Profiles() {
		fmt.Fprintf(&b, "  %-10s %s\n", p.Name, p.Summary)
	}
	b.WriteString("The numbers are conservative starting points, not values validated\n" +
		"against any vendor's device: measure before trusting them on a device\n" +
		"known to be delicate.")
	return b.String()
}
