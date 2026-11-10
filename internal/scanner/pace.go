package scanner

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/time/rate"
)

// ErrInvalidPace is returned by ResolvePace for a negative override.
var ErrInvalidPace = errors.New("scanner: invalid pace")

// PaceRequest is what an entry point (a CLI verb, serve, the TUI) asks
// for: a profile name plus the overrides the operator set. A nil field
// means "not set" and keeps the profile's value; a non-nil zero is an
// explicit zero where the field allows one (MinHostInterval 0 turns the
// pause off, RatePerSecond 0 lifts the overall cap, MaxRetries 0
// disables retries). MaxConcurrent and MaxPerHost ignore a zero: there
// is no "no cap" for them.
type PaceRequest struct {
	// Profile is a name from ProfileNames; empty means DefaultProfile.
	Profile         string
	MaxConcurrent   *int
	MaxPerHost      *int
	MinHostInterval *time.Duration
	RatePerSecond   *int
	MaxRetries      *int
}

// PaceDefaults are the configured caps a profile falls back to where it
// leaves a field at zero (scanner.max_concurrent_targets and
// scanner.max_concurrent_per_host).
type PaceDefaults struct {
	MaxConcurrentTargets int
	MaxConcurrentPerHost int
}

// EffectivePace is the pace a run applies once the profile, the
// configured caps and the explicit overrides are combined (override >
// profile > config). Every entry point builds its scanner from one of
// these, so the same request gives the same limits whether it came from
// scan, discover, serve or the TUI.
type EffectivePace struct {
	Profile         string
	MaxConcurrent   int
	MaxPerHost      int
	MinHostInterval time.Duration
	RatePerSecond   int
	MaxRetries      int
}

// ResolvePace combines req with the profile it names and d. It rejects
// an unknown profile (ErrUnknownProfile) and any negative override
// (ErrInvalidPace). The result has MaxPerHost at least 1.
func ResolvePace(req PaceRequest, d PaceDefaults) (EffectivePace, error) {
	name := req.Profile
	if name == "" {
		name = DefaultProfile
	}
	prof, err := LookupProfile(name)
	if err != nil {
		return EffectivePace{}, err
	}
	if err := checkNonNegative(req); err != nil {
		return EffectivePace{}, err
	}
	p := EffectivePace{
		Profile:         prof.Name,
		MaxConcurrent:   firstPositive(prof.MaxConcurrentTargets, d.MaxConcurrentTargets),
		MaxPerHost:      firstPositive(prof.MaxPerHost, d.MaxConcurrentPerHost),
		MinHostInterval: prof.MinHostInterval,
		RatePerSecond:   prof.RatePerSecond,
		MaxRetries:      prof.MaxRetries,
	}
	if req.MaxConcurrent != nil && *req.MaxConcurrent > 0 {
		p.MaxConcurrent = *req.MaxConcurrent
	}
	if req.MaxPerHost != nil && *req.MaxPerHost > 0 {
		p.MaxPerHost = *req.MaxPerHost
	}
	if req.MinHostInterval != nil {
		p.MinHostInterval = *req.MinHostInterval
	}
	if req.RatePerSecond != nil {
		p.RatePerSecond = *req.RatePerSecond
	}
	if req.MaxRetries != nil {
		p.MaxRetries = *req.MaxRetries
	}
	if p.MaxPerHost < 1 {
		p.MaxPerHost = 1
	}
	return p, nil
}

func checkNonNegative(req PaceRequest) error {
	for _, f := range []struct {
		name string
		v    *int
	}{
		{"max concurrent", req.MaxConcurrent},
		{"max per host", req.MaxPerHost},
		{"rate per second", req.RatePerSecond},
		{"retries", req.MaxRetries},
	} {
		if f.v != nil && *f.v < 0 {
			return fmt.Errorf("%w: %s cannot be negative (%d)", ErrInvalidPace, f.name, *f.v)
		}
	}
	if req.MinHostInterval != nil && *req.MinHostInterval < 0 {
		return fmt.Errorf("%w: inter-probe delay cannot be negative (%s)", ErrInvalidPace, *req.MinHostInterval)
	}
	return nil
}

func firstPositive(a, b int) int {
	if a > 0 {
		return a
	}
	return b
}

// NewPacer returns a HostPacer with this pace's per-host cap and pause.
// Share one across every run that must respect the same per-host budget
// (each plugin of a scan, every job of a serve process).
func (p EffectivePace) NewPacer() *HostPacer {
	return NewHostPacer(p.MaxPerHost, p.MinHostInterval)
}

// NewLimiter returns the overall start-rate limiter for this pace, or
// nil when it has no rate cap. Share it the same way as NewPacer.
func (p EffectivePace) NewLimiter() *rate.Limiter {
	if p.RatePerSecond <= 0 {
		return nil
	}
	return rate.NewLimiter(rate.Limit(p.RatePerSecond), p.RatePerSecond)
}

// Options builds the scanner options for this pace. pacer and limiter
// may be nil, in which case each Scanner.Run makes its own from the
// pace (budget per run, not shared).
func (p EffectivePace) Options(pacer *HostPacer, limiter *rate.Limiter, probeTimeout time.Duration) Options {
	return Options{
		MaxConcurrentTargets: p.MaxConcurrent,
		MaxConcurrentPerHost: p.MaxPerHost,
		MinHostInterval:      p.MinHostInterval,
		RatePerSecond:        p.RatePerSecond,
		MaxRetries:           p.MaxRetries,
		Pacer:                pacer,
		Limiter:              limiter,
		ProbeTimeout:         probeTimeout,
	}
}

// String is the line a command prints when a run starts, so the
// operator sees the pace actually applied.
func (p EffectivePace) String() string {
	rateCap := "no overall rate cap"
	if p.RatePerSecond > 0 {
		rateCap = fmt.Sprintf("%d probes/s overall", p.RatePerSecond)
	}
	gap := "no pause between probes to a host"
	if p.MinHostInterval > 0 {
		gap = p.MinHostInterval.String() + " between probes to a host"
	}
	retries := fmt.Sprintf("%d retries", p.MaxRetries)
	if p.MaxRetries == 1 {
		retries = "1 retry"
	}
	return fmt.Sprintf("pacing %s: %d in flight, %d per host, %s, %s, %s",
		p.Profile, p.MaxConcurrent, p.MaxPerHost, gap, rateCap, retries)
}
