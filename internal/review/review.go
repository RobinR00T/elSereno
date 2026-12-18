package review

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

// Status is the review state of a finding.
type Status string

// Statuses. The source of truth is the CHECK in migration 00023.
const (
	StatusOpen          Status = "open"
	StatusFixed         Status = "fixed"
	StatusAccepted      Status = "accepted"
	StatusFalsePositive Status = "false_positive"
)

// Statuses lists every status in display order.
var Statuses = []Status{StatusOpen, StatusFixed, StatusAccepted, StatusFalsePositive}

// Kind says whether an event proposes or decides.
type Kind string

// Kinds (CHECK in migration 00023).
const (
	KindProposal Kind = "proposal"
	KindDecision Kind = "decision"
)

// Source says who wrote an event: an AI assistant over MCP, or a person
// in the dashboard (CHECK in migration 00023).
type Source string

// Sources.
const (
	SourceMCP Source = "mcp"
	SourceWeb Source = "web"
)

// Limits (CHECK in migration 00023).
const (
	MaxReason = 1000
	MaxActor  = 200
)

// Errors.
var (
	ErrBadStatus        = errors.New("review: unknown status")
	ErrBadReason        = errors.New("review: reason too long or not UTF-8")
	ErrBadActor         = errors.New("review: actor empty, too long or not UTF-8")
	ErrBadFinding       = errors.New("review: finding id is not a UUID")
	ErrAgentDecision    = errors.New("review: an assistant can propose, never decide")
	ErrBadKind          = errors.New("review: unknown kind or source")
	ErrUnknownFinding   = errors.New("review: no such finding")
	ErrUnknownProposal  = errors.New("review: no such proposal on this finding")
	ErrNoStore          = errors.New("review: no review store (needs DATABASE_URL)")
	ErrProposalReviewed = errors.New("review: proposal already decided")
)

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Event is one proposal or decision.
type Event struct {
	ID        int64     `json:"id"`
	FindingID string    `json:"finding_id"`
	Kind      Kind      `json:"kind"`
	Status    Status    `json:"status"`
	Reason    string    `json:"reason"`
	Actor     string    `json:"actor"`
	Source    Source    `json:"source"`
	Decides   *int64    `json:"decides,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// Rationale is why, in a form a query can read: the basis of an
	// acceptance and the exploitability evidence (exploitability.go).
	Rationale
}

// ParseStatus returns s as a Status or ErrBadStatus.
func ParseStatus(s string) (Status, error) {
	st := Status(s)
	if !slices.Contains(Statuses, st) {
		return "", fmt.Errorf("%w: %q", ErrBadStatus, s)
	}
	return st, nil
}

// Validate checks e before it is written.
func (e Event) Validate() error {
	if !uuidRE.MatchString(e.FindingID) {
		return ErrBadFinding
	}
	if _, err := ParseStatus(string(e.Status)); err != nil {
		return err
	}
	if err := e.validateKind(); err != nil {
		return err
	}
	if !utf8.ValidString(e.Reason) || utf8.RuneCountInString(e.Reason) > MaxReason {
		return ErrBadReason
	}
	if n := utf8.RuneCountInString(e.Actor); !utf8.ValidString(e.Actor) || n == 0 || n > MaxActor {
		return ErrBadActor
	}
	return e.validate(e.Status)
}

// validateKind checks kind, source and decides together: only a
// person (web) decides, and only a decision answers a proposal.
func (e Event) validateKind() error {
	if (e.Kind != KindProposal && e.Kind != KindDecision) || (e.Source != SourceMCP && e.Source != SourceWeb) {
		return ErrBadKind
	}
	if e.Kind == KindDecision && e.Source == SourceMCP {
		return ErrAgentDecision
	}
	if e.Decides != nil && e.Kind != KindDecision {
		return ErrBadKind
	}
	return nil
}

// Pending is a proposal with no later decision on its finding, with the
// finding it is about.
type Pending struct {
	Proposal Event  `json:"proposal"`
	Protocol string `json:"protocol"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	// Current is the finding's state now (newest decision, or open).
	Current Status `json:"current"`
}

// Posture counts the newest finding per target and protocol by severity
// and current status: what is exposed now, not every finding ever
// recorded.
type Posture struct {
	// Counts[severity][status] = number of findings.
	Counts map[string]map[Status]int `json:"counts"`
	// Open is the number of findings whose current status is open.
	Open int `json:"open"`
	// Pending is the number of proposals waiting for a person.
	Pending int `json:"pending"`
}

// Store keeps review events.
type Store interface {
	// Append validates e and writes it, returning it with ID and time.
	Append(ctx context.Context, e Event) (Event, error)
	// History returns every event of a finding, oldest first.
	History(ctx context.Context, findingID string) ([]Event, error)
	// Pending returns undecided proposals, highest score first.
	Pending(ctx context.Context, limit int) ([]Pending, error)
	// Posture summarises the current exposure.
	Posture(ctx context.Context) (Posture, error)
	// Exposures lists the newest finding per target and protocol with
	// its effective status, highest score first; onlyOpen keeps status
	// open. limit is clamped by ClampExport.
	Exposures(ctx context.Context, onlyOpen bool, limit int) ([]Exposure, error)
	// Trend returns the last days (ClampTrendDays) ending today, UTC.
	Trend(ctx context.Context, days int) (Trend, error)
}

// Propose records an assistant's proposal. It never changes the state.
func Propose(ctx context.Context, s Store, findingID string, status Status, reason, actor string) (Event, error) {
	return ProposeWith(ctx, s, findingID, status, reason, actor, Rationale{})
}

// ProposeWith is Propose with a basis and exploitability evidence.
func ProposeWith(ctx context.Context, s Store, findingID string, status Status, reason, actor string, why Rationale) (Event, error) {
	if s == nil {
		return Event{}, ErrNoStore
	}
	return s.Append(ctx, Event{FindingID: findingID, Kind: KindProposal, Status: status,
		Reason: reason, Actor: actor, Source: SourceMCP, Rationale: why})
}

// Decide records a person's decision from the dashboard. decides, when
// not nil, is the proposal it answers: approving it means status equals
// the proposal's; rejecting it means any other status (usually open).
func Decide(ctx context.Context, s Store, findingID string, status Status, reason, actor string, decides *int64) (Event, error) {
	return DecideWith(ctx, s, findingID, status, reason, actor, decides, Rationale{})
}

// DecideWith is Decide with a basis and exploitability evidence. The
// basis is the decider's own: approving a proposal does not inherit the
// proposal's basis or evidence, the person states them again.
func DecideWith(ctx context.Context, s Store, findingID string, status Status, reason, actor string, decides *int64, why Rationale) (Event, error) {
	if s == nil {
		return Event{}, ErrNoStore
	}
	return s.Append(ctx, Event{FindingID: findingID, Kind: KindDecision, Status: status,
		Reason: reason, Actor: actor, Source: SourceWeb, Decides: decides, Rationale: why})
}

// Current returns the state a history leaves a finding in.
func Current(history []Event) Status {
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].Kind == KindDecision {
			return history[i].Status
		}
	}
	return StatusOpen
}
