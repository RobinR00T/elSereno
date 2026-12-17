package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"local/elsereno/internal/review"
	"local/elsereno/internal/untrusted"
)

// maxReviewBody caps POST /findings/{id}/review: a status, a reason of
// at most 1000 characters and a proposal id fit well inside it.
const maxReviewBody = 8 << 10 // also fits a basis and one evidence record

// reviewEventView is a review event as the API shows it. Reason and
// actor are wrapped as untrusted data: a proposal's reason is written
// by an assistant, which may have copied it from text a target
// controls (a banner, a station name), and the dashboard must show it
// as data, never as markup or instructions.
type reviewEventView struct {
	ID        int64          `json:"id"`
	FindingID string         `json:"finding_id"`
	Kind      review.Kind    `json:"kind"`
	Status    review.Status  `json:"status"`
	Reason    untrusted.Text `json:"reason"`
	Actor     untrusted.Text `json:"actor"`
	Source    review.Source  `json:"source"`
	Decides   *int64         `json:"decides,omitempty"`
	CreatedAt string         `json:"created_at"`
	Basis     review.Basis   `json:"basis,omitempty"`
	Evidence  *evidenceView  `json:"evidence,omitempty"`
}

func viewEvent(e review.Event) reviewEventView {
	return reviewEventView{
		ID: e.ID, FindingID: e.FindingID, Kind: e.Kind, Status: e.Status,
		Reason: untrusted.Wrap(e.Reason, 1000), Actor: untrusted.Wrap(e.Actor, 200),
		Source: e.Source, Decides: e.Decides,
		CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339Nano),
		Basis:     e.Basis, Evidence: viewEvidence(e.Evidence),
	}
}

type pendingView struct {
	Proposal reviewEventView `json:"proposal"`
	Protocol string          `json:"protocol"`
	Severity string          `json:"severity"`
	Score    int             `json:"score"`
	Address  string          `json:"address"`
	Port     int             `json:"port"`
	Current  review.Status   `json:"current"`
}

// ReviewsPending serves GET /api/v1/reviews/pending?limit=N: proposals
// no person has answered yet, highest score first.
func ReviewsPending(s review.Store) http.Handler {
	if s == nil {
		return unavailableHandler("reviews backend unavailable")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := 0
		if v := r.URL.Query().Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				http.Error(w, "reviews: limit must be a positive integer", http.StatusBadRequest)
				return
			}
			limit = n
		}
		rows, err := s.Pending(r.Context(), limit)
		if err != nil {
			http.Error(w, "reviews: "+err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]pendingView, 0, len(rows))
		for _, p := range rows {
			out = append(out, pendingView{Proposal: viewEvent(p.Proposal), Protocol: p.Protocol,
				Severity: p.Severity, Score: p.Score, Address: p.Address, Port: p.Port, Current: p.Current})
		}
		writeJSON(w, envelope{Schema: "api:" + APIVersion, Data: out})
	})
}

// FindingReviews serves GET /api/v1/findings/{id}/reviews: the
// finding's review history, oldest first, and its current status.
func FindingReviews(s review.Store) http.Handler {
	if s == nil {
		return unavailableHandler("reviews backend unavailable")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hist, err := s.History(r.Context(), r.PathValue("id"))
		if err != nil {
			writeReviewError(w, err)
			return
		}
		events := make([]reviewEventView, 0, len(hist))
		for _, e := range hist {
			events = append(events, viewEvent(e))
		}
		writeJSON(w, envelope{Schema: "api:" + APIVersion, Data: map[string]any{
			"current": review.Current(hist), "events": events,
		}})
	})
}

// decideRequest is the body of POST /api/v1/findings/{id}/review.
type decideRequest struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
	// ProposalID, when set, is the proposal this decision answers.
	ProposalID *int64 `json:"proposal_id,omitempty"`
	// Basis says why an acceptance: difficulty_assumed,
	// difficulty_measured (needs Evidence) or other.
	Basis string `json:"basis,omitempty"`
	// Evidence is an exploitability measurement; allowed on any status.
	Evidence *review.Evidence `json:"evidence,omitempty"`
}

// DecideFinding serves POST /api/v1/findings/{id}/review: a person sets
// a finding's status, optionally answering an assistant's proposal.
// The decision is attributed to the authenticated operator (OIDC, or
// X-Operator in dev mode) and refused without one: a decision nobody
// can be held to is not a review.
func DecideFinding(s review.Store) http.Handler {
	if s == nil {
		return unavailableHandler("reviews backend unavailable")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		operator := operatorFromRequest(r)
		if operator == "" {
			http.Error(w, "review: an operator identity is required (OIDC or X-Operator)", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxReviewBody)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req decideRequest
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "review: malformed JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		status, err := review.ParseStatus(req.Status)
		if err != nil {
			writeReviewError(w, err)
			return
		}
		ev, err := review.DecideWith(r.Context(), s, r.PathValue("id"), status, req.Reason, operator, req.ProposalID,
			review.Rationale{Basis: review.Basis(req.Basis), Evidence: req.Evidence})
		if err != nil {
			writeReviewError(w, err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, envelope{Schema: "api:" + APIVersion, Data: viewEvent(ev)})
	})
}

// Posture serves GET /api/v1/posture: the newest finding per target
// and protocol, counted by severity and current status, and the
// number of proposals waiting.
func Posture(s review.Store) http.Handler {
	if s == nil {
		return unavailableHandler("reviews backend unavailable")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.Posture(r.Context())
		if err != nil {
			http.Error(w, "posture: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, envelope{Schema: "api:" + APIVersion, Data: p})
	})
}

func writeReviewError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, review.ErrUnknownFinding), errors.Is(err, review.ErrUnknownProposal):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, review.ErrProposalReviewed):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, review.ErrBadStatus), errors.Is(err, review.ErrBadReason),
		errors.Is(err, review.ErrBadActor), errors.Is(err, review.ErrBadFinding),
		errors.Is(err, review.ErrBadKind), errors.Is(err, review.ErrAgentDecision),
		errors.Is(err, review.ErrBadBasis), errors.Is(err, review.ErrBadEvidence),
		errors.Is(err, review.ErrNoEvidence), errors.Is(err, review.ErrEvidenceContradict):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		http.Error(w, "review: "+err.Error(), http.StatusInternalServerError)
	}
}
