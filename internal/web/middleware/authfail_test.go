package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// authFailHandler answers 401 unless the request carries the good token.
func authFailHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

func doReq(h http.Handler, remote, token string) int {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/findings", nil)
	req.RemoteAddr = remote
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestAuthFailureGuard_BurstIsHeldAndReportedOnce(t *testing.T) {
	var events []AuthFailureEvent
	g := NewAuthFailureGuard(3, time.Minute, func(ev AuthFailureEvent) { events = append(events, ev) })
	clock := time.Date(2026, 12, 19, 17, 0, 0, 0, time.FixedZone("CET", 3600))
	g.now = func() time.Time { return clock }
	h := g.Wrap(authFailHandler())

	const attacker = "198.51.100.7:4444"
	for i := 0; i < 3; i++ {
		if got := doReq(h, attacker, "guess"); got != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, got)
		}
	}
	// Held now: even the right token gets 429, auth is not reached.
	if got := doReq(h, attacker, "good"); got != http.StatusTooManyRequests {
		t.Fatalf("held source: got %d, want 429", got)
	}
	// Another source is unaffected.
	if got := doReq(h, "203.0.113.9:1", "good"); got != http.StatusOK {
		t.Fatalf("other source: got %d, want 200", got)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want exactly 1", len(events))
	}
	ev := events[0]
	if ev.Source != "198.51.100.7" || ev.Count != 3 || ev.Window != time.Minute || !ev.Held {
		t.Fatalf("event = %+v", ev)
	}
	if ev.At.Location() != time.UTC || !ev.At.Equal(clock) {
		t.Fatalf("event time %v is not the UTC clock %v", ev.At, clock)
	}

	// After the window the source is released and counting restarts.
	clock = clock.Add(time.Minute)
	if got := doReq(h, attacker, "good"); got != http.StatusOK {
		t.Fatalf("after window: got %d, want 200", got)
	}
}

func TestAuthFailureGuard_SlowFailuresStayUnder(t *testing.T) {
	g := NewAuthFailureGuard(3, time.Minute, nil)
	clock := time.Unix(0, 0)
	g.now = func() time.Time { return clock }
	h := g.Wrap(authFailHandler())
	// Two failures per window, forever: never held.
	for i := 0; i < 10; i++ {
		doReq(h, "198.51.100.8:1", "typo")
		doReq(h, "198.51.100.8:1", "typo")
		clock = clock.Add(61 * time.Second)
	}
	if got := doReq(h, "198.51.100.8:1", "good"); got != http.StatusOK {
		t.Fatalf("got %d, want 200", got)
	}
}

func TestAuthFailureGuard_LoopbackReportedNotHeld(t *testing.T) {
	var events []AuthFailureEvent
	g := NewAuthFailureGuard(2, time.Minute, func(ev AuthFailureEvent) { events = append(events, ev) })
	h := g.Wrap(authFailHandler())
	doReq(h, "127.0.0.1:1", "x")
	doReq(h, "127.0.0.1:1", "x")
	if got := doReq(h, "127.0.0.1:1", "good"); got != http.StatusOK {
		t.Fatalf("loopback held: got %d", got)
	}
	if len(events) != 1 || events[0].Held {
		t.Fatalf("loopback event = %+v, want one event with Held=false", events)
	}
}

func TestAuthFailureGuard_ForbiddenCountsSuccessDoesNot(t *testing.T) {
	g := NewAuthFailureGuard(2, time.Minute, nil)
	h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("role") == "low" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	get := func(q string) int {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/x"+q, nil)
		req.RemoteAddr = "198.51.100.9:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 5; i++ {
		get("")
	}
	if got := get(""); got != http.StatusOK {
		t.Fatalf("successes counted: got %d", got)
	}
	get("?role=low")
	get("?role=low")
	if got := get(""); got != http.StatusTooManyRequests {
		t.Fatalf("403 burst not held: got %d", got)
	}
}

func TestAuthFailureGuard_NilIsPassThrough(t *testing.T) {
	var g *AuthFailureGuard
	h := g.Wrap(authFailHandler())
	for i := 0; i < 20; i++ {
		if got := doReq(h, "198.51.100.10:1", "x"); got != http.StatusUnauthorized {
			t.Fatalf("got %d", got)
		}
	}
}
