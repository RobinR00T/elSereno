package middleware

import (
	"net/http"
	"sync"
	"time"
)

// Default failed-auth policy: ten 401/403 answers to one source inside
// five minutes is a burst. Ten is above what a person who mistyped a
// token or picked the wrong role produces, and far below what password
// spraying or a tool retrying the same refused call produces.
const (
	DefaultAuthFailThreshold = 10
	DefaultAuthFailWindow    = 5 * time.Minute
)

// AuthFailureEvent is the security event a burst raises: once per
// source per window, when the count reaches the threshold. Source is
// the same key the rate limiter uses (the client IP, an IPv6 /64), so
// the event and the 429 it leads to name the same caller.
type AuthFailureEvent struct {
	At     time.Time     // UTC, when the threshold was reached
	Source string        // client IP or IPv6 /64; never a token
	Count  int           // failures counted in the window
	Window time.Duration // the window the count covers
	Held   bool          // true when the source is now refused (not loopback)
}

// AuthFailureGuard throttles failed-auth bursts and patterned retries
// per source. It watches the status of every response: a 401 or a 403
// counts against the client's source. When a source reaches Threshold
// failures inside Window, the guard raises one AuthFailureEvent and,
// for the rest of that window, answers that source with 429 before the
// request reaches auth, so a spraying or retrying client stops getting
// answers it can learn from.
//
// It complements RateLimiter, which caps all requests: a client well
// under the request cap that only ever fails auth is what this catches.
//
// Loopback sources are counted and reported but never held, matching
// RateLimiter (threat model T-WEB-3): behind a reverse proxy on the
// same host every client is loopback, and holding it would lock out
// everyone. Throttling there belongs in the proxy; the event still
// tells the operator it happened. A full map fails open as in
// RateLimiter (maxKeys).
type AuthFailureGuard struct {
	threshold int
	window    time.Duration
	report    func(AuthFailureEvent)
	now       func() time.Time

	mu        sync.Mutex
	srcs      map[string]*failState
	lastSweep time.Time
}

type failState struct {
	start   time.Time // first failure of the current window
	count   int
	held    bool // window reached the threshold
	started bool
}

// NewAuthFailureGuard builds a guard. threshold <= 0 or window <= 0
// take the defaults. report receives each burst event; nil drops them
// (the 429 still applies).
func NewAuthFailureGuard(threshold int, window time.Duration, report func(AuthFailureEvent)) *AuthFailureGuard {
	if threshold <= 0 {
		threshold = DefaultAuthFailThreshold
	}
	if window <= 0 {
		window = DefaultAuthFailWindow
	}
	return &AuthFailureGuard{
		threshold: threshold,
		window:    window,
		report:    report,
		now:       time.Now,
		srcs:      map[string]*failState{},
	}
}

// Wrap returns next guarded by g. A nil guard returns next unchanged.
func (g *AuthFailureGuard) Wrap(next http.Handler) http.Handler {
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src := clientKey(r.RemoteAddr)
		if g.held(src) {
			w.Header().Set("Retry-After", "300")
			http.Error(w, "serve: too many failed authentications", http.StatusTooManyRequests)
			return
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if sw.status == http.StatusUnauthorized || sw.status == http.StatusForbidden {
			g.fail(src)
		}
	})
}

// held reports whether src is inside a window that reached the
// threshold. Loopback is never held.
func (g *AuthFailureGuard) held(src string) bool {
	if src == "" || isLoopback(src) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.srcs[src]
	if s == nil || !s.held {
		return false
	}
	if g.now().Sub(s.start) >= g.window {
		delete(g.srcs, src)
		return false
	}
	return true
}

// fail counts one failure for src and reports the burst once, when the
// count reaches the threshold.
func (g *AuthFailureGuard) fail(src string) {
	if src == "" {
		return
	}
	g.mu.Lock()
	now := g.now()
	if now.Sub(g.lastSweep) >= g.window {
		g.sweepLocked(now)
	}
	s := g.srcs[src]
	if s == nil {
		if len(g.srcs) >= maxKeys {
			g.mu.Unlock()
			return
		}
		s = &failState{}
		g.srcs[src] = s
	}
	if !s.started || now.Sub(s.start) >= g.window {
		*s = failState{start: now, started: true}
	}
	s.count++
	var ev *AuthFailureEvent
	if s.count == g.threshold {
		s.held = true
		ev = &AuthFailureEvent{
			At:     now.UTC(),
			Source: src,
			Count:  s.count,
			Window: g.window,
			Held:   !isLoopback(src),
		}
	}
	g.mu.Unlock()
	if ev != nil && g.report != nil {
		g.report(*ev)
	}
}

// sweepLocked drops sources whose window has ended.
func (g *AuthFailureGuard) sweepLocked(now time.Time) {
	g.lastSweep = now
	for k, s := range g.srcs {
		if now.Sub(s.start) >= g.window {
			delete(g.srcs, k)
		}
	}
}

// statusWriter records the status the wrapped handler wrote.
type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the underlying writer so SSE streams keep working.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
