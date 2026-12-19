// Package egress is the deny-by-default switch for the third-party
// services elsereno talks to on its own: OSINT inputs (Shodan, Censys,
// FOFA, ZoomEye, ONYPHE, BinaryEdge, InternetDB), output sinks (webhook,
// Jira, GitHub issues), the canary webhook, the OIDC JWKS endpoint, the
// TUI's SSE feed and the OTLP trace exporter.
//
// With ELSERENO_EGRESS_ALLOW unset nothing changes: each of those goes
// where its config points. With it set, even to the empty string, the
// policy is deny by default: a request to a host that is not on the
// list fails before it is dialled, with ErrDenied. The list is comma
// separated; an entry is an exact host name or IP ("api.shodan.io"), or
// a leading dot for a domain and its subdomains (".example.com").
// Loopback (127.0.0.0/8, ::1, localhost) is always allowed, so a local
// IdP, collector or sidecar keeps working.
//
// Scan traffic to targets is not governed here: --scope gates that, and
// a host on this list does not put it in scope.
package egress

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

// EnvAllow is the variable that switches the policy on.
const EnvAllow = "ELSERENO_EGRESS_ALLOW"

// ErrDenied is returned for a destination the policy refuses.
var ErrDenied = errors.New("egress: destination not on " + EnvAllow)

// Policy is a parsed allowlist. The zero value (Active false) allows
// everything.
type Policy struct {
	Active bool
	hosts  map[string]bool
	suffix []string
}

// Parse builds a Policy from the variable's value. set is false when
// the variable is unset.
func Parse(value string, set bool) Policy {
	if !set {
		return Policy{}
	}
	p := Policy{Active: true, hosts: map[string]bool{}}
	for _, e := range strings.Split(value, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		switch {
		case e == "":
		case strings.HasPrefix(e, "."):
			p.suffix = append(p.suffix, e)
		default:
			p.hosts[strings.TrimSuffix(strings.Trim(e, "[]"), ".")] = true
		}
	}
	return p
}

// Allowed reports whether host (a name or IP, no port) may be reached.
func (p Policy) Allowed(host string) bool {
	if !p.Active {
		return true
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	if p.hosts[h] {
		return true
	}
	for _, s := range p.suffix {
		if strings.HasSuffix(h, s) || h == strings.TrimPrefix(s, ".") {
			return true
		}
	}
	return false
}

// Check returns ErrDenied, naming the host, when host may not be reached.
func (p Policy) Check(host string) error {
	if p.Allowed(host) {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrDenied, host)
}

var (
	once    sync.Once
	mu      sync.RWMutex
	current Policy
)

// Current is the process policy, read from the environment once.
func Current() Policy {
	once.Do(func() {
		v, set := os.LookupEnv(EnvAllow)
		mu.Lock()
		current = Parse(v, set)
		mu.Unlock()
	})
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Set replaces the process policy and returns a func that restores the
// previous one. Tests of the packages that use Guard call it.
func Set(p Policy) (restore func()) {
	prev := Current()
	mu.Lock()
	current = p
	mu.Unlock()
	return func() {
		mu.Lock()
		current = prev
		mu.Unlock()
	}
}

// Check applies the process policy to host.
func Check(host string) error { return Current().Check(host) }

// Transport wraps base (nil: http.DefaultTransport) so every request,
// redirects included, is checked against the process policy before it
// is sent. The policy is read per request, so a test can swap it.
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if t, ok := base.(*transport); ok {
		return t
	}
	return &transport{base: base, policy: Current}
}

type transport struct {
	base   http.RoundTripper
	policy func() Policy
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.policy().Check(req.URL.Hostname()); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(req)
}

// Guard returns c with its transport wrapped by Transport. A nil c
// gets a new client with no timeout of its own; callers set one.
func Guard(c *http.Client) *http.Client {
	if c == nil {
		c = &http.Client{}
	}
	c.Transport = Transport(c.Transport)
	return c
}
