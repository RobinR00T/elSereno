package egress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseUnsetAllowsAll(t *testing.T) {
	p := Parse("", false)
	if p.Active || !p.Allowed("api.shodan.io") {
		t.Fatalf("unset policy must allow everything: %+v", p)
	}
}

func TestParseEmptyDeniesAllButLoopback(t *testing.T) {
	p := Parse("", true)
	for _, h := range []string{"api.shodan.io", "hooks.example.com", "198.51.100.1"} {
		if p.Allowed(h) {
			t.Errorf("%s allowed under an empty allowlist", h)
		}
	}
	for _, h := range []string{"127.0.0.1", "::1", "[::1]", "localhost", "127.8.9.10"} {
		if !p.Allowed(h) {
			t.Errorf("loopback %s refused", h)
		}
	}
}

func TestParseEntries(t *testing.T) {
	p := Parse(" API.shodan.io , .example.com,198.51.100.5,,", true)
	cases := map[string]bool{
		"api.shodan.io":        true,
		"api.shodan.io.":       true,
		"internetdb.shodan.io": false,
		"example.com":          true,
		"idp.example.com":      true,
		"badexample.com":       false,
		"198.51.100.5":         true,
		"198.51.100.6":         false,
	}
	for h, want := range cases {
		if got := p.Allowed(h); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", h, got, want)
		}
	}
	if err := p.Check("evil.test"); !errors.Is(err, ErrDenied) {
		t.Fatalf("Check denied host: %v", err)
	}
}

func TestTransportRefusesBeforeDial(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()

	deny := Parse("allowed.test", true)
	rt := &transport{base: http.DefaultTransport, policy: func() Policy { return deny }}
	c := &http.Client{Transport: rt}

	// The test server is loopback, so it is reachable even when denied
	// otherwise; a non-loopback name is refused without a dial.
	get := func(url string) error {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(srv.URL); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	if err := get("http://not-allowed.test/"); !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v, want ErrDenied", err)
	}
	if hits != 1 {
		t.Fatalf("hits = %d, want 1", hits)
	}
}

func TestGuardKeepsClientAndIsIdempotent(t *testing.T) {
	c := Guard(&http.Client{})
	first := c.Transport
	Guard(c)
	if c.Transport != first {
		t.Fatal("Guard wrapped twice")
	}
}
