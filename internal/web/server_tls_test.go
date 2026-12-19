package web

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestServerTLSNegotiatesPostQuantum checks that the serve TLS policy
// negotiates the hybrid post-quantum key exchange with a default Go
// client, and that it keeps TLS 1.2 as the floor.
func TestServerTLSNegotiatesPostQuantum(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = serverTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	resp, err := srv.Client().Do(newGet(t, srv.URL))
	if err != nil {
		t.Fatalf("GET over TLS: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil {
		t.Fatal("response carries no TLS state")
	}
	if got := resp.TLS.CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("key exchange = %v, want X25519MLKEM768 (post-quantum hybrid)", got)
	}
}

func TestServerTLSRefusesBelowTLS12(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	srv.TLS = serverTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	client := srv.Client()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", client.Transport)
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS10
	tr.TLSClientConfig.MaxVersion = tls.VersionTLS11
	resp, err := client.Do(newGet(t, srv.URL))
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a TLS 1.1 client was accepted")
	}
}

func TestServerTLSConfigLeavesCurvesDefault(t *testing.T) {
	if c := serverTLSConfig(); len(c.CurvePreferences) != 0 {
		t.Fatalf("CurvePreferences = %v; leave it unset to keep X25519MLKEM768", c.CurvePreferences)
	}
}

func newGet(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return req
}
