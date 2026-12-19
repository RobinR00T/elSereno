package httpclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"local/elsereno/internal/egress"
)

// TestNew_HonoursEgressPolicy: with ELSERENO_EGRESS_ALLOW in force, an
// OSINT provider that is not on the list is refused before any dial.
func TestNew_HonoursEgressPolicy(t *testing.T) {
	defer egress.Set(egress.Parse("api.shodan.io", true))()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://internetdb.shodan.io/198.51.100.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := New(time.Second).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, egress.ErrDenied) {
		t.Fatalf("got %v, want egress.ErrDenied", err)
	}
}
