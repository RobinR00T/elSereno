package web

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"local/elsereno/internal/telemetry"
	"local/elsereno/internal/web/middleware"
)

// TestLogAuthFailureBurst pins the security event's shape: its own
// event name, UTC time, source, count and window.
func TestLogAuthFailureBurst(t *testing.T) {
	var buf bytes.Buffer
	log := logAuthFailureBurst(telemetry.NewLogger(telemetry.LoggerOptions{Output: &buf}))
	log(middleware.AuthFailureEvent{
		At:     time.Date(2026, 12, 19, 17, 4, 5, 0, time.UTC),
		Source: "198.51.100.7",
		Count:  10,
		Window: 5 * time.Minute,
		Held:   true,
	})
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("not one JSON line: %v: %q", err, buf.String())
	}
	want := map[string]any{
		"event": "auth_failure_burst", "at": "2026-12-19T17:04:05Z",
		"source": "198.51.100.7", "count": float64(10), "window": "5m0s",
		"held": "true", "level": "warn",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
}
