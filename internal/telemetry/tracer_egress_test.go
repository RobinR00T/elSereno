package telemetry_test

import (
	"context"
	"errors"
	"testing"

	"local/elsereno/internal/egress"
	"local/elsereno/internal/telemetry"
)

// TestInitTracer_OTLPHonoursEgress: an OTLP collector off the allowlist
// is refused at start, before an exporter is built.
func TestInitTracer_OTLPHonoursEgress(t *testing.T) {
	defer egress.Set(egress.Parse("", true))()
	t.Setenv("OTEL_TRACES_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "collector.example.com:4317")
	_, err := telemetry.InitTracer(context.Background(), "elsereno-test", "v0")
	if !errors.Is(err, egress.ErrDenied) {
		t.Fatalf("got %v, want egress.ErrDenied", err)
	}
}
