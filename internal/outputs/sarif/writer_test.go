package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"local/elsereno/internal/core"
)

func finding(proto string, score int) core.Finding {
	return core.Finding{ID: "f1", Protocol: proto, Score: score, Severity: core.SeverityFromScore(score),
		CreatedAt: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), Factors: map[string]int{"exposure": 75}}
}

func TestLevel(t *testing.T) {
	for s, want := range map[core.Severity]string{
		core.SeverityCritical: "error", core.SeverityHigh: "error", core.SeverityMedium: "warning",
		core.SeverityLow: "note", core.SeverityInfo: "note",
	} {
		if got := Level(s); got != want {
			t.Errorf("Level(%s) = %s, want %s", s, got, want)
		}
	}
}

func TestEndpoint(t *testing.T) {
	for _, c := range []struct {
		addr string
		port int
		want string
	}{
		{"192.0.2.1", 502, "tcp://192.0.2.1:502"},
		{"2001:db8::1", 102, "tcp://[2001:db8::1]:102"},
		{"", 502, "tcp://unknown:502"},
		{"192.0.2.1", 70000, "tcp://unknown:70000"},
	} {
		if got := Endpoint(c.addr, c.port); got != c.want {
			t.Errorf("Endpoint(%q, %d) = %s, want %s", c.addr, c.port, got, c.want)
		}
	}
}

func TestWriterLog(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, "v9.9.9")
	w.Vantage = "ot-vlan"
	for _, f := range []core.Finding{finding("vnc", 75), finding("modbus", 85), finding("vnc", 30)} {
		if err := w.WriteFinding(f, "192.0.2.1", 5900); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("second Close: %v", err)
	}
	if err := w.WriteFinding(finding("vnc", 1), "", 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("write after Close: %v", err)
	}
	var log struct {
		Schema string `json:"$schema"`
		Runs   []struct {
			Tool struct {
				Driver struct {
					Version string `json:"version"`
					Rules   []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string            `json:"ruleId"`
				RuleIndex int               `json:"ruleIndex"`
				Level     string            `json:"level"`
				FP        map[string]string `json:"partialFingerprints"`
				Props     map[string]any    `json:"properties"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if run.Tool.Driver.Version != "v9.9.9" || len(run.Tool.Driver.Rules) != 2 || len(run.Results) != 3 {
		t.Fatalf("driver/results: %+v", run)
	}
	r0, r1, r2 := run.Results[0], run.Results[1], run.Results[2]
	if r0.RuleID != "elsereno/vnc" || r1.RuleIndex != 1 || r2.RuleIndex != 0 {
		t.Fatalf("rule indexes: %+v", run.Results)
	}
	if r0.Level != "error" || r2.Level != "note" || r0.Props["security-severity"] != "7.5" || r0.Props["vantage"] != "ot-vlan" {
		t.Fatalf("level/props: %+v %+v", r0, r2)
	}
	if r0.Locations[0].PhysicalLocation.ArtifactLocation.URI != "tcp://192.0.2.1:5900" || r0.FP["elsereno/endpoint/v1"] != r2.FP["elsereno/endpoint/v1"] {
		t.Fatalf("location/fingerprint: %+v %+v", r0, r2)
	}
}

func TestEmptyLogIsValid(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf, "dev").Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"results": []`)) || !bytes.Contains(buf.Bytes(), []byte(`"rules": []`)) {
		t.Fatalf("empty log: %s", buf.String())
	}
}
