package markdown

import (
	"strings"
	"testing"
	"time"
)

func TestWrite(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	rows := []Row{
		{Protocol: "vnc", Severity: "high", Score: 75, Address: "192.0.2.10", Port: 5900, Status: "open", FirstSeen: t0, LastSeen: t0.Add(time.Hour)},
		{Protocol: "modbus", Severity: "medium", Score: 50, Address: "2001:db8::1", Port: 502, Status: "fixed", FirstSeen: t0, LastSeen: t0},
		{Protocol: "a|b<x>", Severity: "low", Score: 20, Address: "192.0.2.12", Port: 1, Status: "open"},
	}
	var out strings.Builder
	if err := Write(&out, "Exposure", t0, rows); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"# Exposure\n",
		"Generated 2026-12-08 10:00 UTC by ElSereno. 3 target/protocol pairs.",
		"| high | 1 | 0 | 0 | 0 |",
		"| medium | 0 | 1 | 0 | 0 |",
		"| high | 75 | vnc | 192.0.2.10:5900 | open | 2026-12-08 10:00 | 2026-12-08 11:00 |",
		"| [2001:db8::1]:502 |",
		`a\|b&lt;x&gt;`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	// Every table row has the same number of unescaped pipes.
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "| ") && strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") != 8 && !strings.Contains(line, "Open") && strings.Count(line, "|") != 6 {
			t.Errorf("broken row: %q", line)
		}
	}
}

func TestWriteEmpty(t *testing.T) {
	var out strings.Builder
	if err := Write(&out, "Exposure", time.Now(), nil); err != nil || !strings.Contains(out.String(), "No findings.") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func TestWriteEvidenceSections(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	sha := strings.Repeat("ab", 32)
	rows := []Row{
		{Protocol: "s7", Severity: "high", Score: 80, Address: "192.0.2.20", Port: 102, Status: "open",
			FirstSeen: t0, LastSeen: t0, Sources: []string{"scan", "rescan", "review"}, Observations: 3, SHA256: sha},
		{Protocol: "modbus", Severity: "low", Score: 20, Address: "192.0.2.21", Port: 502, Status: "open",
			FirstSeen: t0, LastSeen: t0, Sources: []string{"scan"}, Observations: 1,
			Gaps: []string{"single observation", "no human review", "no SHA-256 observation hash"}},
	}
	var out strings.Builder
	if err := Write(&out, "Exposure", t0, rows); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"## Evidence coverage",
		"1 of 2 rows rest on two or more independent sources.",
		"| 192.0.2.20:102 | s7 | scan, rescan, review | 3 | 3 | " + sha + " |",
		"| 192.0.2.21:502 | modbus | scan | 1 | 1 |  |",
		"## Data gaps",
		"- single observation: 1 of 2 rows",
		"- no SHA-256 observation hash: 1 of 2 rows",
		"- Raw payloads are not kept with findings",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Index(got, "## Evidence coverage") < strings.Index(got, "## Findings") {
		t.Error("evidence sections must follow the findings table")
	}
}

// Rows without evidence data (older callers) keep the old report.
func TestWriteNoEvidenceSections(t *testing.T) {
	var out strings.Builder
	if err := Write(&out, "x", time.Now(), []Row{{Protocol: "vnc", Severity: "high", Address: "192.0.2.1", Port: 1, Status: "open"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Evidence coverage") {
		t.Fatalf("unexpected evidence section:\n%s", out.String())
	}
}
