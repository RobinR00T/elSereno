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
