package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/elsereno/internal/core"
)

func TestZonesRate(t *testing.T) {
	dir := t.TempDir()
	zp := filepath.Join(dir, "zones.yaml")
	if err := os.WriteFile(zp, []byte("version: 1\nzones:\n  - {name: cell-1, cidrs: [192.0.2.0/24], consequence: 5, sl_target: 3}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "f.ndjson")
	nd := `{"schema":"finding:v1","address":"192.0.2.5","port":502,"protocol":"modbus","severity":"high","score":70}` + "\n" +
		`{"schema":"finding:v1","address":"192.0.2.6","port":102,"protocol":"s7","severity":"low","score":10}` + "\n"
	if err := os.WriteFile(in, []byte(nd), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newZonesCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"rate", "--zones", zp, "--from-file", in, "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var reps []struct {
		Zone  string `json:"zone"`
		Over  int    `json:"over_tolerable"`
		Items []struct {
			Protocol string `json:"protocol"`
			Risk     int    `json:"risk"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out.Bytes(), &reps); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	// modbus: L4 x C5 = 20 > 8; s7: L1 x C5 = 5 within.
	if len(reps) != 1 || reps[0].Over != 1 || reps[0].Items[0].Protocol != "modbus" || reps[0].Items[0].Risk != 20 {
		t.Fatalf("reports: %s", out.String())
	}

	out.Reset()
	cmd = newZonesCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"rate", "--zones", zp, "--from-file", in})
	if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), "## Zone cell-1") {
		t.Fatalf("markdown: %v %s", err, out.String())
	}
}

func TestZonesRateExitCodes(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want core.ExitCode
	}{
		{[]string{"rate"}, core.ExitUsage},
		{[]string{"rate", "--zones", bad}, core.ExitConfig},
		{[]string{"rate", "--zones", filepath.Join(dir, "missing.yaml")}, core.ExitConfig},
	} {
		cmd := newZonesCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(c.args)
		if got := exitCode(cmd.Execute()); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
}
