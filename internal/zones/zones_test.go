package zones

import (
	"errors"
	"strings"
	"testing"
)

const sample = `version: 1
tolerable: 8
zones:
  - {name: dmz, cidrs: [192.0.2.0/24], consequence: 2, sl_target: 2}
  - {name: cell-1, cidrs: [198.51.100.0/24], consequence: 5, sl_target: 3, tolerable: 5}
  - {name: safety, cidrs: [198.51.100.128/25], consequence: 5, sl_target: 4, tolerable: 4}
conduits:
  - {name: dmz-cell-1, from: dmz, to: cell-1}
`

func mustParse(t *testing.T, y string) *Config {
	t.Helper()
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLikelihoodBands(t *testing.T) {
	for score, want := range map[int]int{0: 1, 19: 1, 20: 2, 39: 2, 40: 3, 60: 4, 79: 4, 80: 5, 100: 5} {
		if got := Likelihood(score); got != want {
			t.Errorf("Likelihood(%d) = %d, want %d", score, got, want)
		}
	}
}

// The longest prefix wins, so a carved-out cell is its own zone.
func TestZoneOfLongestPrefix(t *testing.T) {
	c := mustParse(t, sample)
	for addr, want := range map[string]string{
		"192.0.2.7": "dmz", "198.51.100.10": "cell-1", "198.51.100.200": "safety",
		"203.0.113.1": "", "not-an-ip": "", "::ffff:192.0.2.7": "dmz",
	} {
		if got := c.ZoneOf(addr); got != want {
			t.Errorf("ZoneOf(%s) = %q, want %q", addr, got, want)
		}
	}
}

func TestRateRanksAndFlags(t *testing.T) {
	c := mustParse(t, sample)
	reps := c.Rate([]Finding{
		{Address: "192.0.2.7", Port: 80, Protocol: "http", Score: 90},        // dmz: 5x2=10 > 8
		{Address: "192.0.2.8", Port: 22, Protocol: "ssh", Score: 30},         // dmz: 2x2=4
		{Address: "198.51.100.10", Port: 502, Protocol: "modbus", Score: 45}, // cell-1: 3x5=15 > 5
		{Address: "198.51.100.11", Port: 102, Protocol: "s7", Score: 85},     // cell-1: 5x5=25 > 5
		{Address: "198.51.100.200", Port: 44818, Protocol: "enip", Score: 5}, // safety: 1x5=5 > 4, unreachable by L
		{Address: "203.0.113.9", Port: 5900, Protocol: "vnc", Score: 25},     // unzoned: 2x5=10 > 8
	})
	if len(reps) != 4 || reps[3].Name != Unzoned {
		t.Fatalf("zones: %+v", reps)
	}
	dmz, cell, safety, un := reps[0], reps[1], reps[2], reps[3]
	if dmz.Over != 1 || dmz.Items[0].Risk != 10 || dmz.Items[0].MaxLikelihood != 4 || dmz.Items[1].OverTolerable {
		t.Fatalf("dmz: %+v", dmz)
	}
	if cell.Tolerable != 5 || cell.Over != 2 || cell.Items[0].Protocol != "s7" || cell.Items[1].Risk != 15 ||
		cell.Items[0].MaxLikelihood != 1 || len(cell.Conduits) != 1 || !strings.Contains(cell.Conduits[0], "from dmz") {
		t.Fatalf("cell-1: %+v", cell)
	}
	if safety.Items[0].MaxLikelihood != 0 || !strings.Contains(safety.Items[0].Fix(), "consequence alone exceeds") {
		t.Fatalf("safety: %+v %q", safety.Items[0], safety.Items[0].Fix())
	}
	if un.Consequence != 5 || un.Over != 1 {
		t.Fatalf("unzoned: %+v", un)
	}
	if got := dmz.Items[0].Fix(); !strings.Contains(got, "from 5 to 4 or less") {
		t.Fatalf("fix = %q", got)
	}
	if got := dmz.Items[1].Fix(); got != "within tolerable" {
		t.Fatalf("fix within = %q", got)
	}
}

func TestParseRejects(t *testing.T) {
	for name, y := range map[string]string{
		"no zones":         "version: 1\n",
		"bad consequence":  "zones: [{name: a, cidrs: [10.0.0.0/8], consequence: 6}]\n",
		"bad cidr":         "zones: [{name: a, cidrs: [10.0.0.0/33], consequence: 3}]\n",
		"no cidrs":         "zones: [{name: a, consequence: 3}]\n",
		"dup name":         "zones: [{name: a, cidrs: [10.0.0.0/8], consequence: 3}, {name: a, cidrs: [10.1.0.0/16], consequence: 3}]\n",
		"bad tolerable":    "tolerable: 26\nzones: [{name: a, cidrs: [10.0.0.0/8], consequence: 3}]\n",
		"bad sl":           "zones: [{name: a, cidrs: [10.0.0.0/8], consequence: 3, sl_target: 5}]\n",
		"unknown key":      "zones: [{name: a, cidrs: [10.0.0.0/8], consequence: 3, colour: red}]\n",
		"dangling conduit": "zones: [{name: a, cidrs: [10.0.0.0/8], consequence: 3}]\nconduits: [{name: x, from: a, to: b}]\n",
		"reserved name":    "zones: [{name: \"(unzoned)\", cidrs: [10.0.0.0/8], consequence: 3}]\n",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "no zones" && !errors.Is(err, ErrNoZones) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if c := mustParse(t, "zones: [{name: a, cidrs: [10.0.0.0/8], consequence: 3}]\n"); c.Tolerable != DefaultTolerable {
		t.Fatalf("default tolerable = %d", c.Tolerable)
	}
}

func TestWriteMarkdown(t *testing.T) {
	c := mustParse(t, sample)
	var b strings.Builder
	err := WriteMarkdown(&b, c.Rate([]Finding{
		{Address: "198.51.100.11", Port: 102, Protocol: "s7|\x1b[31m", Score: 85},
		{Address: "203.0.113.9", Port: 5900, Protocol: "vnc", Score: 25},
	}))
	if err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{
		"# Risk by zone",
		"## Zone cell-1\n\nConsequence 5, SL-T 3, tolerable 5. 1 of 1 findings over tolerable.",
		"Conduits: dmz-cell-1 (from dmz).",
		"| 1 | 25 | 5 | 198.51.100.11:102 | s7\\|",
		"## Zone dmz",
		"No findings.",
		"## Zone (unzoned)",
		"rated with the worst consequence",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") {
		t.Error("control bytes reached the report")
	}
}
