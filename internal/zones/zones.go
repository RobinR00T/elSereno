package zones

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"

	"go.yaml.in/yaml/v3"
)

// DefaultTolerable is the tolerable risk when the file sets none.
const DefaultTolerable = 8

// Unzoned is the group of findings whose address falls in no zone.
const Unzoned = "(unzoned)"

// Config is a zones file.
type Config struct {
	Version   int       `yaml:"version"`
	Tolerable int       `yaml:"tolerable"`
	Zones     []Zone    `yaml:"zones"`
	Conduits  []Conduit `yaml:"conduits"`
}

// Zone is one zone: its address ranges, the consequence of its
// compromise (1 to 5), the security level it targets (0 to 4, printed
// only) and an optional tolerable risk that overrides the file's.
type Zone struct {
	Name        string   `yaml:"name"`
	CIDRs       []string `yaml:"cidrs"`
	Consequence int      `yaml:"consequence"`
	SLTarget    int      `yaml:"sl_target"`
	Tolerable   int      `yaml:"tolerable"`

	prefixes []netip.Prefix
}

// Conduit joins two zones.
type Conduit struct {
	Name string `yaml:"name"`
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// Finding is the part of a finding the rating needs.
type Finding struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
}

// Item is one rated finding.
type Item struct {
	Finding
	Likelihood int `json:"likelihood"`
	Risk       int `json:"risk"`
	// MaxLikelihood is the highest likelihood that would bring the risk
	// to the tolerable level in this zone; 0 when even the lowest
	// likelihood stays over it (the consequence alone exceeds it).
	MaxLikelihood int  `json:"max_likelihood"`
	OverTolerable bool `json:"over_tolerable"`
}

// ZoneReport is the rating of one zone, items ranked worst first.
type ZoneReport struct {
	Name        string   `json:"zone"`
	Consequence int      `json:"consequence"`
	SLTarget    int      `json:"sl_target"`
	Tolerable   int      `json:"tolerable"`
	Conduits    []string `json:"conduits,omitempty"`
	Items       []Item   `json:"items"`
	Over        int      `json:"over_tolerable"`
}

// Errors.
var (
	ErrNoZones = errors.New("zones: the file declares no zones")
	ErrBadZone = errors.New("zones: invalid zone")
)

// Load reads and validates a zones file.
func Load(path string) (*Config, error) {
	// #nosec G304 -- operator-supplied zones path
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("zones: read %q: %w", path, err)
	}
	return Parse(b)
}

// Parse decodes and validates a zones file; unknown keys are refused.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("zones: parse: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	if len(c.Zones) == 0 {
		return ErrNoZones
	}
	if c.Tolerable == 0 {
		c.Tolerable = DefaultTolerable
	}
	if c.Tolerable < 1 || c.Tolerable > 25 {
		return fmt.Errorf("%w: tolerable %d is outside 1..25", ErrBadZone, c.Tolerable)
	}
	seen := map[string]bool{}
	for i := range c.Zones {
		z := &c.Zones[i]
		if z.Name == "" || z.Name == Unzoned || seen[z.Name] {
			return fmt.Errorf("%w: zone %d needs a unique name", ErrBadZone, i+1)
		}
		seen[z.Name] = true
		if err := z.validate(); err != nil {
			return err
		}
	}
	for _, d := range c.Conduits {
		if !seen[d.From] || !seen[d.To] {
			return fmt.Errorf("%w: conduit %q joins an undeclared zone (%q, %q)", ErrBadZone, d.Name, d.From, d.To)
		}
	}
	return nil
}

// validate checks one zone's ranges and parses its CIDRs.
func (z *Zone) validate() error {
	switch {
	case z.Consequence < 1 || z.Consequence > 5:
		return fmt.Errorf("%w: %s: consequence %d is outside 1..5", ErrBadZone, z.Name, z.Consequence)
	case z.SLTarget < 0 || z.SLTarget > 4:
		return fmt.Errorf("%w: %s: sl_target %d is outside 0..4", ErrBadZone, z.Name, z.SLTarget)
	case z.Tolerable != 0 && (z.Tolerable < 1 || z.Tolerable > 25):
		return fmt.Errorf("%w: %s: tolerable %d is outside 1..25", ErrBadZone, z.Name, z.Tolerable)
	case len(z.CIDRs) == 0:
		return fmt.Errorf("%w: %s: no cidrs", ErrBadZone, z.Name)
	}
	for _, s := range z.CIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("%w: %s: cidr %q: %w", ErrBadZone, z.Name, s, err)
		}
		z.prefixes = append(z.prefixes, p.Masked())
	}
	return nil
}

// ZoneOf returns the zone an address falls in: the one with the longest
// matching prefix, so a cell carved out of a larger area wins. "" when
// none.
func (c *Config) ZoneOf(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	best, bits := "", -1
	for _, z := range c.Zones {
		for _, p := range z.prefixes {
			if p.Contains(a) && p.Bits() > bits {
				best, bits = z.Name, p.Bits()
			}
		}
	}
	return best
}

// Likelihood maps an exposure score (0 to 100) to 1..5 in bands of 20.
func Likelihood(score int) int {
	switch {
	case score >= 80:
		return 5
	case score >= 60:
		return 4
	case score >= 40:
		return 3
	case score >= 20:
		return 2
	default:
		return 1
	}
}

// Rate groups the findings by zone and rates each against the zone's
// tolerable risk. Zones come in file order, each with its items ranked
// by risk then score; findings in no zone come last, under Unzoned,
// rated with the worst consequence (5): an asset nobody placed is not
// assumed to be harmless.
func (c *Config) Rate(findings []Finding) []ZoneReport {
	byName := map[string]*ZoneReport{}
	out := make([]ZoneReport, 0, len(c.Zones)+1)
	for _, z := range c.Zones {
		tol := z.Tolerable
		if tol == 0 {
			tol = c.Tolerable
		}
		out = append(out, ZoneReport{Name: z.Name, Consequence: z.Consequence, SLTarget: z.SLTarget,
			Tolerable: tol, Conduits: c.conduitsOf(z.Name), Items: []Item{}})
	}
	for i := range out {
		byName[out[i].Name] = &out[i]
	}
	unzoned := ZoneReport{Name: Unzoned, Consequence: 5, Tolerable: c.Tolerable, Items: []Item{}}
	for _, f := range findings {
		zr := byName[c.ZoneOf(f.Address)]
		if zr == nil {
			zr = &unzoned
		}
		zr.Items = append(zr.Items, rate(f, zr.Consequence, zr.Tolerable))
	}
	if len(unzoned.Items) > 0 {
		out = append(out, unzoned)
	}
	for i := range out {
		items := out[i].Items
		sort.SliceStable(items, func(a, b int) bool {
			if items[a].Risk != items[b].Risk {
				return items[a].Risk > items[b].Risk
			}
			return items[a].Score > items[b].Score
		})
		for _, it := range items {
			if it.OverTolerable {
				out[i].Over++
			}
		}
	}
	return out
}

func rate(f Finding, consequence, tolerable int) Item {
	l := Likelihood(f.Score)
	maxL := tolerable / consequence
	if maxL > 5 {
		maxL = 5
	}
	return Item{Finding: f, Likelihood: l, Risk: l * consequence, MaxLikelihood: maxL,
		OverTolerable: l*consequence > tolerable}
}

func (c *Config) conduitsOf(zone string) []string {
	var out []string
	for _, d := range c.Conduits {
		switch zone {
		case d.From:
			out = append(out, fmt.Sprintf("%s (to %s)", d.Name, d.To))
		case d.To:
			out = append(out, fmt.Sprintf("%s (from %s)", d.Name, d.From))
		}
	}
	return out
}

// Fix is the countermeasure line for an item over tolerable: how far the
// likelihood has to drop, or that it cannot drop far enough.
func (it Item) Fix() string {
	if !it.OverTolerable {
		return "within tolerable"
	}
	if it.MaxLikelihood == 0 {
		return "the consequence alone exceeds tolerable: add a compensating control on the conduits into this zone or lower the consequence by design"
	}
	return fmt.Sprintf("bring likelihood from %d to %d or less (close, restrict or authenticate the service, or filter it at the conduit)",
		it.Likelihood, it.MaxLikelihood)
}
