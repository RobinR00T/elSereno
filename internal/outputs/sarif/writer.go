package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"

	"local/elsereno/internal/core"
	"local/elsereno/internal/standards"
)

// Contract identifies the output shape.
const Contract = "sarif:v2.1.0"

const (
	schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	toolURI   = "https://github.com/RobinR00T/elSereno"
)

// ErrClosed is returned by WriteFinding and Close after Close.
var ErrClosed = errors.New("sarif: writer closed")

// Writer accumulates findings and writes one SARIF log on Close. Not
// safe for concurrent use (the caller serialises WriteFinding).
type Writer struct {
	w       io.Writer
	version string
	rules   []rule
	ruleIdx map[string]int
	results []result
	closed  bool
	// Vantage, when set, is copied into every result's properties.
	Vantage string
}

// NewWriter returns a Writer that emits to w on Close; version is the
// ElSereno version recorded as the tool's driver version.
func NewWriter(w io.Writer, version string) *Writer {
	return &Writer{w: w, version: version, ruleIdx: map[string]int{}}
}

type text struct {
	Text string `json:"text"`
}

type rule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription text           `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             text              `json:"message"`
	Locations           []location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

// Level maps a severity to a SARIF result level.
func Level(s core.Severity) string {
	switch s {
	case core.SeverityCritical, core.SeverityHigh:
		return "error"
	case core.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// Endpoint renders addr and port as tcp://addr:port (IPv6 in
// brackets); an empty or unparsable addr gives tcp://unknown:port.
func Endpoint(addr string, port int) string {
	a, err := netip.ParseAddr(addr)
	if err != nil || port < 0 || port > 65535 {
		return "tcp://unknown:" + strconv.Itoa(port)
	}
	return "tcp://" + netip.AddrPortFrom(a, uint16(port)).String() // #nosec G115 -- range checked above
}

// WriteFinding adds one result (and its protocol's rule on first use).
func (x *Writer) WriteFinding(f core.Finding, addr string, port int) error {
	return x.WriteFindingWith(f, addr, port, nil)
}

// WriteFindingWith is WriteFinding plus extra result properties (the
// dashboard export adds review_status and first_seen). Extra keys never
// replace the ones WriteFinding sets.
func (x *Writer) WriteFindingWith(f core.Finding, addr string, port int, extra map[string]any) error {
	if x.closed {
		return ErrClosed
	}
	if f.Protocol == "" {
		return errors.New("sarif: finding.Protocol is required")
	}
	id := "elsereno/" + f.Protocol
	idx, ok := x.ruleIdx[id]
	if !ok {
		idx = len(x.rules)
		x.ruleIdx[id] = idx
		x.rules = append(x.rules, newRule(id, f.Protocol))
	}
	uri := Endpoint(addr, port)
	fp := sha256.Sum256([]byte(f.Protocol + "|" + uri))
	props := map[string]any{
		"security-severity": strconv.FormatFloat(float64(f.Score)/10, 'f', 1, 64),
		"severity":          string(f.Severity),
		"score":             f.Score,
		"factors":           f.Factors,
		"finding_id":        string(f.ID),
		"created_at":        f.CreatedAt.UTC().Format("2006-01-02T15:04:05.999999Z07:00"),
	}
	if x.Vantage != "" {
		props["vantage"] = x.Vantage
	}
	for k, v := range extra {
		if _, taken := props[k]; !taken {
			props[k] = v
		}
	}
	x.results = append(x.results, result{
		RuleID:    id,
		RuleIndex: idx,
		Level:     Level(f.Severity),
		Message: text{Text: fmt.Sprintf("%s exposed on %s: severity %s, score %d/100",
			f.Protocol, uri, f.Severity, f.Score)},
		Locations: []location{{PhysicalLocation: physicalLocation{
			ArtifactLocation: artifactLocation{URI: uri}}}},
		// Same protocol on the same endpoint is the same result across
		// runs, so a SARIF consumer can tell new from already known.
		PartialFingerprints: map[string]string{"elsereno/endpoint/v1": hex.EncodeToString(fp[:16])},
		Properties:          props,
	})
	return nil
}

func newRule(id, protocol string) rule {
	r := rule{ID: id, Name: protocol,
		ShortDescription: text{Text: protocol + " service reachable and scored by ElSereno"}}
	refs := standards.ForProtocol(protocol)
	if len(refs) > 0 {
		tags := make([]string, 0, len(refs))
		seen := map[string]bool{}
		for _, ref := range refs {
			t := ref.Standard
			if !seen[t] {
				seen[t] = true
				tags = append(tags, t)
			}
		}
		r.Properties = map[string]any{"tags": tags, "standards": refs}
	}
	return r
}

// Close writes the log. It may be called once.
func (x *Writer) Close() error {
	if x.closed {
		return ErrClosed
	}
	x.closed = true
	results := x.results
	if results == nil {
		results = []result{}
	}
	rules := x.rules
	if rules == nil {
		rules = []rule{}
	}
	log := map[string]any{
		"$schema": schemaURI,
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "elsereno",
				"informationUri": toolURI,
				"version":        x.version,
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(x.w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
