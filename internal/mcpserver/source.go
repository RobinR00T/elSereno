package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"time"

	"local/elsereno/internal/core"
	"local/elsereno/internal/repo"
	"local/elsereno/internal/scoring"
	"local/elsereno/internal/untrusted"
)

// Finding is the view the tools return.
type Finding struct {
	ID        string          `json:"id"`
	RunID     string          `json:"run_id,omitempty"`
	TargetID  string          `json:"target_id,omitempty"`
	Address   string          `json:"address"`
	Port      int             `json:"port"`
	Protocol  string          `json:"protocol"`
	Severity  string          `json:"severity"`
	Score     int             `json:"score"`
	CreatedAt time.Time       `json:"created_at"`
	Factors   map[string]int  `json:"factors,omitempty"`
	Vantage   *untrusted.Text `json:"vantage,omitempty"`
}

// Filter narrows List.
type Filter struct {
	Severity string
	Protocol string
	MinScore int
	Limit    int
}

// Source is where findings come from.
type Source interface {
	// Name is "ndjson" or "postgres".
	Name() string
	List(ctx context.Context, f Filter) ([]Finding, error)
	Get(ctx context.Context, id string) (Finding, error)
}

// ErrNotFound is returned by Get for an unknown id.
var ErrNotFound = errors.New("mcpserver: no such finding")

// Limits.
const (
	defaultLimit   = 50
	maxLimit       = 200
	MaxNDJSONBytes = 64 << 20
	MaxNDJSONLines = 100_000
	maxLineBytes   = 64 << 10
)

func clampLimit(n int) int {
	if n <= 0 {
		return defaultLimit
	}
	return min(n, maxLimit)
}

var severities = []string{
	string(core.SeverityCritical), string(core.SeverityHigh), string(core.SeverityMedium),
	string(core.SeverityLow), string(core.SeverityInfo),
}

// NDJSONSource holds findings read once from an ndjson:v1 stream.
type NDJSONSource struct {
	findings []Finding
	// Rejected counts lines skipped because they broke the contract.
	Rejected int
}

// Name implements Source.
func (*NDJSONSource) Name() string { return "ndjson" }

type ndjsonRecord struct {
	Schema    string         `json:"schema"`
	Run       string         `json:"run_id"`
	Target    string         `json:"target_id"`
	Address   string         `json:"address"`
	Port      int            `json:"port"`
	Protocol  string         `json:"protocol"`
	Severity  string         `json:"severity"`
	Score     int            `json:"score"`
	Factors   map[string]int `json:"factors"`
	CreatedAt string         `json:"created_at"`
	Vantage   string         `json:"vantage"`
}

// LoadNDJSON reads an ndjson:v1 stream as written by `scan`. A finding's
// id is "L<line number>", stable for the file. Protocols must be
// registered plugins, addresses must parse as IP, severity and factors
// must be in range; other lines are counted in Rejected.
func LoadNDJSON(r io.Reader) (*NDJSONSource, error) {
	known := map[string]bool{}
	for _, p := range core.RegisteredPlugins() {
		known[p.Name] = true
	}
	sc := bufio.NewScanner(io.LimitReader(r, MaxNDJSONBytes+1))
	sc.Buffer(make([]byte, 0, 4096), maxLineBytes)
	s := &NDJSONSource{}
	var read int64
	for line := 1; sc.Scan(); line++ {
		read += int64(len(sc.Bytes())) + 1
		if read > MaxNDJSONBytes || line > MaxNDJSONLines {
			return nil, fmt.Errorf("mcpserver: ndjson input over %d bytes or %d lines", MaxNDJSONBytes, MaxNDJSONLines)
		}
		if len(sc.Bytes()) == 0 {
			continue
		}
		var rec ndjsonRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			s.Rejected++
			continue
		}
		f, ok := rec.finding(line, known)
		if !ok {
			s.Rejected++
			continue
		}
		s.findings = append(s.findings, f)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("mcpserver: read ndjson: %w", err)
	}
	return s, nil
}

func (rec ndjsonRecord) finding(line int, known map[string]bool) (Finding, bool) {
	if rec.Schema != "ndjson:v1" || !known[rec.Protocol] || !slices.Contains(severities, rec.Severity) ||
		rec.Score < 0 || rec.Score > 100 || rec.Port < 0 || rec.Port > 65535 {
		return Finding{}, false
	}
	addr, err := netip.ParseAddr(rec.Address)
	if err != nil {
		return Finding{}, false
	}
	for k, v := range rec.Factors {
		if !slices.Contains(scoring.DefaultFactors, k) || v < 0 || v > 100 {
			return Finding{}, false
		}
	}
	at, err := time.Parse(time.RFC3339Nano, rec.CreatedAt)
	if err != nil {
		return Finding{}, false
	}
	f := Finding{
		ID: "L" + strconv.Itoa(line), Address: addr.String(), Port: rec.Port,
		Protocol: rec.Protocol, Severity: rec.Severity, Score: rec.Score,
		CreatedAt: at, Factors: rec.Factors,
		RunID: uuidOrEmpty(rec.Run), TargetID: uuidOrEmpty(rec.Target),
	}
	if rec.Vantage != "" {
		v := untrusted.Wrap(rec.Vantage, 64)
		f.Vantage = &v
	}
	return f, true
}

// List implements Source: highest score first.
func (s *NDJSONSource) List(_ context.Context, f Filter) ([]Finding, error) {
	var out []Finding
	for _, x := range s.findings {
		if (f.Severity == "" || x.Severity == f.Severity) && (f.Protocol == "" || x.Protocol == f.Protocol) && x.Score >= f.MinScore {
			out = append(out, x)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if n := clampLimit(f.Limit); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

// Get implements Source.
func (s *NDJSONSource) Get(_ context.Context, id string) (Finding, error) {
	for _, x := range s.findings {
		if x.ID == id {
			return x, nil
		}
	}
	return Finding{}, ErrNotFound
}

// PGSource reads findings from Postgres.
type PGSource struct{ Q repo.Querier }

// Name implements Source.
func (PGSource) Name() string { return "postgres" }

const pgSelect = `SELECT f.id, f.run_id, f.target_id, host(t.address), t.port, f.protocol,
       f.severity, f.score, f.created_at, f.factors
FROM findings f JOIN targets t ON t.id = f.target_id`

// List implements Source.
func (s PGSource) List(ctx context.Context, f Filter) ([]Finding, error) {
	q := pgSelect + ` WHERE ($1 = '' OR f.severity = $1) AND ($2 = '' OR f.protocol = $2) AND f.score >= $3
ORDER BY f.score DESC, f.created_at DESC LIMIT $4`
	rows, err := s.Q.Query(ctx, q, f.Severity, f.Protocol, f.MinScore, clampLimit(f.Limit))
	if err != nil {
		return nil, fmt.Errorf("mcpserver: list findings: %w", err)
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		x, err := scanPG(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Get implements Source.
func (s PGSource) Get(ctx context.Context, id string) (Finding, error) {
	if uuidOrEmpty(id) == "" {
		return Finding{}, ErrNotFound
	}
	rows, err := s.Q.Query(ctx, pgSelect+` WHERE f.id = $1`, id)
	if err != nil {
		return Finding{}, fmt.Errorf("mcpserver: get finding: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Finding{}, err
		}
		return Finding{}, ErrNotFound
	}
	return scanPG(rows)
}

func scanPG(rows interface{ Scan(...any) error }) (Finding, error) {
	var x Finding
	var factors []byte
	if err := rows.Scan(&x.ID, &x.RunID, &x.TargetID, &x.Address, &x.Port, &x.Protocol,
		&x.Severity, &x.Score, &x.CreatedAt, &factors); err != nil {
		return Finding{}, fmt.Errorf("mcpserver: scan finding: %w", err)
	}
	if len(factors) > 0 {
		if err := json.Unmarshal(factors, &x.Factors); err != nil {
			return Finding{}, fmt.Errorf("mcpserver: factors of %s: %w", x.ID, err)
		}
	}
	return x, nil
}

func uuidOrEmpty(s string) string {
	if len(s) != 36 {
		return ""
	}
	for i, r := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if r != '-' {
				return ""
			}
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
		default:
			return ""
		}
	}
	return s
}
