package vnc

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"local/elsereno/internal/core"
	"local/elsereno/internal/netutil"
	"local/elsereno/internal/protocols/vnc/wire"
	"local/elsereno/internal/scoring"
)

// errDial marks a connection that never opened: no finding.
var errDial = errors.New("vnc: dial")

// Name is the plugin identifier.
const Name = "vnc"

// Plugin implements core.Protocol over TCP.
type Plugin struct {
	IOTimeout time.Duration
}

// Default returns a Plugin with a sensible timeout.
func Default() *Plugin { return &Plugin{IOTimeout: 5 * time.Second} }

// Metadata implements core.Protocol.
func (p *Plugin) Metadata() core.PluginMetadata {
	return core.PluginMetadata{
		Name:        Name,
		Description: "VNC (RFB) opt-in authentication check: reads the security types the server offers before any credential and flags None (no password); sends no credential (spec-grounded, not capture-validated; run with --plugin vnc --target host:5900)",
		DefaultPort: 0,
		Build:       "default",
		Version:     "v1",
		OptIn:       true,
	}
}

// SecurityType is one offered type, numbered and named.
type SecurityType struct {
	ID   uint8  `json:"id"`
	Name string `json:"name"`
}

// Result is what the handshake learned. Reason is the server's own
// text and is not sanitised: render it through internal/render or
// internal/telemetry before printing.
type Result struct {
	IsRFB         bool           `json:"is_rfb"`
	ServerVersion string         `json:"server_version,omitempty"`
	ClientVersion string         `json:"client_version,omitempty"`
	SecurityTypes []SecurityType `json:"security_types,omitempty"`
	NoAuth        bool           `json:"no_auth"`
	Refused       bool           `json:"refused,omitempty"`
	Reason        string         `json:"reason,omitempty"`
}

// Handshake reads the server version, answers with ClientVersion and
// reads the offered security types. It writes exactly one message,
// the 12-byte version, and only after the server proved it speaks RFB.
// A non-RFB banner returns IsRFB false and a nil error.
func Handshake(conn io.ReadWriter) (Result, error) {
	var buf [wire.VersionLen]byte
	if _, err := io.ReadFull(conn, buf[:]); err != nil {
		return Result{}, fmt.Errorf("vnc: read server version: %w", err)
	}
	server, err := wire.ParseVersion(buf[:])
	if err != nil {
		return Result{}, nil //nolint:nilerr // a non-RFB banner is an answer, not a failure
	}
	client := wire.ClientVersion(server)
	res := Result{IsRFB: true, ServerVersion: server.String(), ClientVersion: client.String()}
	if _, err := conn.Write(client.Bytes()); err != nil {
		return res, fmt.Errorf("vnc: write client version: %w", err)
	}
	sec, err := wire.ReadSecurity(conn, client)
	res.Refused, res.Reason = sec.Failed, sec.Reason
	if err != nil {
		return res, fmt.Errorf("vnc: read security types: %w", err)
	}
	for _, t := range sec.Types {
		res.SecurityTypes = append(res.SecurityTypes, SecurityType{ID: t, Name: wire.TypeName(t)})
	}
	res.NoAuth = sec.NoAuth()
	return res, nil
}

// Check dials target and runs Handshake, bound to ctx (PITF-113).
func (p *Plugin) Check(ctx context.Context, target core.Target) (Result, error) {
	addr := net.JoinHostPort(target.Address.String(), strconv.Itoa(int(target.Port)))
	d := net.Dialer{Timeout: p.IOTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", errDial, err)
	}
	defer netutil.CloseOnDone(ctx, conn)()
	deadline := time.Now().Add(p.IOTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	return Handshake(conn)
}

// Probe implements core.Protocol. A refused or failed dial is an error,
// not a finding (nothing is listening). A port that answers but is not
// RFB, or goes silent, is a low "unconfirmed" finding; an RFB handshake
// is scored by what the server offers.
func (p *Plugin) Probe(ctx context.Context, target core.Target) (*core.Finding, error) {
	r, err := p.Check(ctx, target)
	if errors.Is(err, errDial) {
		return nil, err
	}
	note, capability, authState := classify(r, err)
	return buildFinding(target, note, capability, authState, r.IsRFB), nil
}

// classify maps a handshake to a note, a capability and an auth_state.
func classify(r Result, err error) (note string, capability, authState int) {
	switch {
	case err != nil && !r.IsRFB:
		return err.Error(), 30, 50
	case !r.IsRFB:
		return "not an RFB server", 20, 50
	case r.NoAuth:
		return "RFB " + r.ServerVersion + ": offers None, no password", 90, 100
	case r.Refused || err != nil:
		return "RFB " + r.ServerVersion + ": refused before authentication", 50, 50
	case onlyVNCAuth(r):
		// DES challenge with a password truncated to 8 characters.
		return "RFB " + r.ServerVersion + ": VNC Authentication only", 70, 75
	}
	return "RFB " + r.ServerVersion + ": password or stronger security type required", 60, 55
}

func onlyVNCAuth(r Result) bool {
	for _, t := range r.SecurityTypes {
		if t.ID != wire.SecVNCAuth {
			return false
		}
	}
	return len(r.SecurityTypes) > 0
}

// REPL stub.
func (p *Plugin) REPL(_ context.Context, _ *core.Session) error {
	return fmt.Errorf("vnc: probe-only plugin has no REPL")
}

// ProxyHandler fails closed: no VNC proxy is offered.
func (p *Plugin) ProxyHandler() core.ProxyHandler { return failClosed{} }

type failClosed struct{}

func (failClosed) Handle(_ context.Context, _ io.ReadWriter, _ io.ReadWriter) error {
	return fmt.Errorf("vnc: no proxy")
}

func buildFinding(target core.Target, note string, capability, authState int, rfb bool) *core.Finding {
	// A remote desktop into an operator or engineering station carries
	// the protocol risk and impact; an unconfirmed service does not.
	risk, impact := 70, 75
	if !rfb {
		risk, impact = 20, 20
	}
	factors := map[string]int{
		"protocol_risk": risk,
		"exposure":      75,
		"auth_state":    authState,
		"capability":    capability,
		"impact_class":  impact,
		"cve_exposure":  10, // qualitative: no version-to-CVE match is attempted
	}
	score := scoring.ScoreDefault(factors)
	h := sha256.New()
	_, _ = h.Write([]byte(target.Address.String()))
	_, _ = h.Write(binary.BigEndian.AppendUint16(nil, uint16(target.Port)))
	_, _ = h.Write([]byte(note))
	sum := h.Sum(nil)
	return &core.Finding{
		ID:          core.UUID(hex.EncodeToString(sum[:16])),
		Protocol:    Name,
		Severity:    core.SeverityFromScore(score),
		Score:       score,
		CreatedAt:   time.Now().UTC().Truncate(time.Microsecond),
		Factors:     factors,
		FindingHash: sum,
	}
}
