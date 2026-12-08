package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// VersionLen is the size of a ProtocolVersion message (RFC 6143 §7.1.1).
const VersionLen = 12

// MaxReasonLen caps how much of a failure reason-string is read; the
// rest is not consumed (the probe closes the connection anyway).
const MaxReasonLen = 512

// Security type numbers used in decisions (RFC 6143 §7.2).
const (
	SecInvalid uint8 = 0
	SecNone    uint8 = 1
	SecVNCAuth uint8 = 2
)

// Errors.
var (
	ErrNotRFB    = errors.New("rfb: not an RFB ProtocolVersion")
	ErrTruncated = errors.New("rfb: truncated message")
	ErrBadType   = errors.New("rfb: security type out of range")
)

// Version is an RFB protocol version.
type Version struct{ Major, Minor int }

// String renders the version as "3.8".
func (v Version) String() string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

// Bytes renders the 12-byte ProtocolVersion message, zero-padded.
func (v Version) Bytes() []byte { return fmt.Appendf(nil, "RFB %03d.%03d\n", v.Major, v.Minor) }

// UsesTypeList is false only for 3.3, where the server picks the type
// and sends it as one U32 instead of offering a list.
func (v Version) UsesTypeList() bool { return v != Version{3, 3} }

// ParseVersion parses exactly one 12-byte ProtocolVersion: "RFB ",
// three digits, ".", three digits, "\n".
func ParseVersion(b []byte) (Version, error) {
	if len(b) != VersionLen || string(b[:4]) != "RFB " || b[7] != '.' || b[11] != '\n' {
		return Version{}, ErrNotRFB
	}
	major, ok1 := digits3(b[4:7])
	minor, ok2 := digits3(b[8:11])
	if !ok1 || !ok2 {
		return Version{}, ErrNotRFB
	}
	return Version{major, minor}, nil
}

func digits3(b []byte) (int, bool) {
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// ClientVersion is the version a client answers with, never higher
// than the server's (RFC 6143 §7.1.1): 3.8 for 3.8 and above (4.x
// included), 3.7 for 3.7, Apple's 3.889 echoed as nmap does, and 3.3
// for 3.3 and any other 3.x ("should be interpreted as 3.3").
func ClientVersion(server Version) Version {
	switch {
	case server == Version{3, 889}:
		return server
	case server.Major > 3, server.Major == 3 && server.Minor >= 8:
		return Version{3, 8}
	case server == Version{3, 7}:
		return server
	default:
		return Version{3, 3}
	}
}

// Security is what the server offered before authentication.
type Security struct {
	// Types lists the offered security types in server order (one entry
	// for 3.3, where the server chooses).
	Types []uint8
	// Failed is true when the server refused the connection (zero types,
	// or type 0 on 3.3); Reason then holds its text, capped at
	// MaxReasonLen and not sanitised.
	Failed bool
	Reason string
}

// NoAuth reports whether the server offers type 1 (None): a client
// gets a session without any credential. A type that wraps further
// negotiation (Tight, VeNCrypt) may also end in "none" one level down;
// that is not visible here and is not claimed.
func (s Security) NoAuth() bool {
	for _, t := range s.Types {
		if t == SecNone {
			return true
		}
	}
	return false
}

// ReadSecurity reads the security message that follows the client's
// ProtocolVersion, for the version the client sent.
func ReadSecurity(r io.Reader, client Version) (Security, error) {
	if !client.UsesTypeList() {
		var w [4]byte
		if _, err := io.ReadFull(r, w[:]); err != nil {
			return Security{}, truncated(err)
		}
		t := binary.BigEndian.Uint32(w[:])
		if t == uint32(SecInvalid) {
			return readFailure(r)
		}
		if t > 0xFF {
			return Security{}, fmt.Errorf("%w: %d", ErrBadType, t)
		}
		return Security{Types: []uint8{uint8(t)}}, nil
	}
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return Security{}, truncated(err)
	}
	if n[0] == 0 {
		return readFailure(r)
	}
	types := make([]uint8, n[0])
	if _, err := io.ReadFull(r, types); err != nil {
		return Security{}, truncated(err)
	}
	return Security{Types: types}, nil
}

// readFailure reads U32 reason-length and up to MaxReasonLen bytes.
func readFailure(r io.Reader) (Security, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return Security{Failed: true}, truncated(err)
	}
	n := min(binary.BigEndian.Uint32(l[:]), MaxReasonLen)
	reason := make([]byte, n)
	got, err := io.ReadFull(r, reason)
	if err != nil {
		return Security{Failed: true, Reason: string(reason[:got])}, truncated(err)
	}
	return Security{Failed: true, Reason: string(reason)}, nil
}

func truncated(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

// TypeName names a security type from RFC 6143 and the IANA registry;
// 30 and 35 carry nmap's Apple labels (IANA only says "Apple Inc.").
func TypeName(t uint8) string {
	switch {
	case t <= 2:
		return [...]string{"Invalid", "None", "VNC Authentication"}[t]
	case t <= 15, t == 128, t >= 130 && t <= 134, t == 192:
		return "RealVNC"
	case t >= 16 && t <= 24:
		return [...]string{"Tight", "Ultra", "TLS", "VeNCrypt", "GTK-VNC SASL",
			"MD5 hash authentication", "Colin Dean xvp", "Secure Tunnel", "Integrated SSH"}[t-16]
	case t == 30:
		return "Apple Remote Desktop"
	case t == 35:
		return "Mac OS X security type"
	case t >= 31 && t <= 36:
		return "Apple Inc."
	case t == 129:
		return "RealVNC / Tight Unix Login Authentication"
	default:
		return "unassigned"
	}
}
