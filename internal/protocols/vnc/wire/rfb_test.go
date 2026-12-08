package wire

import (
	"bytes"
	"errors"
	"testing"
)

// The RFC 6143 §7.1.1 example: "RFB 003.008\n".
var rfc38 = []byte{0x52, 0x46, 0x42, 0x20, 0x30, 0x30, 0x33, 0x2e, 0x30, 0x30, 0x38, 0x0a}

func TestParseVersionRFCExample(t *testing.T) {
	v, err := ParseVersion(rfc38)
	if err != nil || v != (Version{3, 8}) || !bytes.Equal(v.Bytes(), rfc38) {
		t.Fatalf("%v %v %q", v, err, v.Bytes())
	}
}

func TestParseVersionRejects(t *testing.T) {
	for _, in := range []string{"", "RFB 003.008", "RFB 003.008\r", "RFX 003.008\n", "RFB 0a3.008\n", "SSH-2.0-x\r\n", "RFB 003.0080\n"} {
		if _, err := ParseVersion([]byte(in)); !errors.Is(err, ErrNotRFB) {
			t.Errorf("%q: want ErrNotRFB, got %v", in, err)
		}
	}
}

func TestClientVersion(t *testing.T) {
	cases := map[Version]Version{
		{3, 3}: {3, 3}, {3, 5}: {3, 3}, {3, 7}: {3, 7}, {3, 8}: {3, 8},
		{3, 889}: {3, 889}, {3, 9}: {3, 8}, {4, 1}: {3, 8}, {2, 0}: {3, 3},
	}
	for server, want := range cases {
		if got := ClientVersion(server); got != want {
			t.Errorf("server %v: got %v, want %v", server, got, want)
		}
	}
}

func TestReadSecurity(t *testing.T) {
	cases := []struct {
		name    string
		client  Version
		in      []byte
		types   []uint8
		failed  bool
		reason  string
		wantErr error
	}{
		{"3.8 none and vnc", Version{3, 8}, []byte{2, 1, 2}, []uint8{1, 2}, false, "", nil},
		{"3.8 vnc only", Version{3, 8}, []byte{1, 2}, []uint8{2}, false, "", nil},
		{"3.8 failure", Version{3, 8}, append([]byte{0, 0, 0, 0, 4}, "busy"...), nil, true, "busy", nil},
		{"3.3 none", Version{3, 3}, []byte{0, 0, 0, 1}, []uint8{1}, false, "", nil},
		{"3.3 failure", Version{3, 3}, append([]byte{0, 0, 0, 0, 0, 0, 0, 2}, "no"...), nil, true, "no", nil},
		{"3.3 out of range", Version{3, 3}, []byte{0, 0, 1, 0}, nil, false, "", ErrBadType},
		{"empty", Version{3, 8}, nil, nil, false, "", ErrTruncated},
		{"short list", Version{3, 8}, []byte{3, 1}, nil, false, "", ErrTruncated},
		{"short reason", Version{3, 8}, append([]byte{0, 0, 0, 0, 9}, "ab"...), nil, true, "ab", ErrTruncated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ReadSecurity(bytes.NewReader(tc.in), tc.client)
			if !errors.Is(err, tc.wantErr) || !bytes.Equal(s.Types, tc.types) || s.Failed != tc.failed || s.Reason != tc.reason {
				t.Fatalf("got %+v %v", s, err)
			}
		})
	}
}

func TestReadSecurityCapsReason(t *testing.T) {
	in := append([]byte{0, 0xFF, 0xFF, 0xFF, 0xFF}, bytes.Repeat([]byte("x"), MaxReasonLen+10)...)
	s, err := ReadSecurity(bytes.NewReader(in), Version{3, 8})
	if err != nil || len(s.Reason) != MaxReasonLen {
		t.Fatalf("len %d %v", len(s.Reason), err)
	}
}

func TestNoAuthAndNames(t *testing.T) {
	if (Security{Types: []uint8{2, 16}}).NoAuth() || !(Security{Types: []uint8{2, 1}}).NoAuth() {
		t.Fatal("NoAuth must follow type 1 only")
	}
	if TypeName(1) != "None" || TypeName(2) != "VNC Authentication" || TypeName(250) != "unassigned" {
		t.Fatalf("%q %q %q", TypeName(1), TypeName(2), TypeName(250))
	}
}

func FuzzParseRFBVersion(f *testing.F) {
	f.Add(rfc38)
	f.Add([]byte("RFB 003.889\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := ParseVersion(b)
		if err == nil && !bytes.Equal(v.Bytes(), b) {
			t.Fatalf("round trip %q -> %q", b, v.Bytes())
		}
	})
}

func FuzzReadRFBSecurity(f *testing.F) {
	f.Add([]byte{2, 1, 2}, true)
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 1, 'x'}, false)
	f.Fuzz(func(t *testing.T, b []byte, list bool) {
		client := Version{3, 3}
		if list {
			client = Version{3, 8}
		}
		s, err := ReadSecurity(bytes.NewReader(b), client)
		if len(s.Reason) > MaxReasonLen || (err == nil && !s.Failed && len(s.Types) == 0) {
			t.Fatalf("%+v %v", s, err)
		}
	})
}
