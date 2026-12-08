package vnc

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"local/elsereno/internal/core"
)

// fakeRFB serves one connection: it sends banner, reads what the client
// sends (up to 64 bytes, for at most 300 ms after reply), sends reply and
// reports every byte the client wrote on got.
func fakeRFB(t *testing.T, banner string, reply []byte) (core.Port, <-chan []byte) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte(banner))
		var seen []byte
		if len(banner) == 12 {
			buf := make([]byte, 12)
			n, _ := io.ReadFull(c, buf)
			seen = append(seen, buf[:n]...)
		}
		_, _ = c.Write(reply)
		// Anything after the version would be a choice or a credential.
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		rest, _ := io.ReadAll(io.LimitReader(c, 64))
		got <- append(seen, rest...)
	}()
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener addr is not TCP: %T", ln.Addr())
	}
	return core.Port(tcp.Port), got // #nosec G115 -- loopback test port
}

func TestCheckSendsOnlyTheVersion(t *testing.T) {
	cases := []struct {
		name, banner, sent string
		reply              []byte
		types              []uint8
		noAuth, refused    bool
	}{
		{"3.8 none", "RFB 003.008\n", "RFB 003.008\n", []byte{2, 1, 2}, []uint8{1, 2}, true, false},
		{"3.8 vnc auth", "RFB 003.008\n", "RFB 003.008\n", []byte{1, 2}, []uint8{2}, false, false},
		{"3.3", "RFB 003.003\n", "RFB 003.003\n", []byte{0, 0, 0, 2}, []uint8{2}, false, false},
		{"apple 3.889", "RFB 003.889\n", "RFB 003.889\n", []byte{2, 30, 2}, []uint8{30, 2}, false, false},
		{"4.001 future", "RFB 004.001\n", "RFB 003.008\n", []byte{1, 1}, []uint8{1}, true, false},
		{"refused", "RFB 003.008\n", "RFB 003.008\n", append([]byte{0, 0, 0, 0, 4}, "busy"...), nil, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port, got := fakeRFB(t, tc.banner, tc.reply)
			p := &Plugin{IOTimeout: 2 * time.Second}
			r, err := p.Check(context.Background(), core.Target{Address: netip.MustParseAddr("127.0.0.1"), Port: port})
			if err != nil || !r.IsRFB || r.NoAuth != tc.noAuth || r.Refused != tc.refused {
				t.Fatalf("%+v %v", r, err)
			}
			if len(r.SecurityTypes) != len(tc.types) {
				t.Fatalf("types %+v, want %v", r.SecurityTypes, tc.types)
			}
			for i, st := range r.SecurityTypes {
				if st.ID != tc.types[i] {
					t.Fatalf("types %+v, want %v", r.SecurityTypes, tc.types)
				}
			}
			if wire := <-got; !bytes.Equal(wire, []byte(tc.sent)) {
				t.Fatalf("client wrote %q, want exactly %q", wire, tc.sent)
			}
		})
	}
}

func TestCheckNonRFBSendsNothing(t *testing.T) {
	port, got := fakeRFB(t, "SSH-2.0-OpenSSH_9\r\n", nil)
	p := &Plugin{IOTimeout: 2 * time.Second}
	r, err := p.Check(context.Background(), core.Target{Address: netip.MustParseAddr("127.0.0.1"), Port: port})
	if err != nil || r.IsRFB {
		t.Fatalf("%+v %v", r, err)
	}
	if wire := <-got; len(wire) != 0 {
		t.Fatalf("client wrote %q to a non-RFB server", wire)
	}
}

func TestProbeScores(t *testing.T) {
	addr := netip.MustParseAddr("127.0.0.1")
	p := &Plugin{IOTimeout: 2 * time.Second}
	probe := func(banner string, reply []byte) *core.Finding {
		port, got := fakeRFB(t, banner, reply)
		f, err := p.Probe(context.Background(), core.Target{Address: addr, Port: port})
		<-got
		if err != nil || f == nil {
			t.Fatalf("%v %v", f, err)
		}
		return f
	}
	none := probe("RFB 003.008\n", []byte{1, 1})
	vncAuth := probe("RFB 003.008\n", []byte{1, 2})
	other := probe("RFB 003.008\n", []byte{1, 19})
	junk := probe("HTTP/1.1 400\r\n", nil)
	if none.Factors["auth_state"] != 100 || none.Score <= vncAuth.Score || vncAuth.Score <= other.Score || other.Score <= junk.Score {
		t.Fatalf("scores none=%d vnc=%d other=%d junk=%d", none.Score, vncAuth.Score, other.Score, junk.Score)
	}
	if !Default().Metadata().OptIn || Default().Metadata().DefaultPort != 0 ||
		Default().ProxyHandler().Handle(context.Background(), nil, nil) == nil ||
		Default().REPL(context.Background(), nil) == nil {
		t.Fatal("must be opt-in, have no REPL and fail closed")
	}
}

func TestProbeClosedPortIsNotAFinding(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %T", ln.Addr())
	}
	port := core.Port(addr.Port) // #nosec G115 -- loopback test port
	_ = ln.Close()
	f, err := (&Plugin{IOTimeout: time.Second}).Probe(context.Background(), core.Target{Address: netip.MustParseAddr("127.0.0.1"), Port: port})
	if err == nil || f != nil {
		t.Fatalf("closed port gave finding %+v, err %v", f, err)
	}
}

func TestNonRFBIsLow(t *testing.T) {
	port, got := fakeRFB(t, "HTTP/1.1 400\r\n", nil)
	f, err := (&Plugin{IOTimeout: 2 * time.Second}).Probe(context.Background(), core.Target{Address: netip.MustParseAddr("127.0.0.1"), Port: port})
	<-got
	if err != nil || f.Severity != core.SeverityLow && f.Severity != core.SeverityInfo {
		t.Fatalf("non-RFB: %+v %v", f, err)
	}
}
