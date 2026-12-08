package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func TestVNCProbeRequiresTarget(t *testing.T) {
	t.Parallel()
	cmd := newVNCProbeCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error when --target is missing")
	}
}

func TestVNCProbeJSON(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("RFB 003.008\n"))
		_, _ = io.ReadFull(c, make([]byte, 12))
		_, _ = c.Write([]byte{0, 0, 0, 0, 6, 'b', 'u', 's', 'y', '\n', 'x'})
	}()
	var out bytes.Buffer
	cmd := newVNCProbeCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--target", ln.Addr().String(), "--json", "--timeout", "3s"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if m["is_rfb"] != true || m["server_version"] != "3.8" || m["refused"] != true || m["reason"] != `busy\nx` {
		t.Fatalf("unexpected JSON: %s", out.String())
	}
}
