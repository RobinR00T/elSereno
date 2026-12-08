package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"local/elsereno/internal/config"
	"local/elsereno/internal/core"
)

// sshListener answers every connection with an SSH banner, which the
// banner plugin scores.
func sshListener(t *testing.T) core.Target {
	t.Helper()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = c.Close()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %T", ln.Addr())
	}
	return target(t, addr.AddrPort().String())
}

func scanOnce(t *testing.T, opts scanOpts, tg core.Target) (*bytes.Buffer, error) {
	t.Helper()
	var out bytes.Buffer
	cfg := config.Config{}
	cfg.Scanner.MaxConcurrentTargets = 2
	cfg.Scanner.MaxConcurrentPerHost = 2
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := execScan(ctx, cfg, opts, []core.Target{tg}, &out)
	return &out, err
}

func TestScanFailOn(t *testing.T) {
	tg := sshListener(t)
	base := scanOpts{outputFormat: "sarif", noProgress: true, plugins: []string{"banner"}}

	opts := base
	opts.failOn = "info"
	out, err := scanOnce(t, opts, tg)
	var ce cliError
	if !errors.As(err, &ce) || ce.code != core.ExitFindingsAtThreshold {
		t.Fatalf("--fail-on info: err %v, want exit 3", err)
	}
	// The buffered SARIF log is still written, exactly once.
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	dec := json.NewDecoder(out)
	if err := dec.Decode(&log); err != nil {
		t.Fatalf("sarif: %v\n%s", err, out)
	}
	if dec.More() {
		t.Fatal("sarif log written twice")
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || log.Runs[0].Results[0].RuleID != "elsereno/banner" {
		t.Fatalf("log = %+v", log)
	}

	opts = base
	opts.failOn = "critical"
	if _, err := scanOnce(t, opts, tg); err != nil {
		t.Fatalf("--fail-on critical on a banner finding: %v", err)
	}

	opts = base
	opts.failOn = "severe"
	if _, err := scanOnce(t, opts, tg); !errors.As(err, &ce) || ce.code != core.ExitUsage {
		t.Fatalf("--fail-on severe: %v, want usage error", err)
	}
}
