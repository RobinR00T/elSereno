package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/spf13/cobra"

	"local/elsereno/internal/protocols/vnc"
	"local/elsereno/internal/telemetry"
)

// newVNCCmd is the verb tree for the read-only VNC (RFB) check.
//
//	elsereno vnc probe --target hmi:5900
func newVNCCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vnc",
		Short: "VNC (RFB) read-only check: does the server ask for a password",
	}
	cmd.AddCommand(newVNCProbeCmd())
	return cmd
}

func newVNCProbeCmd() *cobra.Command {
	var v targetVerb
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Read the security types a VNC server offers, before any credential (read-only)",
		Long: `Reads which security types a VNC (RFB) server offers and flags the
one that lets anybody in: type 1, None. It drives the start of the RFB
handshake and stops before authentication:

  read the server ProtocolVersion -> send the viewer's version ->
  read the security types -> close

It never chooses a security type, never answers a challenge and never
sends a password, so it opens no session (the server may still log the
connection). "VNC Authentication" (type 2) only is reported as such: it
is a password, but a weak scheme (DES challenge, 8-character password).

Spec- and reference-grounded (RFC 6143, IANA registry, nmap vnc.lua),
not validated against a captured session.

Examples:

  elsereno vnc probe --target hmi.example:5900
  elsereno vnc probe --target 10.0.0.7:5901 --json`,
		RunE: v.runE(vnc.Name, runVNCProbe),
	}
	v.register(cmd, "host:port of the VNC server (e.g. hmi:5900)", 10*time.Second, "overall probe timeout")
	return cmd
}

func runVNCProbe(cmd *cobra.Command, target string, timeout time.Duration, jsonOut bool) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
	defer cancel()

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return fmt.Errorf("dial %s: %w", target, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	res, err := vnc.Handshake(conn)
	res.Reason = telemetry.SafeField("reason", res.Reason)
	if err != nil && !res.IsRFB {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if eerr := enc.Encode(res); eerr != nil {
			return eerr
		}
		return err
	}
	printVNC(cmd, res)
	return err
}

func printVNC(cmd *cobra.Command, res vnc.Result) {
	cmd.Printf("RFB server:               %t\n", res.IsRFB)
	if !res.IsRFB {
		return
	}
	cmd.Printf("Server version:           %s\n", res.ServerVersion)
	cmd.Printf("Version sent:             %s\n", res.ClientVersion)
	if res.Refused {
		cmd.Printf("Refused before auth:      %s\n", res.Reason)
		return
	}
	cmd.Println("Security types offered:")
	for _, t := range res.SecurityTypes {
		cmd.Printf("  %3d  %s\n", t.ID, t.Name)
	}
	if res.NoAuth {
		cmd.Println("[!] EXPOSURE: the server offers security type None. " +
			"Anyone who reaches this port gets the desktop without a password.")
	}
}
