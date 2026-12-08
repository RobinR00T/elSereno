// Package vnc implements the ElSereno plugin "vnc": it reads whether an
// RFB (VNC) server lets a client in without a password, the gap behind
// an engineering workstation or HMI reachable over VNC with no or weak
// authentication.
//
// The probe reads the server's ProtocolVersion, answers with the
// version a viewer would send (never higher than the server's), reads
// the list of security types the server offers and closes. It never
// chooses a security type, never answers a challenge and never sends a
// credential, so it opens no session. Some servers still log the
// connection.
//
// OPT-IN (DefaultPort 0): run it with --plugin vnc --target host:5900,
// or `elsereno vnc probe --target host:5900` for the full readout.
// Spec- and reference-grounded (RFC 6143, IANA registry, nmap
// vnc.lua), not validated against a capture: see the wire package.
package vnc
