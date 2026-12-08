# VNC / RFB (TCP 5900)

VNC servers speak RFB (RFC 6143). Before any credential, an RFB server
says which **security types** it accepts. Type 1, **None**, means that
anybody who reaches the port gets the desktop with no password: on an
HMI or an engineering workstation, that is control of the process view.
elSereno's `vnc` plugin and the `vnc probe` verb read that list and stop.

## What it sends

1. Reads the server's 12-byte ProtocolVersion (`RFB 003.008\n`). A banner
   that is not RFB ends the probe: nothing is sent.
2. Writes the version a viewer would send, never higher than the
   server's: 3.3, 3.7 or 3.8; Apple's 3.889 is echoed; a 4.x server gets
   3.8.
3. Reads the security types (3.7 and 3.8: a count and a list; 3.3: one
   U32 chosen by the server). A count of 0 is a refusal with a reason
   string, read up to 512 bytes and printed escaped.
4. Closes.

It never chooses a security type, never answers a VNC Authentication
challenge and never sends a password, so no session opens. The server may
still log a connection. The tests check that the only bytes the client
writes are the 12-byte version.

## Status: spec-grounded, not capture-validated

Built from RFC 6143 §7.1.1-§7.1.2 and §7.2, the IANA "Remote Framebuffer
Security Types" registry and nmap's `vnc.lua` (version 3.3 framing, Apple
3.889 and the Apple type labels). It has not been checked against a
captured session from a real server. The plugin is **opt-in**
(`DefaultPort 0`) and its description says so.

## Run it

```bash
elsereno vnc probe --target hmi.example:5900
elsereno vnc probe --target hmi.example:5900 --json
elsereno fingerprint probe --plugin vnc --target hmi.example:5900
```

Output against a loopback test server that offers None, Tight and VNC
Authentication:

```text
RFB server:               true
Server version:           3.8
Version sent:             3.8
Security types offered:
    1  None
   16  Tight
    2  VNC Authentication
[!] EXPOSURE: the server offers security type None. Anyone who reaches this port gets the desktop without a password.
```

`--json` against a server that offers only VNC Authentication:

```json
{
  "is_rfb": true,
  "server_version": "3.8",
  "client_version": "3.8",
  "security_types": [
    {
      "id": 2,
      "name": "VNC Authentication"
    }
  ],
  "no_auth": false
}
```

## Scoring

| Server says | capability | auth_state | Example score |
|---|---|---|---|
| None offered | 90 | 100 | 75 (high) on the loopback server above |
| VNC Authentication only (DES challenge, 8-character password) | 70 | 75 | |
| Another type (TLS, VeNCrypt, RealVNC, Apple, ...) | 60 | 55 | |
| Refused before authentication | 50 | 50 | |
| Answers, but not RFB | 20 | 50 | 36 (low) against an HTTP reply on loopback |
| Accepts, then silent or cut before RFB | 30 | 50 | 38 (low) against a silent listener on loopback |
| Nothing listens (refused or failed dial) | no finding | | an error, as in the other plugins |

For an unconfirmed service (the last two scored rows) `protocol_risk`
and `impact_class` drop from 70/75 to 20/20: the remote-desktop risk is
only claimed once RFB is seen. Until 08-12-2026 a refused dial produced
a medium finding (56): a false positive on every closed port.

A wrapped type (Tight, VeNCrypt) can still end in "no authentication" one
level down; that sub-negotiation is not run and not claimed.

## Proxy

Fail-closed: no VNC proxy is offered.

## Standards

NIST SP 800-82r4 Table 16 (substandard authentication; plaintext
protocols), MITRE ATT&CK for ICS T0886 Remote Services, ISA/IEC 62443-3-3
SR 2.1, SR 4.1 and SR 1.13, NIST CSF 2.0 PR.AA-03, PR.DS-02 and PR.IR-01,
and DOE CIE principles 7 and 5. `elsereno standards --protocol vnc`.
