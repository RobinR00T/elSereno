---
phase: F4
status: implemented
last-updated: 2026-12-06
token-budget: 700
protocol-name: vnc
default-port: none (opt-in; TCP 5900)
---

# VNC / RFB

## TL;DR
`vnc` is an opt-in, read-only check: it reads the RFB security types a
server offers before any credential and flags type 1 (None, no password).
Plugin `internal/protocols/vnc`, wire `internal/protocols/vnc/wire`,
verb `elsereno vnc probe`. Spec-grounded, not capture-validated.

## Spec references
- RFC 6143 §7.1.1 ProtocolVersion (12 bytes, server first, client never
  higher), §7.1.2 Security (U8 count + U8 list; count 0 = failure + U32
  reason length + reason), §7.2 type values (0 Invalid, 1 None, 2 VNC
  Authentication).
- IANA "Remote Framebuffer Security Types" registry (type names).
- nmap `vnc.lua`: version 3.3 sends one U32 type chosen by the server
  (0 = failure + reason); Apple 3.889; Apple labels for 30 and 35. RFC
  Appendix A (3.3) not read verbatim.

## Wire behaviour
Read 12 bytes; not `RFB ddd.ddd\n` -> stop, send nothing. Write
`ClientVersion(server)` (3.3/3.7/3.8; 3.889 echoed; 4.x -> 3.8; others
-> 3.3). Read the security message, reason capped at 512 bytes. Close.
Never choose a type, never answer the DES challenge, never send a
credential. Tests assert the client writes exactly the 12-byte version.

## Scoring
None: capability 90, auth_state 100 (75, high, on the loopback test).
VNC Auth only: 70/75. Other types: 60/55. Refused: 50/50. Not RFB:
20/50 (36, low); silent after accept: 30/50 (38, low); both with
protocol_risk and impact_class 20. Dial refused or failed: no finding
(error), fixed 08-12-2026 (was medium 56 on every closed port).

## Not done
- Tight / VeNCrypt sub-negotiation (a "none" one level down is not seen).
- Password testing: out of scope (new offensive capability, owner decision).
- Validation against a real capture (PITF-008).
