// Package wire parses the unauthenticated opening of an RFB (VNC)
// session: the 12-byte ProtocolVersion each side sends and the list of
// security types the server offers before any credential is exchanged.
//
// Sources: RFC 6143 §7.1.1 (ProtocolVersion, "RFB xxx.yyy\n"), §7.1.2
// (U8 number-of-security-types, U8 array; 0 types means failure, then
// U32 reason-length and reason-string) and §7.2 (0 Invalid, 1 None,
// 2 VNC Authentication); the IANA "Remote Framebuffer Security Types"
// registry for the other numbers; and nmap nselib/vnc.lua for the
// version 3.3 form (one U32 security type chosen by the server, 0 =
// failure followed by a reason) and for Apple's "RFB 003.889".
// Spec- and reference-grounded, not validated against a capture.
//
// Nothing here chooses a security type or builds a credential: the
// package stops at the list the server offers.
package wire
