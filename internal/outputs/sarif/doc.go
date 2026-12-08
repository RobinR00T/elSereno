// Package sarif exports ElSereno findings as one SARIF 2.1.0 log
// (OASIS Static Analysis Results Interchange Format), so a scan can be
// read by tools that already consume SARIF: CI gates, code-scanning
// dashboards, ticket bridges.
//
// One rule per protocol ("elsereno/<protocol>"), one result per
// finding. The level follows the severity (critical and high: error;
// medium: warning; low and info: note) and
// properties["security-severity"] is the score divided by ten, the
// 0.0-10.0 scale code-scanning tools sort by. The location is the
// probed endpoint as a URI, tcp://<address>:<port>, because a network
// finding has no source file.
//
// Nothing the target controls is written: a core.Finding carries the
// protocol, severity, score and factors, and the address and port come
// from the operator's target list.
//
// The log is buffered in memory and written on Close, like the STIX
// bundle: a SARIF log is one JSON document, not a stream. Not
// validated against a code-scanning upload service; the shape follows
// the SARIF 2.1.0 schema.
package sarif
