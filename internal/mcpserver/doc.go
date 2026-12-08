// Package mcpserver exposes ElSereno findings to an AI assistant over
// the Model Context Protocol (`elsereno mcp serve`, stdio).
//
// Every tool reads; the one exception, propose_finding_status, writes a
// proposal that a person accepts or rejects in the dashboard (see
// internal/review). No tool opens a connection to a device, runs a scan
// or reaches the offensive build: the assistant sees what ElSereno
// already recorded, nothing more.
//
// Text that the server did not write itself (a vantage label from an
// input file, a reason another assistant wrote) travels wrapped by
// internal/untrusted under the "untrusted" key, and the server
// instructions tell the assistant to treat it as data. Records from an
// NDJSON file are validated field by field; a record that does not fit
// the ndjson:v1 contract is skipped and counted, not passed through.
package mcpserver
