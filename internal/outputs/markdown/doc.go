// Package markdown writes an exposure report as Markdown: a summary of
// open, fixed, accepted and false-positive findings by severity, then
// one table row per target and protocol, highest score first. It is the
// dashboard's "Export Markdown" and is meant to be pasted into a ticket,
// a wiki page or an e-mail.
//
// Every cell is written by ElSereno (protocol name, address, port,
// severity, score, review status, timestamps); no text a device sent is
// included. Cells are still escaped for the Markdown table syntax.
package markdown
