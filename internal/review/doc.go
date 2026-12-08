// Package review keeps the review state of a finding: open, fixed,
// accepted or false_positive.
//
// The model is "the assistant proposes, a person decides". An AI
// assistant connected through `elsereno mcp serve` can only write a
// proposal (source mcp); a decision is written by a person in the
// dashboard (source web). Validate refuses an assistant decision, and
// migration 00023 refuses it again in the database. History is
// append-only; the current state is the newest decision, and a finding
// with no decision is open.
//
// Text written by the assistant (a proposal's reason) may carry words a
// scanned device planted for it, so readers render it through
// internal/untrusted, never as instructions.
package review
