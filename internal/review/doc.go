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
// An acceptance can state its basis and carry an exploitability
// measurement (exploitability.go, migration 00024): "hard to exploit" is
// either measured or marked as assumed. priority.go ranks what is open
// by reliability x exposed x importance, lists what was parked on
// unmeasured difficulty and groups the exposures that share an address.
// The package records and ranks; nothing in it attempts exploitation.
//
// Text written by the assistant (a proposal's reason) may carry words a
// scanned device planted for it, so readers render it through
// internal/untrusted, never as instructions.
package review
