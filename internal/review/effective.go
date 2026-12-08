package review

import "time"

// Effective is the status a decision gives the newest finding of the same
// target and protocol, seen at latestSeen. A decision carries across
// rescans, except "fixed": if the device answered the same way after the
// decision, the finding is open again.
//
// The SQL in pgstore.go applies the same rule; keep them together.
func Effective(decision Event, latestSeen time.Time) Status {
	if decision.Status == StatusFixed && decision.CreatedAt.Before(latestSeen) {
		return StatusOpen
	}
	return decision.Status
}
