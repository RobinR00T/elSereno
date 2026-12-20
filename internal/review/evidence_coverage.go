package review

import "encoding/hex"

// Evidence source kinds, in report order. They are independent in the
// sense that each comes from a different actor or act: the scanner
// observing the device, a person deciding on it, and a person measuring
// whether it can be exploited.
const (
	SourceScan        = "scan"
	SourceRescan      = "rescan"
	SourceReview      = "review"
	SourceMeasurement = "measurement"
)

// Data gap kinds, in report order.
const (
	GapSingleObservation = "single observation"
	GapNoReview          = "no human review"
	GapNotMeasured       = "exploitability not measured"
	GapNoHash            = "no SHA-256 observation hash"
)

// Sources lists the independent evidence sources behind an exposure:
// the scan that found it, a later scan that saw it again, a review
// decision and an exploitability measurement. Its length is the
// corroboration count.
func (e Exposure) Sources() []string {
	var s []string
	if e.Observations > 0 {
		s = append(s, SourceScan)
	}
	if e.Observations > 1 {
		s = append(s, SourceRescan)
	}
	if e.DecidedAt != nil {
		s = append(s, SourceReview)
	}
	if e.Evidence != nil {
		s = append(s, SourceMeasurement)
	}
	return s
}

// Gaps lists what is missing to corroborate an exposure: what a reader
// should not assume was checked.
func (e Exposure) Gaps() []string {
	var g []string
	if e.Observations < 2 {
		g = append(g, GapSingleObservation)
	}
	if e.DecidedAt == nil {
		g = append(g, GapNoReview)
	}
	if e.Evidence == nil {
		g = append(g, GapNotMeasured)
	}
	if e.FindingSHA256 == "" {
		g = append(g, GapNoHash)
	}
	return g
}

// hashHex renders a stored SHA-256 hash, or "" when it is not one.
func hashHex(b []byte) string {
	if len(b) != 32 {
		return ""
	}
	return hex.EncodeToString(b)
}
