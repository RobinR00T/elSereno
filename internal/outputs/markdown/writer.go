package markdown

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Row is one target and protocol in the report.
type Row struct {
	Protocol  string
	Severity  string
	Score     int
	Address   string
	Port      int
	Status    string
	FirstSeen time.Time
	LastSeen  time.Time
	// Sources are the independent evidence sources behind the row
	// (scan, rescan, review, measurement); Observations the scan
	// findings recorded; SHA256 the hex observation hash of the newest
	// finding; Gaps what was not checked. With no Sources and no Gaps
	// the evidence sections are left out.
	Sources      []string
	Observations int
	SHA256       string
	Gaps         []string
}

// severities is the order rows and the summary use (the same order as
// core.Severity, highest first).
var severities = []string{"critical", "high", "medium", "low", "info"}

// statuses is the order of the summary columns.
var statuses = []string{"open", "fixed", "accepted", "false_positive"}

// Write emits the report. title heads it; generated is the time printed
// under the title (UTC).
func Write(w io.Writer, title string, generated time.Time, rows []Row) error {
	// A strings.Builder never fails a write; the one error is the final copy to w.
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "# %s\n\nGenerated %s UTC by ElSereno. %d target/protocol pairs.\n\n",
		cell(title), generated.UTC().Format("2006-01-02 15:04"), len(rows))

	count := map[string]map[string]int{}
	for _, r := range rows {
		if count[r.Severity] == nil {
			count[r.Severity] = map[string]int{}
		}
		count[r.Severity][r.Status]++
	}
	b.WriteString("## Summary\n\n| Severity | Open | Fixed | Accepted | False positive |\n|---|---:|---:|---:|---:|\n")
	for _, sev := range severities {
		b.WriteString("| " + sev + " |")
		for _, st := range statuses {
			_, _ = fmt.Fprintf(&b, " %d |", count[sev][st])
		}
		b.WriteString("\n")
	}

	b.WriteString("\n## Findings\n\n")
	if len(rows) == 0 {
		b.WriteString("No findings.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	b.WriteString("| Severity | Score | Protocol | Endpoint | Status | First seen | Last seen |\n|---|---:|---|---|---|---|---|\n")
	for _, r := range rows {
		_, _ = fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %s |\n",
			cell(r.Severity), r.Score, cell(r.Protocol), cell(endpoint(r.Address, r.Port)),
			cell(r.Status), day(r.FirstSeen), day(r.LastSeen))
	}
	writeEvidence(&b, rows)
	_, err := io.WriteString(w, b.String())
	return err
}

// writeEvidence adds the "Evidence coverage" and "Data gaps" sections:
// per row, how many independent sources corroborate it and which hash
// identifies the observation, then what nobody checked, counted.
func writeEvidence(b *strings.Builder, rows []Row) {
	has := false
	for _, r := range rows {
		if len(r.Sources) > 0 || len(r.Gaps) > 0 {
			has = true
			break
		}
	}
	if !has {
		return
	}
	corroborated := 0
	for _, r := range rows {
		if len(r.Sources) >= 2 {
			corroborated++
		}
	}
	_, _ = fmt.Fprintf(b, "\n## Evidence coverage\n\n%d of %d rows rest on two or more independent sources. "+
		"Sources: scan (the finding), rescan (seen again by a later scan), review (a person decided), "+
		"measurement (a person measured exploitability). The SHA-256 identifies the observation the plugin "+
		"recorded, hashed with the target.\n\n", corroborated, len(rows))
	b.WriteString("| Endpoint | Protocol | Sources | Count | Observations | Observation SHA-256 |\n|---|---|---|---:|---:|---|\n")
	for _, r := range rows {
		_, _ = fmt.Fprintf(b, "| %s | %s | %s | %d | %d | %s |\n",
			cell(endpoint(r.Address, r.Port)), cell(r.Protocol), cell(strings.Join(r.Sources, ", ")),
			len(r.Sources), r.Observations, cell(r.SHA256))
	}
	gaps := map[string]int{}
	var order []string
	for _, r := range rows {
		for _, g := range r.Gaps {
			if gaps[g] == 0 {
				order = append(order, g)
			}
			gaps[g]++
		}
	}
	b.WriteString("\n## Data gaps\n\n")
	if len(order) == 0 {
		b.WriteString("None recorded for these rows.\n")
	}
	for _, g := range order {
		_, _ = fmt.Fprintf(b, "- %s: %d of %d rows\n", cell(g), gaps[g], len(rows))
	}
	b.WriteString("- Raw payloads are not kept with findings: the hash names the observation, not a stored copy of what was seen.\n")
}

func endpoint(addr string, port int) string {
	if strings.Contains(addr, ":") { // IPv6
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

func day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// cell escapes what would break a Markdown table row or start markup.
func cell(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "|", "\\|", "\r", " ", "\n", " ", "`", "\\`", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
