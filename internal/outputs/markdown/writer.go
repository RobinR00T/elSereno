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
	_, err := io.WriteString(w, b.String())
	return err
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
