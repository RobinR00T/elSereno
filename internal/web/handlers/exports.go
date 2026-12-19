package handlers

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"local/elsereno/internal/core"
	"local/elsereno/internal/outputs/markdown"
	sarifout "local/elsereno/internal/outputs/sarif"
	"local/elsereno/internal/review"
)

// ExportFindings serves GET /api/v1/findings/export?format=sarif|markdown
// &status=open|all&limit=N: the newest finding of every target and
// protocol with its review status, as a SARIF 2.1.0 log or a Markdown
// report, sent as a download. status defaults to open (what is exposed
// now); limit is clamped to [1, 5000].
func ExportFindings(s review.Store, version string) http.Handler {
	if s == nil {
		return unavailableHandler("reviews backend unavailable")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		format := strings.ToLower(q.Get("format"))
		if format != "sarif" && format != "markdown" {
			http.Error(w, "format must be sarif or markdown", http.StatusBadRequest)
			return
		}
		onlyOpen := true
		switch q.Get("status") {
		case "", "open":
		case "all":
			onlyOpen = false
		default:
			http.Error(w, "status must be open or all", http.StatusBadRequest)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		rows, err := s.Exposures(r.Context(), onlyOpen, limit)
		if err != nil {
			http.Error(w, "export: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// Render into a buffer first: a failure halfway must be a 500,
		// not a truncated file with a 200.
		var buf bytes.Buffer
		ext, ctype := "sarif", "application/sarif+json"
		if format == "markdown" {
			ext, ctype = "md", "text/markdown; charset=utf-8"
			err = writeMarkdownExport(&buf, rows, onlyOpen)
		} else {
			err = writeSARIFExport(&buf, rows, version)
		}
		if err != nil {
			http.Error(w, "export: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="elsereno-exposure-%s.%s"`,
			time.Now().UTC().Format("20060102T150405Z"), ext))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(buf.Bytes())
	})
}

func writeSARIFExport(buf *bytes.Buffer, rows []review.Exposure, version string) error {
	if version == "" {
		version = "dev"
	}
	sw := sarifout.NewWriter(buf, version)
	for _, e := range rows {
		f := core.Finding{
			ID: core.UUID(e.FindingID), Protocol: e.Protocol, Severity: core.Severity(e.Severity),
			Score: e.Score, CreatedAt: e.CreatedAt, Factors: e.Factors,
		}
		extra := map[string]any{
			"review_status": string(e.Status),
			"first_seen":    e.FirstSeen.UTC().Format(time.RFC3339Nano),
		}
		if e.Basis != review.BasisUnstated {
			extra["review_basis"] = string(e.Basis)
		}
		if e.Evidence != nil {
			extra["exploitability_evidence"] = viewEvidence(e.Evidence)
		}
		extra["evidence_sources"] = e.Sources()
		extra["evidence_source_count"] = len(e.Sources())
		extra["observations"] = e.Observations
		extra["data_gaps"] = e.Gaps()
		if e.FindingSHA256 != "" {
			extra["observation_sha256"] = e.FindingSHA256
		}
		if err := sw.WriteFindingWith(f, e.Address, e.Port, extra); err != nil {
			return err
		}
	}
	return sw.Close()
}

func writeMarkdownExport(buf *bytes.Buffer, rows []review.Exposure, onlyOpen bool) error {
	title := "ElSereno exposure report (open findings)"
	if !onlyOpen {
		title = "ElSereno exposure report (all review states)"
	}
	md := make([]markdown.Row, len(rows))
	for i, e := range rows {
		md[i] = markdown.Row{Protocol: e.Protocol, Severity: e.Severity, Score: e.Score,
			Address: e.Address, Port: e.Port, Status: string(e.Status),
			FirstSeen: e.FirstSeen, LastSeen: e.CreatedAt,
			Sources: e.Sources(), Observations: e.Observations, SHA256: e.FindingSHA256, Gaps: e.Gaps()}
	}
	return markdown.Write(buf, title, time.Now(), md)
}

// TrendHandler serves GET /api/v1/trend?days=N (1-365, default 30):
// target/protocol pairs first seen per UTC day by severity, "fixed"
// decisions per day, mean time to remediate per severity over the
// window, and the open backlog now.
func TrendHandler(s review.Store) http.Handler {
	if s == nil {
		return unavailableHandler("reviews backend unavailable")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		days := 0
		if v := r.URL.Query().Get("days"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				http.Error(w, "days must be a positive integer", http.StatusBadRequest)
				return
			}
			days = n
		}
		tr, err := s.Trend(r.Context(), days)
		if err != nil {
			http.Error(w, "trend: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, envelope{Schema: "api:" + APIVersion, Data: tr})
	})
}
