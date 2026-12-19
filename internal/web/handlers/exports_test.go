package handlers_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"local/elsereno/internal/review"
	"local/elsereno/internal/web/handlers"
)

func TestExportFindings(t *testing.T) {
	h, s := reviewAPI(t)

	rec := do(t, h, http.MethodGet, "/api/v1/findings/export?format=sarif", "", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/sarif+json" ||
		!strings.HasPrefix(rec.Header().Get("Content-Disposition"), `attachment; filename="elsereno-exposure-`) {
		t.Fatalf("sarif: %d %v", rec.Code, rec.Header())
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || log.Runs[0].Tool.Driver.Version != "dev" || len(log.Runs[0].Results) != 1 ||
		log.Runs[0].Results[0].RuleID != "elsereno/vnc" || log.Runs[0].Results[0].Properties["review_status"] != "open" {
		t.Fatalf("sarif body: %s", rec.Body)
	}
	// One scan, no decision, no measurement: one source and its gaps.
	props := log.Runs[0].Results[0].Properties
	if props["evidence_source_count"] != float64(1) || props["observations"] != float64(1) {
		t.Fatalf("sarif evidence props: %v", props)
	}
	if gaps, _ := props["data_gaps"].([]any); len(gaps) < 3 {
		t.Fatalf("sarif data_gaps: %v", props["data_gaps"])
	}

	// Fixed by a person: gone from the default (open) export, present with status=all.
	if _, err := review.Decide(context.Background(), s, reviewFinding, review.StatusFixed, "", "ana", nil); err != nil {
		t.Fatal(err)
	}
	rec = do(t, h, http.MethodGet, "/api/v1/findings/export?format=markdown", "", "")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/markdown") ||
		!strings.Contains(rec.Body.String(), "No findings.") {
		t.Fatalf("markdown open: %d %s", rec.Code, rec.Body)
	}
	rec = do(t, h, http.MethodGet, "/api/v1/findings/export?format=markdown&status=all", "", "")
	if !strings.Contains(rec.Body.String(), "| high | 75 | vnc | 192.0.2.10:5900 | fixed |") {
		t.Fatalf("markdown all: %s", rec.Body)
	}
	// The decision is a second, independent source; measuring is still a gap.
	for _, want := range []string{"## Evidence coverage", "1 of 1 rows rest on two or more independent sources",
		"| 192.0.2.10:5900 | vnc | scan, review | 2 | 1 |", "## Data gaps",
		"- exploitability not measured: 1 of 1 rows", "- single observation: 1 of 1 rows"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("markdown all: missing %q in\n%s", want, rec.Body)
		}
	}

	for _, bad := range []string{"format=pdf", "format=sarif&status=closed"} {
		if rec := do(t, h, http.MethodGet, "/api/v1/findings/export?"+bad, "", ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, rec.Code)
		}
	}
}

func TestTrendEndpoint(t *testing.T) {
	h, _ := reviewAPI(t)
	rec := do(t, h, http.MethodGet, "/api/v1/trend?days=7", "", "")
	var body struct {
		Data review.Trend `json:"data"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil ||
		body.Data.Days != 7 || len(body.Data.Series) != 7 || body.Data.Open != 1 {
		t.Fatalf("trend: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, h, http.MethodGet, "/api/v1/trend?days=0", "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("days=0: %d", rec.Code)
	}
}

func TestExportAndTrendWithoutStore(t *testing.T) {
	h := handlers.APIV1(handlers.APIV1Deps{})
	for _, p := range []string{"/api/v1/findings/export?format=sarif", "/api/v1/trend"} {
		if rec := do(t, h, http.MethodGet, p, "", ""); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without a store: %d, want 503", p, rec.Code)
		}
	}
}
