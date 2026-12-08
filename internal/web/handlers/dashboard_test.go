package handlers_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"local/elsereno/internal/web/handlers"
)

// TestDashboard_ContainsScanPanel pins the v1.62 scan-jobs
// panel into the rendered HTML. Catches an accidental template
// regression that strips the new section.
func TestDashboard_ContainsScanPanel(t *testing.T) {
	h := handlers.Dashboard()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	for _, marker := range []string{
		`id="scans-panel"`,
		`id="scan-submit-form"`,
		`id="scan-input"`,
		`id="scan-plugin"`,
		`id="scans-table"`,
		`id="scans-body"`,
		`/api/v1/scans`,
		`function renderScans`,
		`function submitScan`,
		`function cancelScan`,
		// v1.68: plugin autocomplete via <datalist>.
		`id="scan-plugin-options"`,
		`list="scan-plugin-options"`,
		`function loadPluginDatalist`,
		`/api/v1/plugins`,
		// v1.69: bulk submit panel + handler.
		`id="scan-bulk-panel"`,
		`id="scan-bulk-inputs"`,
		`id="scan-bulk-toggle"`,
		`function bulkSubmitScan`,
		`function toggleBulkPanel`,
		`/api/v1/scans/bulk`,
		// v1.72: scheduled-scans panel + helpers.
		`id="schedules-panel"`,
		`id="schedule-submit-form"`,
		`id="schedule-name"`,
		`id="schedule-interval"`,
		`id="schedules-table"`,
		`id="schedules-body"`,
		`function renderSchedules`,
		`function submitSchedule`,
		`function toggleSchedule`,
		`function deleteSchedule`,
		`/api/v1/schedules`,
		// v1.73: cron cadence mode toggle.
		`id="schedule-cadence-mode"`,
		`id="schedule-cron"`,
		`function onScheduleCadenceModeChange`,
		`cron_expr`,
		// v1.74: schedule edit-mode buttons + helpers.
		`id="schedule-submit-button"`,
		`id="schedule-cancel-button"`,
		`function beginEditSchedule`,
		`function cancelEditSchedule`,
		// v1.75: timezone field for cron schedules.
		`id="schedule-timezone"`,
		`id="schedule-timezone-label"`,
		`timezone`,
		// v1.77: next-fire preview button + panel + column.
		`id="schedule-preview-button"`,
		`id="schedule-next-fire-preview"`,
		`function previewNextFire`,
		`/api/v1/schedules/preview`,
		`<th>Next fire</th>`,
		// v1.78: optimistic-locking on edit (If-Match).
		`editingScheduleUpdatedAt`,
		`If-Match`,
		// v1.79: multi-fire preview.
		`next_fires`,
		`next-fires-list`,
		`/api/v1/schedules/preview?count=`,
		// v1.80: live preview on field change with debounce.
		`previewDebounceTimer`,
		`function schedulePreviewRefresh`,
		`schedule-cadence-mode`,
		// v1.81: 412 merge-view UI.
		`id="schedule-merge-view"`,
		`id="schedule-merge-diff"`,
		`id="schedule-accept-server-button"`,
		`id="schedule-force-overwrite-button"`,
		`function enterMergeView`,
		`function computeScheduleDiff`,
		`function acceptServerSchedule`,
		`function forceOverwriteSchedule`,
		// v1.82: AbortController-based cancellation.
		`previewAbortController`,
		`AbortController`,
		`AbortError`,
		// v1.83: per-field cherry-pick in merge view.
		`id="schedule-apply-selected-button"`,
		`function applySelectedMerge`,
		`function applyServerField`,
		`merge-row-`,
		// v1.85: audit history view.
		`id="schedule-audit-view"`,
		`id="schedule-audit-table"`,
		`id="schedule-audit-body"`,
		`id="schedule-audit-close-button"`,
		`function openAuditView`,
		`function closeAuditView`,
		`function computeAuditEventDiff`,
		`>History</button>`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("dashboard HTML missing marker %q", marker)
		}
	}
}

// TestDashboard_HasCSPNonce_OnScanScript: the dashboard renders
// inline scripts with a per-request CSP nonce. The new
// submitScan/cancelScan/renderScans live inside the same
// <script nonce="..."> block as the rest of the JS, so they
// inherit the nonce. We just verify the script tag is still
// nonce-bearing after the v1.62 expansion.
func TestDashboard_HasCSPNonce_OnScanScript(t *testing.T) {
	h := handlers.Dashboard()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	body := rr.Body.String()
	// At least one <script nonce="..."> should be present and
	// must contain the new functions.
	scriptIdx := strings.Index(body, `<script nonce="`)
	if scriptIdx < 0 {
		t.Fatal("dashboard missing nonce-bearing <script> tag")
	}
	tail := body[scriptIdx:]
	if !strings.Contains(tail, "function renderScans") {
		t.Error("renderScans not inside the nonce-bearing script block")
	}
}

// TestDashboard_NoInlineHandlersOrStyles pins the CSP bridge. serve
// sends script-src/style-src with a nonce and no 'unsafe-inline', so a
// browser drops on*="…" handlers and style="…" attributes: until
// 08-12-2026 every button wired that way (theme, bulk, schedules,
// Cancel) did nothing. Markup must use data-on<event> and data-style,
// and every function a data-on attribute names must be reachable as
// window.<name> (refreshAudit and runDiff were not).
func TestDashboard_NoInlineHandlersOrStyles(t *testing.T) {
	h := handlers.Dashboard()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	body := rr.Body.String()
	if m := regexp.MustCompile(`\s(on(click|submit|change|contextmenu|input|load|error)|style)="`).FindString(body); m != "" {
		t.Fatalf("inline %q survives; the CSP blocks it (use data-on… / data-style)", m)
	}
	names := map[string]bool{}
	for _, m := range regexp.MustCompile(`data-on(?:click|submit|change|contextmenu)="(?:return )?([A-Za-z_$][\w$]*)\(`).FindAllStringSubmatch(body, -1) {
		names[m[1]] = true
	}
	if len(names) < 30 {
		t.Fatalf("found %d data-on handlers, want the dashboard's ~37", len(names))
	}
	for n := range names {
		// Either assigned to window or declared at the top level of a
		// script (not inside an IIFE).
		if !strings.Contains(body, "window."+n+" = ") &&
			!regexp.MustCompile(`(?m)^function `+regexp.QuoteMeta(n)+`\(`).MatchString(body) {
			t.Errorf("data-on handler %s is not reachable as window.%s", n, n)
		}
	}
}
