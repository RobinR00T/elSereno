package openapi

// reviewSpecPaths documents the review queue and posture: an assistant
// proposes a finding status through `elsereno mcp serve`; a person
// decides here.
func reviewSpecPaths() []Path {
	tag := []string{"reviews"}
	unavail := "Review store unavailable (serve without DATABASE_URL)."
	return append([]Path{
		{URL: "/api/v1/reviews/pending", Operations: map[string]Operation{"get": {
			Summary: "Proposals waiting for a person, highest score first.",
			Description: "Query param limit (1..200, default 50). Each item has " +
				"the proposal, the finding it is about and its current status. " +
				"Reason and actor are wrapped as untrusted data: " +
				"{\"untrusted\": \"...\", \"flags\": [...]}; flags include " +
				"instruction_like and role_markup. Viewer role.",
			Tags: tag,
			Responses: map[string]Response{
				"200": {Description: "Envelope with the pending proposals.", Ref: "Envelope"},
				"400": {Description: "limit is not a positive integer."},
				"503": {Description: unavail},
			},
		}}},
		{URL: "/api/v1/findings/{id}/reviews", Operations: map[string]Operation{"get": {
			Summary:     "Review history of one finding and its current status.",
			Description: "Events oldest first; current is the newest decision, or open. Viewer role.",
			Tags:        tag,
			Responses: map[string]Response{
				"200": {Description: "Envelope with current and events.", Ref: "Envelope"},
				"400": {Description: "id is not a UUID."},
				"503": {Description: unavail},
			},
		}}},
		{URL: "/api/v1/findings/{id}/review", Operations: map[string]Operation{"post": {
			Summary: "Decide a finding's status (operator).",
			Description: "Attributed to the OIDC identity, or X-Operator in dev " +
				"mode; refused without one. proposal_id answers an assistant's " +
				"proposal: a proposal can be answered once. Events are append-only.",
			Tags:        tag,
			RequestBody: &RequestBody{Ref: "DecideFindingRequest", Required: true},
			Responses: map[string]Response{
				"201": {Description: "Envelope with the decision event.", Ref: "Envelope"},
				"400": {Description: "Bad status, reason, id or unknown field."},
				"401": {Description: "No operator identity."},
				"404": {Description: "No such finding, or proposal not on this finding."},
				"409": {Description: "Proposal already decided."},
				"503": {Description: unavail},
			},
		}}},
		{URL: "/api/v1/posture", Operations: map[string]Operation{"get": {
			Summary: "Current exposure by severity and review status.",
			Description: "Newest finding per target and protocol, counted by " +
				"severity and current status (fixed reverts to open when the " +
				"finding is seen again after the decision), plus pending proposals. Viewer role.",
			Tags: tag,
			Responses: map[string]Response{
				"200": {Description: "Envelope with counts, open and pending.", Ref: "Envelope"},
				"503": {Description: unavail},
			},
		}}},
	}, reportSpecPaths(tag, unavail)...)
}

// reportSpecPaths documents the export and the trend, read from the
// same review store as the posture.
func reportSpecPaths(tag []string, unavail string) []Path {
	return []Path{
		{URL: "/api/v1/findings/export", Operations: map[string]Operation{"get": {
			Summary: "Download the exposure as SARIF 2.1.0 or Markdown.",
			Description: "Query params: format (sarif | markdown, required), " +
				"status (open, the default, or all) and limit (1..5000, default " +
				"5000). One entry per target and protocol: its newest finding " +
				"with the review status. SARIF results carry review_status and " +
				"first_seen in their properties. Sent as an attachment " +
				"(Content-Disposition). Viewer role.",
			Tags: tag,
			Responses: map[string]Response{
				"200": {Description: "application/sarif+json or text/markdown file."},
				"400": {Description: "format or status not recognised."},
				"503": {Description: unavail},
			},
		}}},
		{URL: "/api/v1/trend", Operations: map[string]Operation{"get": {
			Summary: "New and fixed findings per day, MTTR and backlog.",
			Description: "Query param days (1..365, default 30), ending today " +
				"in UTC. series: per day, target/protocol pairs seen for the " +
				"first time (by severity) and fixed decisions. mttr: per " +
				"severity, mean hours from first sighting to the first fixed " +
				"decision, over the pairs fixed inside the window, with the " +
				"number of samples. open: the backlog now. Viewer role.",
			Tags: tag,
			Responses: map[string]Response{
				"200": {Description: "Envelope with days, series, mttr and open.", Ref: "Envelope"},
				"400": {Description: "days is not a positive integer."},
				"503": {Description: unavail},
			},
		}}},
	}
}

func reviewSchemas() map[string]Schema {
	return map[string]Schema{
		"DecideFindingRequest": {
			"type":                 "object",
			"required":             []string{"status"},
			"additionalProperties": false,
			"properties": map[string]any{
				"status":      map[string]any{"type": "string", "enum": []string{"open", "fixed", "accepted", "false_positive"}},
				"reason":      map[string]any{"type": "string", "maxLength": 1000},
				"proposal_id": map[string]any{"type": "integer", "description": "The assistant proposal this decision answers."},
			},
		},
	}
}
