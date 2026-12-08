-- +goose Up
-- +goose StatementBegin

-- Review state of a finding: open, fixed, accepted or false_positive.
-- Append-only history, like scan_schedule_audit: the current state is
-- the newest decision (no decision = open).
--
-- An AI assistant (source 'mcp') may only PROPOSE; a DECISION comes from
-- a person in the dashboard (source 'web'). The CHECK below enforces it
-- in the database, so a bug or a prompt-injected assistant cannot close
-- a finding through any code path that reaches this table.
CREATE TABLE finding_review_events (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('proposal', 'decision')),
    status      TEXT NOT NULL CHECK (status IN ('open', 'fixed', 'accepted', 'false_positive')),
    reason      TEXT NOT NULL DEFAULT '' CHECK (char_length(reason) <= 1000),
    actor       TEXT NOT NULL CHECK (char_length(actor) BETWEEN 1 AND 200),
    source      TEXT NOT NULL CHECK (source IN ('mcp', 'web')),
    decides     BIGINT REFERENCES finding_review_events(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT finding_review_agent_never_decides
        CHECK (NOT (kind = 'decision' AND source = 'mcp')),
    CONSTRAINT finding_review_only_decisions_decide
        CHECK (decides IS NULL OR kind = 'decision')
);

CREATE INDEX finding_review_events_finding_idx
    ON finding_review_events (finding_id, id DESC);

-- A proposal is answered once: two people (or two tabs) cannot both
-- approve and reject the same proposal.
CREATE UNIQUE INDEX finding_review_events_decides_once
    ON finding_review_events (decides) WHERE decides IS NOT NULL;

-- History is append-only: rows are never edited. Deletes stay possible
-- only through the ON DELETE CASCADE of a retention purge of findings.
CREATE FUNCTION finding_review_events_no_update() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'finding_review_events is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER finding_review_events_append_only
    BEFORE UPDATE ON finding_review_events
    FOR EACH ROW EXECUTE FUNCTION finding_review_events_no_update();

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Refuse the downgrade while review history exists: dropping it would
-- silently erase who decided what.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM finding_review_events) THEN
        RAISE EXCEPTION
            'refusing downgrade: finding_review_events holds review history; export it before downgrading';
    END IF;
END$$;

DROP TRIGGER finding_review_events_append_only ON finding_review_events;
DROP FUNCTION finding_review_events_no_update();
DROP TABLE finding_review_events;

-- +goose StatementEnd
