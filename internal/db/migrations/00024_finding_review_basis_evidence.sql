-- +goose Up
-- +goose StatementBegin

-- Why a finding was accepted, in a form a query can read, and the
-- exploitability measurement behind it.
--
-- basis: '' (not stated: every row older than this migration),
-- 'difficulty_assumed' (believed hard to exploit, not measured),
-- 'difficulty_measured' (tried and measured as hard) or 'other' (a
-- compensating control, a decommission date). This CHECK is the source
-- of truth of the list; internal/review mirrors it.
--
-- evidence: one measurement as JSONB (achieved, successes, attempts,
-- deployments, minutes, human_help), validated by internal/review
-- before it is written. It may ride on any status: a measurement on a
-- finding that stays open is what ranks it.
--
-- "Measured" without a measurement is refused here too, so no code path
-- can file an opinion as a measurement.
ALTER TABLE finding_review_events
    ADD COLUMN basis TEXT NOT NULL DEFAULT ''
        CONSTRAINT finding_review_basis_known
        CHECK (basis IN ('', 'difficulty_assumed', 'difficulty_measured', 'other')),
    ADD COLUMN evidence JSONB
        CONSTRAINT finding_review_evidence_is_object
        CHECK (evidence IS NULL OR jsonb_typeof(evidence) = 'object'),
    ADD CONSTRAINT finding_review_basis_only_on_accepted
        CHECK (basis = '' OR status = 'accepted'),
    ADD CONSTRAINT finding_review_measured_needs_evidence
        CHECK (basis <> 'difficulty_measured' OR evidence IS NOT NULL);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Refuse the downgrade while any decision states a basis or carries a
-- measurement: dropping the columns would silently turn "assumed" and
-- "measured" acceptances into unexplained ones.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM finding_review_events WHERE basis <> '' OR evidence IS NOT NULL) THEN
        RAISE EXCEPTION
            'refusing downgrade: finding_review_events holds bases or exploitability evidence; export them before downgrading';
    END IF;
END$$;

ALTER TABLE finding_review_events
    DROP CONSTRAINT finding_review_measured_needs_evidence,
    DROP CONSTRAINT finding_review_basis_only_on_accepted,
    DROP COLUMN evidence,
    DROP COLUMN basis;

-- +goose StatementEnd
