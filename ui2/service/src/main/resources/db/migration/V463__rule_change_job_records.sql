-- V463 -- the job records of "Rule changes" (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md, FROZEN 2026-12-26):
-- a job keeps its checked list. States only up to the check (DRAFT, CHECKED, CANCELLED); approval, ledger, copies and the
-- run add their own states and columns later. Nothing here contacts or writes to a manager or a device.
--   rule_change_job     one job: action, list settings, digest, state.
--   rule_change_part    one policy of the job (manager and device group or domain).
--   rule_change_item    one input line: the pasted text, the pinned rule, its content digest, result, warnings, ticked.
--   rule_change_export  who exported the checked list (the audit row of an export).
-- Additive only. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V463_rule_change_job_records', true);
SELECT set_config('app.action_id', 'rule_change_job_records_migration', true);

CREATE TABLE IF NOT EXISTS rule_change_job (
    job_id              TEXT        PRIMARY KEY CHECK (char_length(job_id) = 36),
    name                TEXT        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    action              TEXT        NOT NULL CHECK (action IN ('DISABLE', 'ENABLE', 'DELETE', 'CREATE')),
    state               TEXT        NOT NULL CHECK (state IN ('DRAFT', 'CHECKED', 'CANCELLED')),
    revision            INTEGER     NOT NULL DEFAULT 1,
    chosen_candidate_id TEXT,
    list_made_at        TIMESTAMPTZ,
    ticked_classes      TEXT        NOT NULL DEFAULT '',
    first_batch         INTEGER     NOT NULL CHECK (first_batch BETWEEN 0 AND 50),
    rules_per_commit    INTEGER     NOT NULL CHECK (rules_per_commit BETWEEN 1 AND 500),
    description_text    TEXT        NOT NULL CHECK (char_length(description_text) <= 200),
    after_batch         TEXT        NOT NULL CHECK (after_batch IN ('GO_ON', 'WAIT')),
    commit_wait_minutes INTEGER     NOT NULL CHECK (commit_wait_minutes BETWEEN 15 AND 60),
    stop_after_failures INTEGER     NOT NULL CHECK (stop_after_failures BETWEEN 1 AND 50),
    start_at            TIMESTAMPTZ,
    digest              TEXT        NOT NULL CHECK (char_length(digest) = 64),
    line_count          INTEGER     NOT NULL CHECK (line_count >= 0),
    selected_rules      INTEGER     NOT NULL CHECK (selected_rules >= 0),
    part_count          INTEGER     NOT NULL CHECK (part_count >= 0),
    candidates          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by          TEXT        NOT NULL CHECK (btrim(created_by) <> ''),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by          TEXT        NOT NULL CHECK (btrim(updated_by) <> ''),
    checked_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    cancelled_at        TIMESTAMPTZ,
    cancelled_by        TEXT
);
CREATE INDEX IF NOT EXISTS rule_change_job_by_created ON rule_change_job (created_at DESC);

CREATE TABLE IF NOT EXISTS rule_change_part (
    job_id         TEXT        NOT NULL REFERENCES rule_change_job(job_id) ON DELETE CASCADE,
    part_no        INTEGER     NOT NULL CHECK (part_no >= 1),
    policy_id      TEXT        NOT NULL,
    vendor         TEXT        NOT NULL CHECK (vendor IN ('CP', 'PAN')),
    manager_id     TEXT        NOT NULL,
    manager_name   TEXT        NOT NULL,
    target         TEXT        NOT NULL,
    policy_name    TEXT        NOT NULL,
    collected_at   TIMESTAMPTZ NOT NULL,
    complete       BOOLEAN     NOT NULL,
    delivery       TEXT        NOT NULL,
    PRIMARY KEY (job_id, part_no)
);

CREATE TABLE IF NOT EXISTS rule_change_item (
    job_id          TEXT    NOT NULL REFERENCES rule_change_job(job_id) ON DELETE CASCADE,
    line_no         INTEGER NOT NULL,
    input_text      TEXT    NOT NULL,
    kind            TEXT    NOT NULL,
    result          TEXT    NOT NULL,
    reason          TEXT,
    duplicate_of    INTEGER,
    part_no         INTEGER,
    uid             TEXT,
    name            TEXT,
    layer_uid       TEXT,
    layer           TEXT,
    rulebase        TEXT,
    position        INTEGER,
    content_digest  TEXT    CHECK (content_digest IS NULL OR char_length(content_digest) = 64),
    warning_classes TEXT    NOT NULL DEFAULT '',
    ticked          BOOLEAN NOT NULL,
    detail          JSONB   NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (job_id, line_no)
);
COMMENT ON TABLE rule_change_item IS
    'One input line of a rule change job. ticked: the rule is part of the job and of its digest.';

CREATE TABLE IF NOT EXISTS rule_change_export (
    export_id   TEXT        PRIMARY KEY CHECK (char_length(export_id) = 36),
    job_id      TEXT        NOT NULL REFERENCES rule_change_job(job_id) ON DELETE CASCADE,
    digest      TEXT        NOT NULL,
    rule_count  INTEGER     NOT NULL CHECK (rule_count >= 0),
    exported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    exported_by TEXT        NOT NULL CHECK (btrim(exported_by) <> '')
);

-- Audit (UI2_0_B1_02A section 4). Parts and items are written in the same audited transaction as their job row.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('rule_change_job', 'name', 2, 'operator free text (job name)'),
    ('rule_change_job', 'description_text', 2, 'operator free text (rule description text)'),
    ('rule_change_job', 'candidates', 2, 'manager, domain, device group and policy names of the estate')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS trg_audit_rule_change_job ON rule_change_job;
CREATE TRIGGER trg_audit_rule_change_job AFTER INSERT OR UPDATE OR DELETE ON rule_change_job
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('job_id');
DROP TRIGGER IF EXISTS trg_audit_rule_change_export ON rule_change_export;
CREATE TRIGGER trg_audit_rule_change_export AFTER INSERT OR UPDATE OR DELETE ON rule_change_export
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('export_id');

GRANT SELECT, INSERT, UPDATE ON rule_change_job TO ui2_app;
GRANT SELECT, INSERT, DELETE ON rule_change_part, rule_change_item TO ui2_app;
GRANT SELECT, INSERT ON rule_change_export TO ui2_app;

-- Module-role grants (the V360 pattern): only the service keeps job records.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'rule_change_job'),
        ('ui2_service', 'SELECT, INSERT, DELETE', 'rule_change_part'),
        ('ui2_service', 'SELECT, INSERT, DELETE', 'rule_change_item'),
        ('ui2_service', 'SELECT, INSERT', 'rule_change_export')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
