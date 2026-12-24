-- V432 -- saved Tufin rule queries and their file export (PO 2026-12-23, lane 20261223-2210-G2712-D29).
--   tufin_rule_saved_query   a rule query kept under a name: what a run of it is asked with. Retired, never deleted.
--   report_run.template_id   admits 'EXP-01', the file export (PDF, CSV, XLSX) of one stored rule query run.
-- A saved query holds firewall names and network addresses and no password; it is an input, never an authorization.
-- Expand-safe (V353 pattern): the named template_id CHECK is replaced by one that adds 'EXP-01', added NOT VALID and validated
-- at once. An older image never reads the new table. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V432_tufin_saved_rule_queries', true);
SELECT set_config('app.action_id', 'tufin_saved_rule_queries_by_migration', true);

CREATE TABLE IF NOT EXISTS tufin_rule_saved_query (
    query_id TEXT PRIMARY KEY CHECK (char_length(query_id) = 36),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    input JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    retired_at TIMESTAMPTZ
);
COMMENT ON TABLE tufin_rule_saved_query IS 'One Tufin rule query kept under a name; retired ones are not listed.';

-- Audit (UI2_0_B1_02A section 4).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('tufin_rule_saved_query', 'name', 2, 'operator free text'),
    ('tufin_rule_saved_query', 'input', 2, 'firewall names and network addresses'),
    ('tufin_rule_saved_query', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_tufin_rule_saved_query ON tufin_rule_saved_query;
CREATE TRIGGER tr_audit_tufin_rule_saved_query AFTER INSERT OR UPDATE OR DELETE ON tufin_rule_saved_query
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('query_id');

GRANT SELECT, INSERT, UPDATE ON tufin_rule_saved_query TO ui2_app;

-- Module-role grants (the V360 pattern): only the routes of ui2-service use the table.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.tufin_rule_saved_query TO ui2_service;
    END IF;
END
$grants$;

DO $tpl$
DECLARE v_name TEXT;
BEGIN
    FOR v_name IN SELECT conname FROM pg_constraint
                  WHERE conrelid = 'public.report_run'::regclass AND contype = 'c'
                    AND pg_get_constraintdef(oid) LIKE '%template_id%' LOOP
        EXECUTE format('ALTER TABLE report_run DROP CONSTRAINT %I', v_name);
    END LOOP;
END
$tpl$;

ALTER TABLE report_run ADD CONSTRAINT chk_report_run_template_id
    CHECK (template_id IN ('RPT-01', 'RPT-02', 'RPT-03', 'RPT-05', 'RPT-17', 'ZM-01', 'ACI-01', 'ADM-01', 'LIC-01', 'POL-01',
                           'ACC-01', 'EXP-01')) NOT VALID;
ALTER TABLE report_run VALIDATE CONSTRAINT chk_report_run_template_id;
