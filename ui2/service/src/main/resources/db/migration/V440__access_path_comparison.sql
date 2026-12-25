-- V440 -- path check: the paths of Overwatch compared with the paths Tufin found for the same pairs.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md (RATIFIED, Q9: outcomes only in a table);
-- levels and outcomes: PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md sections 3.4 to 3.6.
-- Outcomes only: closed codes, two flags and the opaque id of the firewall where the Overwatch walk stopped. No address, name,
-- rule or Tufin answer is copied here; a pair is read through its access_path_pair row and goes with its Tufin run.
--   access_path_comparison       one comparison of one finished Tufin run.
--   access_path_comparison_pair  the outcome of one pair.
-- Additive only. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V440_access_path_comparison', true);
SELECT set_config('app.action_id', 'access_path_comparison_by_migration', true);

CREATE TABLE IF NOT EXISTS access_path_comparison (
    comparison_id TEXT PRIMARY KEY CHECK (char_length(comparison_id) = 36),
    run_id TEXT NOT NULL REFERENCES access_path_run(run_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 200)
);
CREATE INDEX IF NOT EXISTS access_path_comparison_by_run ON access_path_comparison (run_id, created_at DESC);
COMMENT ON TABLE access_path_comparison IS
    'One comparison of a finished Tufin access path run with the paths of Overwatch. The last 20 per saved query are kept.';

CREATE TABLE IF NOT EXISTS access_path_comparison_pair (
    comparison_id TEXT NOT NULL REFERENCES access_path_comparison(comparison_id) ON DELETE CASCADE,
    pair_no INTEGER NOT NULL CHECK (pair_no BETWEEN 1 AND 200),
    outcome TEXT NOT NULL CHECK (outcome IN ('MATCH', 'MISMATCH', 'OVERWATCH_UNDECIDED', 'TUFIN_UNDECIDED', 'NOT_EVALUABLE')),
    reason TEXT NOT NULL CHECK (char_length(reason) <= 80),
    path_level TEXT NOT NULL CHECK (path_level IN ('MATCH', 'MISMATCH', 'NOT_EVALUABLE')),
    path_reason TEXT CHECK (path_reason IS NULL OR char_length(path_reason) <= 80),
    rule_level TEXT NOT NULL CHECK (rule_level IN ('MATCH', 'MISMATCH', 'NOT_EVALUABLE')),
    rule_reason TEXT CHECK (rule_reason IS NULL OR char_length(rule_reason) <= 80),
    verdict_level TEXT NOT NULL CHECK (verdict_level IN ('MATCH', 'MISMATCH', 'NOT_EVALUABLE')),
    overwatch_verdict TEXT CHECK (overwatch_verdict IS NULL OR char_length(overwatch_verdict) <= 20),
    tufin_verdict TEXT CHECK (tufin_verdict IS NULL OR char_length(tufin_verdict) <= 20),
    overwatch_decided BOOLEAN NOT NULL,
    tufin_decided BOOLEAN NOT NULL,
    stop_device_id TEXT CHECK (stop_device_id IS NULL OR char_length(stop_device_id) <= 200),
    stop_context TEXT CHECK (stop_context IS NULL OR char_length(stop_context) <= 200),
    stop_next_unread TEXT CHECK (stop_next_unread IS NULL OR stop_next_unread IN ('YES', 'NO', 'NOT_KNOWN')),
    answer_old BOOLEAN NOT NULL,
    user_rules_left_out BOOLEAN NOT NULL,
    PRIMARY KEY (comparison_id, pair_no)
);
COMMENT ON TABLE access_path_comparison_pair IS
    'The outcome of one compared pair: closed codes only, never an address, a name, a rule or a Tufin answer.';

-- Audit (UI2_0_B1_02A section 4): the header records who compared what; its pair rows are computed results.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('access_path_comparison', 'created_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_access_path_comparison ON access_path_comparison;
CREATE TRIGGER tr_audit_access_path_comparison AFTER INSERT OR UPDATE OR DELETE ON access_path_comparison
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('comparison_id');

GRANT SELECT, INSERT, DELETE ON access_path_comparison TO ui2_app;
GRANT SELECT, INSERT ON access_path_comparison_pair TO ui2_app;

-- Module-role grants (the V360 pattern): only the service compares.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, DELETE', 'access_path_comparison'),
        ('ui2_service', 'SELECT, INSERT', 'access_path_comparison_pair')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
