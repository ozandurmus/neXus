-- V427 -- ready-made Tufin queries over firewall rules: open from internet, open to internet, any/any, by address.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md (amendment 2026-12-24, rule queries).
--   tufin_rule_query_run       one query or device-list read: what was asked (input), what is said of the run as a whole
--                              (result: the device list, unknown names, warnings). The newest 50 are kept.
--   tufin_rule_query_firewall  one firewall or policy of a run: read and evaluated (DONE) or NOT_READ with the reason.
--   tufin_rule_query_row       the result rules of a firewall: hits and not evaluated ones.
-- No Tufin answer is stored; no row holds a password. A result is what Tufin said at its read time, never a device observation
-- and never an authorization input.
-- Audit: the run table carries fn_audit_capture triggers (actor, input and result tier-2 redacted); a run row is captured when
-- it is queued, ends, is cancelled or removed, not on every lease renewal. The firewall and row tables are the collected
-- answers of an audited run and carry no trigger. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V427_tufin_rule_queries', true);
SELECT set_config('app.action_id', 'tufin_rule_query_by_migration', true);

CREATE TABLE IF NOT EXISTS tufin_rule_query_run (
    run_id TEXT PRIMARY KEY CHECK (char_length(run_id) = 36),
    kind TEXT NOT NULL CHECK (kind IN ('OPEN_FROM_INTERNET', 'OPEN_TO_INTERNET', 'ANY_ANY', 'BY_ADDRESS', 'DEVICES')),
    input JSONB NOT NULL,
    result JSONB,
    state TEXT NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'DONE', 'CANCELLED', 'FAILED')),
    failure_code TEXT CHECK (failure_code IS NULL OR char_length(failure_code) <= 60),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    requested_by TEXT NOT NULL CHECK (char_length(requested_by) BETWEEN 1 AND 200),
    finished_at TIMESTAMPTZ,
    cancel_requested BOOLEAN NOT NULL DEFAULT false,
    claim_token TEXT,
    lease_until TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS tufin_rule_query_run_recent ON tufin_rule_query_run (requested_at DESC);
CREATE INDEX IF NOT EXISTS tufin_rule_query_run_waiting ON tufin_rule_query_run (requested_at)
    WHERE state IN ('QUEUED', 'RUNNING');
COMMENT ON TABLE tufin_rule_query_run IS
    'One Tufin rule query. One Tufin run at a time, this or an access path run; a RUNNING row whose lease passed is taken up again.';

CREATE TABLE IF NOT EXISTS tufin_rule_query_firewall (
    run_id TEXT NOT NULL REFERENCES tufin_rule_query_run(run_id) ON DELETE CASCADE,
    firewall_no INTEGER NOT NULL CHECK (firewall_no BETWEEN 1 AND 1000),
    tufin_device_id TEXT NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT,
    domain TEXT,
    state TEXT NOT NULL CHECK (state IN ('PENDING', 'DONE', 'NOT_READ')),
    not_read_reason TEXT CHECK (not_read_reason IS NULL OR char_length(not_read_reason) <= 80),
    summary JSONB,
    read_at TIMESTAMPTZ,
    PRIMARY KEY (run_id, firewall_no)
);
COMMENT ON TABLE tufin_rule_query_firewall IS
    'One firewall or policy of a rule query. A NOT_READ one has no rows and is never shown as having no open rule.';

CREATE TABLE IF NOT EXISTS tufin_rule_query_row (
    run_id TEXT NOT NULL,
    firewall_no INTEGER NOT NULL,
    row_no INTEGER NOT NULL,
    section TEXT NOT NULL CHECK (section IN ('HIT', 'NOT_EVALUATED')),
    grp TEXT NOT NULL,
    rule JSONB NOT NULL,
    PRIMARY KEY (run_id, firewall_no, row_no),
    FOREIGN KEY (run_id, firewall_no) REFERENCES tufin_rule_query_firewall(run_id, firewall_no) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS tufin_rule_query_row_section ON tufin_rule_query_row (run_id, firewall_no, section, row_no);
COMMENT ON TABLE tufin_rule_query_row IS 'The result rules of one firewall of a rule query, as Tufin named them.';

-- Audit (UI2_0_B1_02A section 4).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('tufin_rule_query_run', 'input', 2, 'firewall names and network addresses'),
    ('tufin_rule_query_run', 'result', 2, 'firewall names'),
    ('tufin_rule_query_run', 'requested_by', 2, 'actor fingerprint of the operator'),
    ('tufin_rule_query_run', 'claim_token', 2, 'worker claim token')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_tufin_rule_query_run ON tufin_rule_query_run;
CREATE TRIGGER tr_audit_tufin_rule_query_run AFTER INSERT OR DELETE ON tufin_rule_query_run
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('run_id');
DROP TRIGGER IF EXISTS tr_audit_tufin_rule_query_run_state ON tufin_rule_query_run;
CREATE TRIGGER tr_audit_tufin_rule_query_run_state AFTER UPDATE ON tufin_rule_query_run
    FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state OR OLD.cancel_requested IS DISTINCT FROM NEW.cancel_requested)
    EXECUTE FUNCTION fn_audit_capture('run_id');

GRANT SELECT, INSERT, UPDATE, DELETE ON tufin_rule_query_run TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON tufin_rule_query_firewall TO ui2_app;
GRANT SELECT, INSERT, DELETE ON tufin_rule_query_row TO ui2_app;

-- Module-role grants (the V360 pattern): the routes run in ui2-service, the run itself in the general ui2-worker.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'tufin_rule_query_run'),
        ('ui2_service', 'SELECT', 'tufin_rule_query_firewall'),
        ('ui2_service', 'SELECT', 'tufin_rule_query_row'),
        ('ui2_worker_general', 'SELECT, UPDATE', 'tufin_rule_query_run'),
        ('ui2_worker_general', 'SELECT, INSERT, UPDATE', 'tufin_rule_query_firewall'),
        ('ui2_worker_general', 'SELECT, INSERT, DELETE', 'tufin_rule_query_row')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
