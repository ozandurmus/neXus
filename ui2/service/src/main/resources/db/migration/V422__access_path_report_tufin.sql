-- V422 -- access path report: a saved access query, answered by Tufin SecureTrack for now.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_23_ACCESS_PATH_REPORT_TUFIN_BACKED.md (RATIFIED 2026-12-23).
-- A result is what the named source said at its read time. It is never an input to Trace, never a device observation and never
-- an authorization input. No row here holds a password; the credential is a reference into the credential store.
--   access_path_tufin_setting  one row: where SecureTrack is and whether it is asked at all (default off).
--   access_path_query          a saved, named query. Retired, never deleted.
--   access_path_run            one run of a query, with its own copy of the addresses; the last 20 per query are kept.
--   access_path_pair           the answer for one source-destination pair of a run.
--   access_path_rule           the rule rows of a pair.
-- Audit: the three tables an operator changes carry fn_audit_capture triggers (actors and free text tier-2 redacted); a run
-- row is captured when it starts, ends, is cancelled or removed, not on every lease renewal. The pair and rule rows are the
-- collected answers of an audited run and carry no trigger. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V422_access_path_report_tufin', true);
SELECT set_config('app.action_id', 'access_path_report_by_migration', true);

CREATE TABLE IF NOT EXISTS access_path_tufin_setting (
    setting_id TEXT PRIMARY KEY CHECK (setting_id = 'tufin'),
    host TEXT NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    enabled BOOLEAN NOT NULL DEFAULT false,
    credential_reference_id TEXT CHECK (credential_reference_id IS NULL OR char_length(credential_reference_id) <= 200),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200)
);
COMMENT ON TABLE access_path_tufin_setting IS
    'The one Tufin SecureTrack connection of the access path report. No row or enabled=false: nothing is asked.';

CREATE TABLE IF NOT EXISTS access_path_query (
    query_id TEXT PRIMARY KEY CHECK (char_length(query_id) = 36),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    sources TEXT[] NOT NULL CHECK (cardinality(sources) BETWEEN 1 AND 50),
    destinations TEXT[] NOT NULL CHECK (cardinality(destinations) BETWEEN 1 AND 20),
    service TEXT NOT NULL CHECK (service ~ '^(any|(tcp|udp):[0-9]{1,5})$'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    retired_at TIMESTAMPTZ,
    CHECK (cardinality(sources) * cardinality(destinations) <= 200)
);
COMMENT ON TABLE access_path_query IS 'A saved access query. Retired, never deleted.';

CREATE TABLE IF NOT EXISTS access_path_run (
    run_id TEXT PRIMARY KEY CHECK (char_length(run_id) = 36),
    query_id TEXT NOT NULL REFERENCES access_path_query(query_id),
    source TEXT NOT NULL CHECK (source IN ('TUFIN', 'OVERWATCH')),
    state TEXT NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'DONE', 'CANCELLED', 'FAILED')),
    failure_code TEXT CHECK (failure_code IS NULL OR char_length(failure_code) <= 60),
    service TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    requested_by TEXT NOT NULL CHECK (char_length(requested_by) BETWEEN 1 AND 200),
    finished_at TIMESTAMPTZ,
    cancel_requested BOOLEAN NOT NULL DEFAULT false,
    claim_token TEXT,
    lease_until TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS access_path_run_by_query ON access_path_run (query_id, requested_at DESC);
CREATE INDEX IF NOT EXISTS access_path_run_waiting ON access_path_run (requested_at) WHERE state IN ('QUEUED', 'RUNNING');
COMMENT ON TABLE access_path_run IS
    'One run of a saved access query. Only one run is RUNNING at a time; a RUNNING row whose lease passed is taken up again.';

CREATE TABLE IF NOT EXISTS access_path_pair (
    run_id TEXT NOT NULL REFERENCES access_path_run(run_id) ON DELETE CASCADE,
    pair_no INTEGER NOT NULL CHECK (pair_no BETWEEN 1 AND 200),
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('PENDING', 'DONE', 'FAILED')),
    failure_code TEXT CHECK (failure_code IS NULL OR char_length(failure_code) <= 60),
    verdict TEXT CHECK (verdict IS NULL OR verdict IN ('BLOCKED', 'OPEN_ROUTE', 'NO_ROUTE', 'UNKNOWN')),
    read_at TIMESTAMPTZ,
    detail JSONB,
    excluded_user_rules INTEGER NOT NULL DEFAULT 0,
    cisco_lists_ignored INTEGER NOT NULL DEFAULT 0,
    unverified_source_rules INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run_id, pair_no)
);
COMMENT ON TABLE access_path_pair IS
    'The answer for one pair. A FAILED pair has the verdict UNKNOWN and never a partial result.';

CREATE TABLE IF NOT EXISTS access_path_rule (
    run_id TEXT NOT NULL,
    pair_no INTEGER NOT NULL,
    row_no INTEGER NOT NULL,
    firewall TEXT NOT NULL,
    vendor TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('BLOCKING', 'NOTE')),
    rule_number TEXT,
    rule_name TEXT,
    rule_uid TEXT,
    sources JSONB NOT NULL,
    source_negated BOOLEAN NOT NULL,
    destinations JSONB NOT NULL,
    destination_negated BOOLEAN NOT NULL,
    services JSONB NOT NULL,
    service_negated BOOLEAN NOT NULL,
    applications JSONB NOT NULL,
    action TEXT NOT NULL,
    list_name TEXT,
    note TEXT NOT NULL,
    source_unverified BOOLEAN NOT NULL,
    PRIMARY KEY (run_id, pair_no, row_no),
    FOREIGN KEY (run_id, pair_no) REFERENCES access_path_pair(run_id, pair_no) ON DELETE CASCADE
);
COMMENT ON TABLE access_path_rule IS 'The rule rows of one pair, as the source named them. No raw answer is stored.';

-- Audit (UI2_0_B1_02A section 4).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('access_path_tufin_setting', 'host', 2, 'management server address'),
    ('access_path_tufin_setting', 'credential_reference_id', 2, 'credential reference'),
    ('access_path_tufin_setting', 'updated_by', 2, 'actor fingerprint of the operator'),
    ('access_path_query', 'name', 2, 'operator free text'),
    ('access_path_query', 'sources', 2, 'network addresses'),
    ('access_path_query', 'destinations', 2, 'network addresses'),
    ('access_path_query', 'updated_by', 2, 'actor fingerprint of the operator'),
    ('access_path_run', 'requested_by', 2, 'actor fingerprint of the operator'),
    ('access_path_run', 'claim_token', 2, 'worker claim token')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_access_path_tufin_setting ON access_path_tufin_setting;
CREATE TRIGGER tr_audit_access_path_tufin_setting AFTER INSERT OR UPDATE OR DELETE ON access_path_tufin_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('setting_id');
DROP TRIGGER IF EXISTS tr_audit_access_path_query ON access_path_query;
CREATE TRIGGER tr_audit_access_path_query AFTER INSERT OR UPDATE OR DELETE ON access_path_query
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('query_id');
DROP TRIGGER IF EXISTS tr_audit_access_path_run ON access_path_run;
CREATE TRIGGER tr_audit_access_path_run AFTER INSERT OR DELETE ON access_path_run
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('run_id');
DROP TRIGGER IF EXISTS tr_audit_access_path_run_state ON access_path_run;
CREATE TRIGGER tr_audit_access_path_run_state AFTER UPDATE ON access_path_run
    FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state OR OLD.cancel_requested IS DISTINCT FROM NEW.cancel_requested)
    EXECUTE FUNCTION fn_audit_capture('run_id');

GRANT SELECT, INSERT, UPDATE ON access_path_tufin_setting TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON access_path_query TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON access_path_run TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON access_path_pair TO ui2_app;
GRANT SELECT, INSERT, DELETE ON access_path_rule TO ui2_app;

-- Module-role grants (the V360 pattern): the routes run in ui2-service, the run itself in the general ui2-worker.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'access_path_tufin_setting'),
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'access_path_query'),
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'access_path_run'),
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'access_path_pair'),
        ('ui2_service', 'SELECT', 'access_path_rule'),
        ('ui2_worker_general', 'SELECT', 'access_path_tufin_setting'),
        ('ui2_worker_general', 'SELECT', 'access_path_query'),
        ('ui2_worker_general', 'SELECT, UPDATE', 'access_path_run'),
        ('ui2_worker_general', 'SELECT, UPDATE', 'access_path_pair'),
        ('ui2_worker_general', 'SELECT, INSERT, DELETE', 'access_path_rule')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
