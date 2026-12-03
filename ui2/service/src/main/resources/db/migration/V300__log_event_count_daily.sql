-- V300 -- log detection engine, retention (design section 8.5, PROVISIONAL values).
-- Authority: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md (FROZEN 2026-11-24) section 8.5 (retention) and section 8.3
-- ("one migration at implementation time"); PO_DECISION_RECORD_2026_11_24_LOG_DETECTION_ENGINE.md.
-- Schema only. Two derived tables and four indexes:
--   1. log_event_count_daily  the daily roll-up of log_event_count rows older than 30 days: one row per device, source, marker,
--                             key token and device-local day, holding the summed line count and the first and last line time.
--                             No pointer is kept: after the roll-up the evidence behind a count is gone and a finding says
--                             "evidence expired" while it keeps its numbers.
--   2. log_retention_state    one row per table the retention pass manages: when the last pass ran and how many rows it removed
--                             (and rolled), so the counts-only read says what the pass did. Counters only.
--   3. indexes on the day columns the pass walks, so a bounded batch is an index range scan and not a sort of the table.
-- No table holds a log line: like V272 every text column is an id, a closed-vocabulary word or a bounded token with the same
-- CHECK as log_event_count (marker id, key token); line times are device-local timestamps.
-- Audit (like V272): both tables are derived, written by the retention pass in ui2-service as a system job; the roll-up is a
-- recomputable copy of counts the evidence table already held and the state row is a counter, so an audit row per rolled row
-- would only copy counts. They are listed in AuditCoverageCompletenessTest.NOT_MUTATION_BEARING with that reason. The
-- deletion of operator action rows (log_finding_action, audited by V272) goes through the audited transaction with a system
-- actor, so the existing trigger records every removed action row. ui2_service needs DELETE on log_finding_action for that
-- and is granted it here; log_finding, log_coverage and log_event_count already carry DELETE for the re-index.
-- Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file
-- twice inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V295_log_event_count_daily', true);
SELECT set_config('app.action_id', 'log_event_count_daily_by_migration', true);

-- 1. The daily roll-up of evidence rows (design 8.5: "daily roll-ups to 180 days").
CREATE TABLE IF NOT EXISTS log_event_count_daily (
    device_id TEXT NOT NULL,
    source_key TEXT NOT NULL,
    marker_id TEXT NOT NULL CHECK (marker_id ~ '^[a-z][a-z0-9_.]{1,47}$'),
    key_token TEXT NOT NULL DEFAULT '' CHECK (key_token ~ '^[A-Za-z0-9#_.:-]{0,64}$'),
    day DATE NOT NULL,
    time_basis TEXT NOT NULL DEFAULT 'DEVICE_LOCAL' CHECK (time_basis = 'DEVICE_LOCAL'),
    line_count BIGINT NOT NULL CHECK (line_count > 0),
    source_rows INTEGER NOT NULL CHECK (source_rows > 0),
    first_line_time TIMESTAMP NOT NULL,
    last_line_time TIMESTAMP NOT NULL,
    rolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, source_key, marker_id, key_token, day),
    CONSTRAINT log_event_count_daily_times CHECK (last_line_time >= first_line_time)
);
CREATE INDEX IF NOT EXISTS log_event_count_daily_day ON log_event_count_daily(day);
COMMENT ON TABLE log_event_count_daily IS
    'Daily roll-up of log_event_count rows older than 30 days (design section 8.5): the summed line count of a device, source, marker and key token on one device-local day. No pointers, no line text.';
COMMENT ON COLUMN log_event_count_daily.line_count IS 'Sum of the line_count of the rolled evidence rows of the day; equal to what those rows held.';
COMMENT ON COLUMN log_event_count_daily.source_rows IS 'How many evidence rows were rolled into this row; a reconciliation counter, never a line count.';

-- 2. What the last retention pass did, per managed table.
CREATE TABLE IF NOT EXISTS log_retention_state (
    table_name TEXT PRIMARY KEY CHECK (table_name IN ('log_event_count', 'log_event_count_daily', 'log_finding',
        'log_finding_action', 'log_coverage')),
    last_pass_at TIMESTAMPTZ NOT NULL,
    rows_removed BIGINT NOT NULL DEFAULT 0 CHECK (rows_removed >= 0),
    rows_rolled BIGINT NOT NULL DEFAULT 0 CHECK (rows_rolled >= 0),
    outcome TEXT NOT NULL DEFAULT 'COMPLETE' CHECK (outcome IN ('COMPLETE', 'PARTIAL', 'FAILED'))
);
COMMENT ON TABLE log_retention_state IS
    'One row per table the log detection retention pass manages: the time of its last pass, the rows it removed and rolled up, and whether the pass finished its work (PARTIAL: bounded, FAILED: a batch failed). Counters only.';

-- 3. Day-range indexes for the bounded batches of the retention pass (a range scan in day order, never a table sort).
CREATE INDEX IF NOT EXISTS log_event_count_bucket ON log_event_count(bucket_start);
CREATE INDEX IF NOT EXISTS log_finding_window_day ON log_finding(window_day);
CREATE INDEX IF NOT EXISTS log_coverage_window_day ON log_coverage(window_day);
CREATE INDEX IF NOT EXISTS log_finding_action_created ON log_finding_action(created_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON log_event_count_daily TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON log_retention_state TO ui2_app;

-- Module-role grants (the V272 pattern). The retention pass runs in ui2-service; nothing else touches the two new tables.
-- DELETE on log_finding_action is new: V272 granted SELECT, INSERT only. The delete happens in an audited transaction.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'log_event_count_daily'),
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'log_retention_state'),
        ('ui2_service', 'DELETE', 'log_finding_action')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
