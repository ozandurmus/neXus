-- V324 -- direct Check Point syslog receiver: the stored rate caps (PO 2026-12-02 section 2 control 4 and section 2.1).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED) and the PO rule of
-- 2026-12-02 01:00 "limits are runtime settings, not constants". The four numbers were code constants of the wire-speed
-- shedder (design section 4.4, a DRAFT); no ratified text says they may be raised, so each column's CEILING is today's value:
-- an operator can only tighten a cap, never loosen it (loosening the only intake bound of an unauthenticated UDP feed is a
-- Product Owner decision, not a setting). A tighter cap only drops more frames, which are counted (RATE_LIMITED_SOURCE,
-- RATE_LIMITED_GLOBAL).
--   event_intake_limit_setting: a singleton (setting_id = 'LIMITS') with the per-source and the global rate (messages per
--   second) and burst. No row means the shipped values (the column defaults, which are the ceilings). The numbers are audited
--   in full; the reason (8-500 characters) and the actor are tier-2 redacted, like event_intake_listener_setting (V330).
-- The table is separate from event_intake_listener_setting because that row may not exist ("no row" = not listening).
-- Written only through the audited path (tr_audit_*). No job, gate row, command or device access is involved.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V324__event_intake_receiver_rate_limits.sql; \i V324__event_intake_receiver_rate_limits.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V324_event_intake_receiver_rate_limits', true);
SELECT set_config('app.action_id', 'event_intake_receiver_rate_limits_by_migration', true);

CREATE TABLE IF NOT EXISTS event_intake_limit_setting (
    setting_id TEXT NOT NULL PRIMARY KEY CHECK (setting_id = 'LIMITS'),
    per_source_rate_per_sec INTEGER NOT NULL DEFAULT 50 CHECK (per_source_rate_per_sec BETWEEN 1 AND 50),
    per_source_burst INTEGER NOT NULL DEFAULT 500 CHECK (per_source_burst BETWEEN 1 AND 500),
    global_rate_per_sec INTEGER NOT NULL DEFAULT 2000 CHECK (global_rate_per_sec BETWEEN 1 AND 2000),
    global_burst INTEGER NOT NULL DEFAULT 2000 CHECK (global_burst BETWEEN 1 AND 2000),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE event_intake_limit_setting IS
    'Direct syslog receiver rate caps (PO 2026-12-02 section 2 control 4): one row; each value is a whole number from 1 up to its ceiling, which is the shipped value. No row = the shipped values. Changed only through the audited security_admin path; tighten-only.';
COMMENT ON COLUMN event_intake_limit_setting.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

-- Classified before the first row is written, so no audit row ever carries the text of a reason or an actor.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_intake_limit_setting', 'reason', 2, 'operator free text (receiver rate cap reason)'),
    ('event_intake_limit_setting', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_event_intake_limit_setting ON event_intake_limit_setting;
CREATE TRIGGER tr_audit_event_intake_limit_setting
    AFTER INSERT OR UPDATE OR DELETE ON event_intake_limit_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('setting_id');

GRANT SELECT, INSERT, UPDATE ON event_intake_limit_setting TO ui2_app;

-- Only the service role reads and changes this table (the receiver and the settings routes run there).
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.event_intake_limit_setting TO ui2_service;
    END IF;
END
$grants$;
