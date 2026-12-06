-- V327 -- direct Check Point syslog receiver: how many days the hourly counters are kept is a stored setting
-- (PO rule 2026-12-02 01:00 "retention days are settings, not constants"; design 4.1 history length, 8 step 2 pilot record).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED); the 90-day figure and the
-- 14-day pilot table are those of V322.
--   event_intake_counter_setting: a singleton (singleton = TRUE). counter_retention_days is 14 to 90: 90 is the ceiling (longer
--   needs a Product Owner decision; the setting only tightens, like the receiver caps) and 14 is the floor, because the pilot
--   record of design section 8 step 2 needs 14 days of counters. No row means the default, 90 days (today's value).
--   The reason (8-500 characters) and the actor are kept like event_trigger_settings: tier-2 redacted in the audit log; the
--   number of days is audited in full.
-- Written only through the audited security_admin path (tr_audit_event_intake_counter_setting). No job, gate row, command or
-- device access is involved.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V327__event_intake_counter_setting.sql; \i V327__event_intake_counter_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V327_event_intake_counter_setting', true);
SELECT set_config('app.action_id', 'event_intake_counter_setting_by_migration', true);

CREATE TABLE IF NOT EXISTS event_intake_counter_setting (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    counter_retention_days INTEGER NOT NULL DEFAULT 90 CONSTRAINT event_intake_counter_setting_days_check CHECK (counter_retention_days BETWEEN 14 AND 90),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE event_intake_counter_setting IS
    'Retention of the hourly counters of the direct syslog receiver (PO rule 2026-12-02 01:00): one row; counter_retention_days 14 (the pilot record) to 90 (ceiling). No row = 90 days. Changed only through the audited security_admin path.';
COMMENT ON COLUMN event_intake_counter_setting.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

-- Classified before the first row is written, so no audit row ever carries the text of a reason or an actor.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_intake_counter_setting', 'reason', 2, 'operator free text (counter retention setting reason)'),
    ('event_intake_counter_setting', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_event_intake_counter_setting ON event_intake_counter_setting;
CREATE TRIGGER tr_audit_event_intake_counter_setting
    AFTER INSERT OR UPDATE OR DELETE ON event_intake_counter_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('singleton');

GRANT SELECT, INSERT, UPDATE ON event_intake_counter_setting TO ui2_app;

-- Only the service role reads and changes this table (the retention pass, the pilot read and the settings routes run there).
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.event_intake_counter_setting TO ui2_service;
    END IF;
END
$grants$;
