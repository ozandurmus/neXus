-- V367 -- event-triggered policy collection: the timing values become operator settings (PO rule 2026-12-02 01:00 "configurable, not
-- constant"; PO decision record 2026-11-26 Q6 safeguards 2 to 4 (FROZEN) and the 2026-12-02 direct syslog record section 2.1).
-- Before this the backup blackout (01:45 to 03:00 Europe/Istanbul), the pre-window guard (from minute 45), the quiet debounce (90 s), the
-- maximum debounce wait (10 min), the per-unit cooldown (10 min) and the hourly caps (6 per unit, 30 fleet-wide) were code constants.
-- No ratified text says any of them may be loosened, so each column's SAFE ENVELOPE is a CHECK and the shipped value is the loosest one the
-- CHECK allows: an operator can only make the trigger quieter or more careful, never noisier (loosening needs a Product Owner decision,
-- not a setting). A stricter value only delays or drops a triggered collection; the scheduled runs stay authoritative.
--   event_trigger_timing_setting: a singleton (setting_id = 'TIMING'). No row means the shipped values (the column defaults, which are the
--   loosest allowed). Minutes are minutes after local midnight (Europe/Istanbul): blackout_start_minute 0..105 (default 105 = 01:45; an
--   earlier start widens the blackout), blackout_end_minute 180..360 (default 180 = 03:00; a later end widens it), guard_start_minute 30..45
--   (default 45; an earlier start widens the pre-window guard). The numbers are audited in full; the reason (8-500 characters) and the
--   actor are tier-2 redacted, like event_intake_limit_setting (V324).
-- Two pairs must not contradict each other (the maximum wait is not below the quiet value; the fleet cap is not below the unit cap).
-- Written only through the audited path (trg_audit_*). No job, gate row, command or device access is involved.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V367__event_trigger_timing_setting.sql; \i V367__event_trigger_timing_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V367_event_trigger_timing_setting', true);
SELECT set_config('app.action_id', 'event_trigger_timing_setting_by_migration', true);

CREATE TABLE IF NOT EXISTS event_trigger_timing_setting (
    setting_id TEXT NOT NULL PRIMARY KEY CHECK (setting_id = 'TIMING'),
    blackout_start_minute INTEGER NOT NULL DEFAULT 105
        CONSTRAINT ck_event_trigger_timing_blackout_start CHECK (blackout_start_minute BETWEEN 0 AND 105),
    blackout_end_minute INTEGER NOT NULL DEFAULT 180
        CONSTRAINT ck_event_trigger_timing_blackout_end CHECK (blackout_end_minute BETWEEN 180 AND 360),
    guard_start_minute INTEGER NOT NULL DEFAULT 45
        CONSTRAINT ck_event_trigger_timing_guard_start CHECK (guard_start_minute BETWEEN 30 AND 45),
    quiet_debounce_seconds INTEGER NOT NULL DEFAULT 90
        CONSTRAINT ck_event_trigger_timing_quiet CHECK (quiet_debounce_seconds BETWEEN 90 AND 600),
    max_debounce_wait_seconds INTEGER NOT NULL DEFAULT 600
        CONSTRAINT ck_event_trigger_timing_max_wait CHECK (max_debounce_wait_seconds BETWEEN 600 AND 3600),
    unit_cooldown_seconds INTEGER NOT NULL DEFAULT 600
        CONSTRAINT ck_event_trigger_timing_cooldown CHECK (unit_cooldown_seconds BETWEEN 600 AND 7200),
    unit_hourly_cap INTEGER NOT NULL DEFAULT 6
        CONSTRAINT ck_event_trigger_timing_unit_cap CHECK (unit_hourly_cap BETWEEN 1 AND 6),
    fleet_hourly_cap INTEGER NOT NULL DEFAULT 30
        CONSTRAINT ck_event_trigger_timing_fleet_cap CHECK (fleet_hourly_cap BETWEEN 1 AND 30),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_event_trigger_timing_wait_pair CHECK (max_debounce_wait_seconds >= quiet_debounce_seconds),
    CONSTRAINT ck_event_trigger_timing_cap_pair CHECK (fleet_hourly_cap >= unit_hourly_cap)
);
COMMENT ON TABLE event_trigger_timing_setting IS
    'Event-triggered policy collection timing (PO rule 2026-12-02 01:00): one row; each value is a whole number inside its safe envelope, whose loosest end is the shipped value (blackout 01:45 to 03:00, guard from minute 45, quiet debounce 90 s, maximum wait 10 min, cooldown 10 min, 6 per unit and 30 fleet-wide per hour). No row = the shipped values. Changed only through the audited security_admin path; tighten-only.';
COMMENT ON COLUMN event_trigger_timing_setting.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

-- Classified before the first row is written, so no audit row ever carries the text of a reason or an actor.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_trigger_timing_setting', 'reason', 2, 'operator free text (event trigger timing reason)'),
    ('event_trigger_timing_setting', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS trg_audit_event_trigger_timing_setting ON event_trigger_timing_setting;
CREATE TRIGGER trg_audit_event_trigger_timing_setting
    AFTER INSERT OR UPDATE OR DELETE ON event_trigger_timing_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('setting_id');

GRANT SELECT, INSERT, UPDATE ON event_trigger_timing_setting TO ui2_app;

-- Only the service role reads and changes this table (the intake sink, the submit decision and the settings routes run there).
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.event_trigger_timing_setting TO ui2_service;
    END IF;
END
$grants$;
