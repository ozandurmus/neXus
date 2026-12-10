-- V380 -- event trigger status: after how many silent days a source gets the informational notice is a stored setting
-- (PO decision record 2026-11-26 Q4: N = 14, informational; PO rule 2026-12-02 01:00 "configurable, not constant").
-- Authority: docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md (FROZEN) Q4 and
-- docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md (RATIFIED) section 2.1.
--   event_trigger_silence_setting: a singleton (singleton = TRUE). silence_days is 1 to 90. Both directions are allowed: the
--   value only changes an informational line (PO 2026-11-18 "warn, do not refuse"); the service answers a value above 30 with
--   a plain warning. No row means the default, 14 days (today's value).
--   The reason (8-500 characters) and the actor are kept like event_intake_counter_setting (V327): tier-2 redacted in the
--   audit log; the number of days is audited in full.
-- Written only through the audited security_admin path (trg_audit_event_trigger_silence_setting, so the audit screen's
-- presentation allowlist applies: silence_days is shown in full, the reason and the actor stay tier-2 redacted). No job, gate row, command or
-- device access is involved.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V380__event_trigger_silence_setting.sql; \i V380__event_trigger_silence_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V380_event_trigger_silence_setting', true);
SELECT set_config('app.action_id', 'event_trigger_silence_setting_by_migration', true);

CREATE TABLE IF NOT EXISTS event_trigger_silence_setting (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    silence_days INTEGER NOT NULL DEFAULT 14 CONSTRAINT event_trigger_silence_setting_days_check CHECK (silence_days BETWEEN 1 AND 90),
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE event_trigger_silence_setting IS
    'After how many days without a policy-install event the Event trigger status shows its informational notice (PO record 2026-11-26 Q4, PO rule 2026-12-02 01:00): one row; silence_days 1 to 90. No row = 14 days. Changed only through the audited security_admin path.';
COMMENT ON COLUMN event_trigger_silence_setting.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

-- Classified before the first row is written, so no audit row ever carries the text of a reason or an actor.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_trigger_silence_setting', 'reason', 2, 'operator free text (silent-source notice setting reason)'),
    ('event_trigger_silence_setting', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS trg_audit_event_trigger_silence_setting ON event_trigger_silence_setting;
CREATE TRIGGER trg_audit_event_trigger_silence_setting
    AFTER INSERT OR UPDATE OR DELETE ON event_trigger_silence_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('singleton');

GRANT SELECT, INSERT, UPDATE ON event_trigger_silence_setting TO ui2_app;

-- Only the service role reads and changes this table (the status read and the settings routes run there).
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.event_trigger_silence_setting TO ui2_service;
    END IF;
END
$grants$;
