-- V325 -- direct Check Point syslog feed: how long the durable events and idle scopes are kept is a stored setting (PO 2026-12-05).
-- Authority: PO rule 2026-12-02 01:00 ("retention days are settings, not constants": security_admin, audited, validated, safe
-- default) and docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md section 4.1 (90 days is the ceiling, already shipped by
-- V323). event_intake_retention_setting is a singleton row; no row means the default of 90 days.
--   event_retention_days: 2 to 90. 90 is the ceiling (a longer window needs a PO decision); 2 is the floor, because the 24 h
--   duplicate rule reads yesterday's stored rows and a window below two days would make it blind.
-- The reason (8-500 characters) and the actor are kept like event_intake_listener_setting; both are tier-2 redacted in the audit
-- log, the day count is audited in full. Written only through the audited path (tr_audit_*). No job, command or device access.
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V325__event_intake_retention_setting.sql; \i V325__event_intake_retention_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V325_event_intake_retention_setting', true);
SELECT set_config('app.action_id', 'event_intake_retention_setting_by_migration', true);

CREATE TABLE IF NOT EXISTS event_intake_retention_setting (
    singleton BOOLEAN NOT NULL PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    event_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (event_retention_days BETWEEN 2 AND 90),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500)
);
COMMENT ON TABLE event_intake_retention_setting IS
    'How many days the durable direct-syslog events and idle scopes are kept (PO rule 2026-12-02): one row, 2 to 90 days, no row = 90. Changed only through the audited security_admin path.';
COMMENT ON COLUMN event_intake_retention_setting.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

-- Classified before the first row is written, so no audit row ever carries the text of a reason or an actor.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_intake_retention_setting', 'reason', 2, 'operator free text (event retention setting reason)'),
    ('event_intake_retention_setting', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_event_intake_retention_setting ON event_intake_retention_setting;
CREATE TRIGGER tr_audit_event_intake_retention_setting
    AFTER INSERT OR UPDATE OR DELETE ON event_intake_retention_setting
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('singleton');

GRANT SELECT, INSERT, UPDATE ON event_intake_retention_setting TO ui2_app;

DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.event_intake_retention_setting TO ui2_service;
    END IF;
END
$grants$;
