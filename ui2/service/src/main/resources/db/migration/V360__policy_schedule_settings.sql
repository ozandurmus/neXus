-- V360 -- Policy schedules: how many days ahead a schedule end counts as "expiring" (backlog
-- policy_collection_gaps__expiring_horizon_setting; PO rule 2026-12-02 01:00: an operational value an operator may need
-- to change is a runtime setting with a screen and CLI, security_admin, audited, validated, with a safe default).
--
-- One row, default 14 days (what the screens used while the value was a constant), allowed 1 to 90. The horizon only
-- decides how far ahead "expiring" looks; whether a schedule has already ended ("expired", including the 26 hour margin
-- for an unknown time zone) never depends on it. Nothing derived from the value is stored: every answer computes
-- "expiring" at read time and states the horizon it used.
--
-- Audit (like V272): the operator-written row carries trg_audit_policy_schedule_settings, so each change records actor,
-- time and the old and new value. The statements are repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create),
-- so a dry run can run the file twice inside one rolled-back transaction.
-- Dry-run in BEGIN/ROLLBACK on the live database before deploy.
SELECT set_config('app.actor_fingerprint', 'migration:V360_policy_schedule_settings', true);
SELECT set_config('app.action_id', 'policy_schedule_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS policy_schedule_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    expiring_horizon_days INTEGER NOT NULL DEFAULT 14 CHECK (expiring_horizon_days BETWEEN 1 AND 90),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE policy_schedule_settings IS
    'Policy schedule settings, one row. expiring_horizon_days (default 14, 1 to 90): a schedule whose end lies within this many days is shown as expiring; an ended schedule is expired whatever the value.';

GRANT SELECT, INSERT, UPDATE, DELETE ON policy_schedule_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_policy_schedule_settings ON policy_schedule_settings;
CREATE TRIGGER trg_audit_policy_schedule_settings
    AFTER INSERT OR UPDATE OR DELETE ON policy_schedule_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V261 / V272 pattern): the read routes and the policy screens run in ui2-service.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'policy_schedule_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single settings row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO policy_schedule_settings(settings_id, expiring_horizon_days, updated_by)
VALUES ('default', 14, 'policy-schedule-settings-migration')
ON CONFLICT (settings_id) DO NOTHING;
