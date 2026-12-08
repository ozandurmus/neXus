-- V338: Script Execution settings (SCRIPT_EXECUTION_CONTRACT.md section 4 item 3, "Configurable later; 30 days is the
-- default"; PO 2026-12-02 01:00 configurable-not-constant rule: runtime settings with a screen and a CLI, security_admin,
-- audited, validated). One row, like log_detection_settings (V272): how many days a run's captured output is kept
-- before the hourly pruner clears it and the run detail says "Output expired". 30 is the default, 1 to 365 is the range.
-- The audit trigger records every write with the actor and action id; the seed names its own origin. Every statement is
-- repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file twice in one
-- rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V310_script_execution_settings', true);
SELECT set_config('app.action_id', 'script_execution_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS script_execution_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    output_retention_days INTEGER NOT NULL DEFAULT 30 CHECK (output_retention_days BETWEEN 1 AND 365),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE script_execution_settings IS
    'Script Execution operator settings (one row). output_retention_days: days a run''s captured output (artefact and output_tail) is kept; default 30, 1 to 365; read by the hourly output pruner, the run list and the download refusal.';

GRANT SELECT, INSERT, UPDATE ON script_execution_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_script_execution_settings ON script_execution_settings;
CREATE TRIGGER trg_audit_script_execution_settings
    AFTER INSERT OR UPDATE OR DELETE ON script_execution_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V258 / V272 pattern): the routes and the pruner's run list read and write it in
-- ui2-service; the scheduler's hourly pruner pass reads it. Nothing else touches it.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'script_execution_settings'),
        ('ui2_scheduler', 'SELECT', 'script_execution_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single settings row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO script_execution_settings(settings_id, output_retention_days, updated_by)
VALUES ('default', 30, 'script-execution-settings-migration')
ON CONFLICT (settings_id) DO NOTHING;
