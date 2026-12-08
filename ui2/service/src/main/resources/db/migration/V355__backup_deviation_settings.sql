-- Backups "major configuration changes" window as an operator setting (PO rule 2026-12-02 "configurable, not constant").
-- GET /api/v2/backups/deviations compared stored configuration runs inside a constant 7-day window; the window is now the
-- number of days in this one row, 1 to 30, default 7 (so the default reproduces the old behaviour exactly). The upper bound
-- is the stored-run history the comparison can rely on: configuration archives are kept 30 days by default (V164, PO
-- decision 2026-10-18). No device command, no new collection frequency: this only changes how far back already stored
-- configuration runs are compared.
-- Audit: like log_detection_settings (V272) the table carries trg_audit_backup_deviation_settings; the write route sets
-- app.actor_fingerprint / app.action_id (backup_deviation_settings_write). Every statement is repeatable (IF NOT EXISTS,
-- ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V355__backup_deviation_settings.sql; \i V355__backup_deviation_settings.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V355_backup_deviation_settings', true);
SELECT set_config('app.action_id', 'backup_deviation_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS backup_deviation_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    window_days INTEGER NOT NULL DEFAULT 7 CHECK (window_days BETWEEN 1 AND 30),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE backup_deviation_settings IS
    'Backups major-change window (one row): the days of stored configuration runs the Active major deviations card compares, 1 to 30, default 7; set by a security_admin.';

GRANT SELECT, INSERT, UPDATE, DELETE ON backup_deviation_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_backup_deviation_settings ON backup_deviation_settings;
CREATE TRIGGER trg_audit_backup_deviation_settings
    AFTER INSERT OR UPDATE OR DELETE ON backup_deviation_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V261 / V272 pattern): the settings route and the deviations read run in ui2-service.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'backup_deviation_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO backup_deviation_settings(settings_id, window_days, updated_by) VALUES ('default', 7, 'backup-deviation-migration')
ON CONFLICT (settings_id) DO NOTHING;
