-- V359 -- Reports: how long generated report files stay available is a runtime setting (REPORTS_R1_CONTRACT.md A3,
-- amendment 2026-12-05; PO rule of 2026-12-02 01:00: retention days are settings, not constants).
-- One row, seeded with 30 days -- exactly the value that was fixed before -- so nothing changes until a security_admin sets
-- another value (PUT /api/v2/reports/settings or the CLI report-settings-set). The value applies to reports generated after
-- the change: report_run.expires_at and backup_artefact.expires_at of a stored report are never rewritten, and the retention
-- pruner deletes by each file's own expiry (V190). Like log_detection_settings (V272), the row is audited by trg_audit_*.
-- Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file
-- twice inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V359_report_settings_retention_days', true);
SELECT set_config('app.action_id', 'report_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS report_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    retention_days INTEGER NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 365),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE report_settings IS
    'Reports settings, one row. retention_days: days a newly generated report file stays available (default 30, 1 to 365); files already stored keep the expiry they were created with.';

-- Audit classification: every column is audited in full (a number, a time, the opaque actor fingerprint of the writer, the
-- same classification as log_detection_settings.updated_by); AuditRedactionPolicyTest.AUDITED_IN_FULL lists them.

GRANT SELECT, INSERT, UPDATE, DELETE ON report_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_report_settings ON report_settings;
CREATE TRIGGER trg_audit_report_settings
    AFTER INSERT OR UPDATE OR DELETE ON report_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grant (the V242 / V272 pattern): reports are built, stored and read in ui2-service; nothing else touches the row.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'report_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- Seeded after the trigger exists, so the audit log records where the default came from.
INSERT INTO report_settings(settings_id, retention_days, updated_by) VALUES ('default', 30, 'report-settings-migration')
ON CONFLICT (settings_id) DO NOTHING;
