-- V313 -- ACI cutover assessment flow retention becomes an operator setting (default 90 days).
-- Authority: docs/design/PO_DECISION_RECORD_2026_11_14_ACI_SEGMENTATION_SUPPORT.md (RATIFIED) item 5 / Q7 ("90 days for flows
-- and watch records; verdicts kept with their segment"), docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md section 4.8
-- ("per bank decision; proposed 90 days"), and the PO rule of 2026-12-02 01:00: retention days are runtime settings with a
-- screen and a CLI, security_admin, audited, validated -- never a constant.
-- One singleton row. flow_retention_days is how old an assessment must be before the hourly pass removes its flow and
-- missing-rule rows (the assessment, its verdict and its counts are never removed); retention_enabled is the stored switch
-- of that pass (the deployment property stays the hard off). The row is read by the service with a short cache and the
-- defaults (90, on) apply when it cannot be read. The values are numbers and a switch: nothing here is an identity or a secret,
-- so every column is audited in full (AuditPresentationAllowlist), exactly like log_detection_settings in V272.
-- Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file
-- twice inside one rolled-back transaction:
--   BEGIN; \i V313__cutover_flow_retention_setting.sql; \i V313__cutover_flow_retention_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V313_cutover_flow_retention_setting', true);
SELECT set_config('app.action_id', 'cutover_flow_retention_setting_by_migration', true);

CREATE TABLE IF NOT EXISTS cutover_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    flow_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (flow_retention_days BETWEEN 7 AND 1825),
    retention_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE cutover_settings IS
    'Cutover runtime settings, one row. flow_retention_days: assessments older than this lose their flow rows at the next hourly pass (verdicts and counts stay); retention_enabled=false stops that pass (the deployment property is the hard off).';

GRANT SELECT, INSERT, UPDATE, DELETE ON cutover_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_cutover_settings ON cutover_settings;
CREATE TRIGGER trg_audit_cutover_settings
    AFTER INSERT OR UPDATE OR DELETE ON cutover_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grant (the V242 / V261 pattern): the cutover routes and the retention pass run in ui2-service; nobody deletes the row.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'cutover_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO cutover_settings(settings_id, flow_retention_days, retention_enabled, updated_by)
VALUES ('default', 90, TRUE, 'cutover-retention-migration')
ON CONFLICT (settings_id) DO NOTHING;
