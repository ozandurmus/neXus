-- Zone matrix snapshot staleness threshold as an operator setting (docs/design/ZONE_MATRIX_CONTRACT.md section 5.9,
-- section 6.2 item 9, Amendment 2026-11-23; PO rule 2026-12-02 "configurable, not constant").
-- One row. staleness_hours NULL means "no value set": the product then uses the labelled interim 24 hours (PO 2026-11-23)
-- and never presents it as the bank's value. A set value is an operator's (security_admin), 1 to 720 hours.
-- Audit: like log_detection_settings (V272) the table carries trg_audit_zone_matrix_settings; the write route sets
-- app.actor_fingerprint / app.action_id. Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING,
-- drop-then-create), so the dry run can run the file twice inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V311_zone_matrix_settings', true);
SELECT set_config('app.action_id', 'zone_matrix_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS zone_matrix_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    staleness_hours INTEGER CHECK (staleness_hours IS NULL OR staleness_hours BETWEEN 1 AND 720),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE zone_matrix_settings IS
    'Zone matrix operator settings (one row). staleness_hours NULL = no value set = the interim 24 hours of the 2026-11-23 amendment; a value is set by a security_admin, 1 to 720 hours.';

GRANT SELECT, INSERT, UPDATE, DELETE ON zone_matrix_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_zone_matrix_settings ON zone_matrix_settings;
CREATE TRIGGER trg_audit_zone_matrix_settings
    AFTER INSERT OR UPDATE OR DELETE ON zone_matrix_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V261 / V272 pattern): the settings route and the summary read run in ui2-service.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'zone_matrix_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO zone_matrix_settings(settings_id, staleness_hours, updated_by) VALUES ('default', NULL, 'zone-matrix-migration')
ON CONFLICT (settings_id) DO NOTHING;
