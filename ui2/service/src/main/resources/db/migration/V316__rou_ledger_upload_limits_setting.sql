-- V316 -- rule object usage ledger: the daily upload limits as an operator setting (docs/design/ROU_MEMORY_MEASUREMENT_2026_11_30.md,
-- RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md (FROZEN) ROU-L14; PO 2026-12-02 00:45 limits 10 000 000 rows and 1 GB per
-- file; PO rule 2026-12-02 01:00 "configurable, not constant").
-- One row. max_rows and max_bytes are the rows and the decompressed bytes allowed in ONE uploaded file of a ledger day; the compressed
-- limit is derived (a quarter of max_bytes) and is not stored. The defaults are the former constants. The CHECK ceilings are the largest
-- shapes the measurement record measured (20 000 000 rows, the 0.99 GB file): a value above them is refused because it is unmeasured,
-- not on policy grounds; raising beyond needs a new measurement and a migration. Lowering a limit never touches a stored day.
-- Audit: like log_detection_settings (V272) the table carries trg_audit_rou_ledger_settings; the write route sets
-- app.actor_fingerprint / app.action_id. Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING,
-- drop-then-create), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V316__rou_ledger_upload_limits_setting.sql \i V316__rou_ledger_upload_limits_setting.sql ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V316_rou_ledger_settings', true);
SELECT set_config('app.action_id', 'rou_ledger_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS rou_ledger_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    max_rows BIGINT NOT NULL DEFAULT 10000000 CHECK (max_rows BETWEEN 100000 AND 20000000),
    max_bytes BIGINT NOT NULL DEFAULT 1000000000 CHECK (max_bytes BETWEEN 10000000 AND 1000000000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE rou_ledger_settings IS
    'Rule object usage ledger operator settings (one row): rows and decompressed bytes allowed per uploaded file of a ledger day. Defaults 10000000 rows / 1000000000 bytes; the CHECK ceilings (20000000 rows, 1000000000 bytes) are the measured maxima, not a policy.';

GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_rou_ledger_settings ON rou_ledger_settings;
CREATE TRIGGER trg_audit_rou_ledger_settings
    AFTER INSERT OR UPDATE OR DELETE ON rou_ledger_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V261 / V272 pattern): the settings route, the summary and the day intake run in ui2-service.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'rou_ledger_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO rou_ledger_settings(settings_id, updated_by) VALUES ('default', 'rou-ledger-migration')
ON CONFLICT (settings_id) DO NOTHING;
