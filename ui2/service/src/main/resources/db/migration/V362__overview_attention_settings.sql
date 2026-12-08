-- V362 -- Home attention list: the three thresholds that decide which devices the list names become operator settings
-- (backlog overview_attention__thresholds_as_settings; PO rule 2026-12-02 01:00: an operational value an operator may need to
-- change - thresholds, windows, limits - is a runtime setting with a screen and a CLI, security_admin, audited, validated, with
-- a safe default). Before this they were constants of the Home screen (attentionRules.ts). The defaults are today's behaviour
-- (docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md):
--   backup_stale_days   1 to 90, default 7:  a backup target whose newest backup is older than this many days is listed.
--   license_soon_days   1 to 59, default 30: a license or subscription that ends within this many days is listed as "soon". The
--                       "watch" band is "soon + 1 to 60 days"; the 60 is the Lifecycle screen's own "within 60 days" window and is
--                       not a setting, so the upper bound 59 keeps the Home row and its Lifecycle drill-down consistent.
--   change_window_days  1 to 31, default 7:  how many days back the Home list looks for changes without a known actor (31 is the
--                       longest range the change feed was built for, V358).
-- Whole days only. One row; nothing derived from the values is stored: the screen computes every answer at read time and prints
-- the number it used.
--
-- Audit (like V272 / V360): the operator-written row carries trg_audit_overview_attention_settings, so each change records actor,
-- time and the old and new value. The statements are repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so a
-- dry run can run the file twice inside one rolled-back transaction.
-- Dry run (scratch database or transaction; never on a live one without the rollback):
--   BEGIN;
--   \i V362__overview_attention_settings.sql
--   \i V362__overview_attention_settings.sql
--   SELECT backup_stale_days, license_soon_days, change_window_days FROM overview_attention_settings;   -- 7, 30, 7
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V362_overview_attention_settings', true);
SELECT set_config('app.action_id', 'overview_attention_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS overview_attention_settings (
    settings_id TEXT PRIMARY KEY CONSTRAINT ck_overview_attention_settings_id CHECK (settings_id = 'default'),
    backup_stale_days INTEGER NOT NULL DEFAULT 7
        CONSTRAINT ck_overview_attention_backup_stale_days CHECK (backup_stale_days BETWEEN 1 AND 90),
    license_soon_days INTEGER NOT NULL DEFAULT 30
        CONSTRAINT ck_overview_attention_license_soon_days CHECK (license_soon_days BETWEEN 1 AND 59),
    change_window_days INTEGER NOT NULL DEFAULT 7
        CONSTRAINT ck_overview_attention_change_window_days CHECK (change_window_days BETWEEN 1 AND 31),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE overview_attention_settings IS
    'Home attention list thresholds, one row. backup_stale_days (default 7, 1 to 90): a backup newer than this is fresh; license_soon_days (default 30, 1 to 59): a license ending within this many days is listed as soon; change_window_days (default 7, 1 to 31): look-back of the unknown-actor change row.';

GRANT SELECT, INSERT, UPDATE, DELETE ON overview_attention_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_overview_attention_settings ON overview_attention_settings;
CREATE TRIGGER trg_audit_overview_attention_settings
    AFTER INSERT OR UPDATE OR DELETE ON overview_attention_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V261 / V272 / V360 pattern): the read and write routes run in ui2-service.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'overview_attention_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single settings row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO overview_attention_settings(settings_id, backup_stale_days, license_soon_days, change_window_days, updated_by)
VALUES ('default', 7, 30, 7, 'overview-attention-settings-migration')
ON CONFLICT (settings_id) DO NOTHING;
