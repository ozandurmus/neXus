-- V315 -- the Changes screen's "newest read is stale after" window as a security_admin setting (PO rule 2026-12-02 01:00: an
-- operational value an operator may need to change is a runtime setting with a screen and a CLI, audited, validated, with a safe
-- default). Before this the window was a constant of the change feed service (two days). One singleton row holds the hours; the
-- default (48) is today's behaviour. Background: docs/design/CONFIGURATION_CHANGE_TRACKING_CONTRACT_DRAFT_2026_12_01.md (DRAFT, no authority).
--   change_feed_settings  one row: stale_after_hours, 6 to 720; updated_at / updated_by are written by an operator only (the seed leaves
--                         updated_by empty, which is how the service tells the default from an operator's value).
-- Audit (like V272 log_detection_settings): the table carries trg_audit_change_feed_settings; a write names the actor and the action
-- (change_feed_settings_write). Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so the
-- dry run can run the file twice inside one rolled-back transaction.
--
-- Dry run (scratch database or transaction; never on a live one without the rollback):
--   BEGIN;
--   \i V315__change_feed_settings.sql
--   \i V315__change_feed_settings.sql
--   SELECT settings_id, stale_after_hours, updated_by FROM change_feed_settings;   -- one row: default, 48, NULL
--   SELECT count(*) FROM audit_log WHERE table_name = 'change_feed_settings';        -- the seed insert, once
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V315_change_feed_settings', true);
SELECT set_config('app.action_id', 'change_feed_settings_by_migration', true);

CREATE TABLE IF NOT EXISTS change_feed_settings (
    settings_id TEXT PRIMARY KEY CHECK (settings_id = 'default'),
    stale_after_hours INTEGER NOT NULL DEFAULT 48 CHECK (stale_after_hours BETWEEN 6 AND 720),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
);
COMMENT ON TABLE change_feed_settings IS
    'Operations > Change feed: how many hours the newest successful configuration read of a device may age before the Changes screen names it as possibly hiding changes. One row; the seed (48 hours, updated_by empty) is the default.';
COMMENT ON COLUMN change_feed_settings.stale_after_hours IS 'Whole hours, 6 to 720; default 48 (the daily configuration read runs at 00:00).';
COMMENT ON COLUMN change_feed_settings.updated_by IS 'Actor fingerprint of the operator who last stored the value; empty on the seed row.';

GRANT SELECT, INSERT, UPDATE, DELETE ON change_feed_settings TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_change_feed_settings ON change_feed_settings;
CREATE TRIGGER trg_audit_change_feed_settings
    AFTER INSERT OR UPDATE OR DELETE ON change_feed_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('settings_id');

-- Module-role grants (the V242 / V272 pattern): the change feed read routes run in ui2-service, which reads the row and
-- writes it from its one settings route. No other module role touches it.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'change_feed_settings')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The single settings row is seeded after its trigger exists, so the audit log records where the default came from.
INSERT INTO change_feed_settings(settings_id, stale_after_hours) VALUES ('default', 48)
ON CONFLICT (settings_id) DO NOTHING;
