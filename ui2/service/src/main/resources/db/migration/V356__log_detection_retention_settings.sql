-- V356 -- the retention ages of the log detection engine become operator settings.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 8.5 (retention PROVISIONAL: event counts 30 days then daily roll-ups; findings,
-- roll-ups, coverage and finding actions 180 days; an OPEN finding is kept) and the PO rule of 2026-12-02 01:00 (an operational
-- value an operator may need to change is a runtime setting with a screen and a CLI, security_admin, audited, validated, with a
-- safe default). Until now the two ages were compiled constants (30 and 180), so changing them needed a release.
--
-- log_detection_settings gains two NOT NULL columns with the contract defaults, so the singleton row (and an image that does not
-- know the columns) keeps today's behaviour: same row, same audit trigger (trg_audit_log_detection_settings, V272), same
-- security_admin write action (log_detection_settings_write). Only the technical range is enforced here; it protects the readers:
--   retention_event_count_days   default 30,  14..90    event counts older than this are rolled up to one row per day
--                                                        (the layer B baseline reads 28 days, and a rolled day is still read
--                                                        from the daily table, so the age is at least 14)
--   retention_keep_days          default 180, 90..730   findings, roll-ups, coverage and finding actions older than this are
--                                                        removed; an OPEN finding is kept (the list reads at most 180 days: a
--                                                        list that asks for more than is kept simply returns less)
-- plus retention_event_count_days <= retention_keep_days. No retention semantics change, only the two numbers.
-- Every statement is repeatable (IF NOT EXISTS, guarded DO block), so the dry run can run the file twice inside one rolled-back
-- transaction:
--   BEGIN; \i V356__log_detection_retention_settings.sql; \i V356__log_detection_retention_settings.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V356_log_detection_retention_settings', true);
SELECT set_config('app.action_id', 'log_detection_retention_settings_by_migration', true);

-- One statement, so the ACCESS EXCLUSIVE lock on the one-row table is taken once.
ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS retention_event_count_days INTEGER NOT NULL DEFAULT 30
        CONSTRAINT log_detection_settings_retention_event_count_days_check CHECK (retention_event_count_days BETWEEN 14 AND 90),
    ADD COLUMN IF NOT EXISTS retention_keep_days INTEGER NOT NULL DEFAULT 180
        CONSTRAINT log_detection_settings_retention_keep_days_check CHECK (retention_keep_days BETWEEN 90 AND 730);

COMMENT ON COLUMN log_detection_settings.retention_event_count_days IS
    'Retention (design section 8.5, PROVISIONAL): log_event_count rows of a device-local day older than this many days are rolled up to log_event_count_daily. Default 30, 14..90; not above retention_keep_days.';
COMMENT ON COLUMN log_detection_settings.retention_keep_days IS
    'Retention (design section 8.5, PROVISIONAL): roll-ups, coverage, findings and finding actions older than this many days are removed; an OPEN finding is kept. Default 180, 90..730.';

-- The cross-column check is added NOT VALID (MigrationAdditiveFenceTest): the one existing row holds the defaults (30 <= 180), and
-- a NOT VALID check is enforced on every insert and update from the moment it exists. The DO block makes the statement repeatable.
DO $checks$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.log_detection_settings'::regclass
            AND conname = 'log_detection_settings_retention_roll_le_keep_check') THEN
        ALTER TABLE log_detection_settings ADD CONSTRAINT log_detection_settings_retention_roll_le_keep_check
            CHECK (retention_event_count_days <= retention_keep_days) NOT VALID;
    END IF;
END
$checks$;
