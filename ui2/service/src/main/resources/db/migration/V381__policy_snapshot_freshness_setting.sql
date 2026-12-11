-- V381 -- Policy: "a stored policy snapshot is stale after 24 hours and old after 7 days" become operator settings beside the
-- expiring horizon and the unused threshold (backlog policy_collection_gaps__snapshot_freshness_setting; PO rule 2026-12-02 01:00:
-- an operational value an operator may need to change is a runtime setting with a screen and CLI, security_admin, audited,
-- validated, with a safe default). Before this the two numbers were the constants STALE_AFTER_HOURS = 24 and OLD_AFTER_DAYS = 7
-- of the Policy screens (header chip, container list, Hygiene fleet count, Lookup, Insights, Rule usage, Duplicate sets).
--
-- Two new columns on the V360 one-row table, both defaulting to the shipped numbers so nothing changes until an operator edits them:
--   snapshot_stale_hours INTEGER default 24, allowed 1 to 168 (one hour to one week);
--   snapshot_old_days    INTEGER default 7,  allowed 1 to 90.
-- The ranges are engineering defaults. The relation between the two (old, in days x 24, must be greater than stale, in hours) is a
-- cross rule checked by the service before anything is stored, not a CHECK, so an older image that never writes these columns keeps
-- working. The values only decide how a stored snapshot's age is worded and coloured; nothing derived from them is stored.
--
-- Audit: the V360 trigger trg_audit_policy_schedule_settings already captures every column of the row, so each change records
-- actor, time and the old and new value. The statements are repeatable (ADD COLUMN IF NOT EXISTS with its CHECK in the column
-- definition), so a dry run can run the file twice inside one rolled-back transaction:
--   BEGIN;
--   \i V381__policy_snapshot_freshness_setting.sql
--   \i V381__policy_snapshot_freshness_setting.sql
--   SELECT snapshot_stale_hours, snapshot_old_days FROM policy_schedule_settings;   -- 24, 7 on a fresh database
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V381_policy_snapshot_freshness_setting', true);
SELECT set_config('app.action_id', 'policy_schedule_settings_by_migration', true);

-- The CHECKs are part of the column definitions: the migration stays additive (expand only) for an older image, and IF NOT EXISTS
-- keeps each statement repeatable.
ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS snapshot_stale_hours INTEGER NOT NULL DEFAULT 24
    CONSTRAINT ck_policy_schedule_settings_snapshot_stale_hours CHECK (snapshot_stale_hours BETWEEN 1 AND 168);
ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS snapshot_old_days INTEGER NOT NULL DEFAULT 7
    CONSTRAINT ck_policy_schedule_settings_snapshot_old_days CHECK (snapshot_old_days BETWEEN 1 AND 90);

COMMENT ON COLUMN policy_schedule_settings.snapshot_stale_hours IS
    'A stored policy snapshot older than this many hours is shown as stale (default 24, 1 to 168). Must be smaller than snapshot_old_days x 24 (checked by the service).';
COMMENT ON COLUMN policy_schedule_settings.snapshot_old_days IS
    'A stored policy snapshot older than this many days is shown as old (default 7, 1 to 90). Must be greater than snapshot_stale_hours / 24 (checked by the service).';
COMMENT ON TABLE policy_schedule_settings IS
    'Policy schedule, hygiene and snapshot freshness settings, one row. expiring_horizon_days (default 14, 1 to 90): a schedule whose end lies within this many days is shown as expiring; an ended schedule is expired whatever the value. unused_days (default 90, 1 to 3650): a rule without a hit for this many days is shown as unused. snapshot_stale_hours (default 24, 1 to 168) and snapshot_old_days (default 7, 1 to 90): a stored policy snapshot older than this is shown as stale, and older than this as old.';
