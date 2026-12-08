-- V358 -- the Changes screen's default range, longest range and failed-read look-back join the stale-read window on the one
-- change_feed_settings row (PO rule 2026-12-02 01:00: an operational value an operator may need to change is a runtime setting with
-- a screen and a CLI, audited, validated, with a safe default). Before this the three were constants of the change feed service.
-- The defaults are today's behaviour. Background: docs/design/CONFIGURATION_CHANGE_TRACKING_CONTRACT_DRAFT_2026_12_01.md (DRAFT, no authority).
--   default_range_hours    1 to 168, default 24: the range of a feed request that has no "from".
--   max_range_days         1 to 31, default 31: the longest range a request may span. 31 days is the size the feed was built and
--                          tested for (its chunk and job caps); the setting may shorten it, a longer range needs its own measurement.
--   failure_lookback_days  1 to 31, default 7: how far back failed configuration jobs are looked for.
-- No new table and no new trigger: trg_audit_change_feed_settings (V354) already records a write with its actor and action
-- (change_feed_settings_write). Every statement is repeatable (ADD COLUMN IF NOT EXISTS), so the dry run can run the file twice
-- inside one rolled-back transaction; existing rows (the seed, an operator's value) take the column defaults.
--
-- Dry run (scratch database or transaction; never on a live one without the rollback):
--   BEGIN;
--   \i V358__change_feed_range_settings.sql
--   \i V358__change_feed_range_settings.sql
--   SELECT stale_after_hours, default_range_hours, max_range_days, failure_lookback_days FROM change_feed_settings;   -- 48, 24, 31, 7
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V358_change_feed_range_settings', true);
SELECT set_config('app.action_id', 'change_feed_settings_by_migration', true);

ALTER TABLE change_feed_settings
    ADD COLUMN IF NOT EXISTS default_range_hours INTEGER NOT NULL DEFAULT 24 CHECK (default_range_hours BETWEEN 1 AND 168),
    ADD COLUMN IF NOT EXISTS max_range_days INTEGER NOT NULL DEFAULT 31 CHECK (max_range_days BETWEEN 1 AND 31),
    ADD COLUMN IF NOT EXISTS failure_lookback_days INTEGER NOT NULL DEFAULT 7 CHECK (failure_lookback_days BETWEEN 1 AND 31);

COMMENT ON COLUMN change_feed_settings.default_range_hours IS 'Whole hours, 1 to 168; default 24: the range of a Changes feed request without a start. The service keeps it at or below max_range_days * 24.';
COMMENT ON COLUMN change_feed_settings.max_range_days IS 'Whole days, 1 to 31; default 31: the longest range a Changes feed request may span (31 days is the size the feed was built and tested for).';
COMMENT ON COLUMN change_feed_settings.failure_lookback_days IS 'Whole days, 1 to 31; default 7: how far back failed configuration jobs are looked for.';
