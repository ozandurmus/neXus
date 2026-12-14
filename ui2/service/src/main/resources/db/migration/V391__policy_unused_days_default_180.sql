-- V391 -- Policy Insights S3: the installation "unused for N days" setting defaults to 180 days (backlog
-- policy_insights_p3__s3_server_default; PO decision D3 of 2026-12-09, docs/design/POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md
-- section 4 step S3 and section 6 row D3: "the installation setting is the single default, set to 180 days; view pills override per
-- view"). V364 created policy_schedule_settings.unused_days with the default 90 (the NSPM wave 1 hygiene decision of 2026-10-09);
-- this file replaces only that default. Hygiene, Insights, the fleet summary and the CLI then start from one number.
--
-- The value stays an audited security_admin setting (PO rule 2026-12-02 01:00): the range 1 to 3650, the screen and the CLI are
-- not touched.
--
-- (a) The column default becomes 180: a row inserted without a value, and a fresh database, start at 180.
-- (b) The stored row moves to 180 only when it is the untouched V364 default: unused_days = 90 and updated_by is null or names a
--     migration actor (the V360 seed 'policy-schedule-settings-migration', or a 'migration:...' fingerprint). A row an operator
--     wrote, whatever the value (including a deliberate 90), has an operator in updated_by and keeps its value. updated_at and
--     updated_by are left as they are, so the row still reads as untouched and the second run changes nothing.
--
-- Audit: the V360 trigger trg_audit_policy_schedule_settings records the change under the actor and action id set below.
-- Expand only: an older image reads the same column; it simply sees 180 where it expected 90 (it has no 90 literal in its SQL).
-- Repeatable: SET DEFAULT is idempotent and the UPDATE matches nothing the second time, so a dry run can run the file twice:
--   BEGIN;
--   \i V391__policy_unused_days_default_180.sql
--   \i V391__policy_unused_days_default_180.sql
--   SELECT unused_days, updated_by FROM policy_schedule_settings;   -- 180 and the old updated_by on an untouched installation
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V391_policy_unused_days_default_180', true);
-- A separate action id, so the audit rows of the V360 seed ('policy_schedule_settings_by_migration') stay countable on their own.
SELECT set_config('app.action_id', 'policy_schedule_settings_default_change_by_migration', true);

ALTER TABLE policy_schedule_settings ALTER COLUMN unused_days SET DEFAULT 180;

UPDATE policy_schedule_settings
   SET unused_days = 180
 WHERE settings_id = 'default'
   AND unused_days = 90
   AND (updated_by IS NULL OR updated_by = 'policy-schedule-settings-migration' OR updated_by LIKE 'migration:%');

COMMENT ON TABLE policy_schedule_settings IS
    'Policy schedule, hygiene and snapshot freshness settings, one row. expiring_horizon_days (default 14, 1 to 90): a schedule whose end lies within this many days is shown as expiring; an ended schedule is expired whatever the value. unused_days (default 180, 1 to 3650): a rule without a hit for this many days is shown as unused. snapshot_stale_hours (default 24, 1 to 168) and snapshot_old_days (default 7, 1 to 90): a stored policy snapshot older than this is shown as stale, and older than this as old.';
