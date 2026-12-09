-- V364 -- Policy hygiene: the "unused for N days" threshold becomes an operator setting beside the expiring horizon
-- (backlog nspm_wave1_acceptance__unused_days_setting; PO rule 2026-12-02 01:00: an operational value an operator may need to
-- change is a runtime setting with a screen and CLI, security_admin, audited, validated, with a safe default). Before this the
-- value was the constant 90 in the policy routes, the fleet hygiene summary and the rule table preset.
--
-- One new column on the V360 one-row table: unused_days, default 90 (the value of the NSPM wave 1 hygiene decision, PO decision
-- record 2026-10-09, so nothing changes until an operator edits it), allowed 1 to 3650. The range is an engineering default: a
-- request parameter of a single policy read keeps its own, wider 1 to 36500 validation; the stored setting is the day count
-- every screen starts from. The value only decides how many days without a hit make a rule "unused"; the covered-days minimum of
-- the rule-usage evidence (D1 / ROU-L8) is a separate decision and is not touched. Nothing derived from the value is stored: every
-- answer computes "unused" at read time and states the number of days it used.
--
-- Audit: the V360 trigger trg_audit_policy_schedule_settings already captures every column of the row, so each change records
-- actor, time and the old and new value. The statements are repeatable (ADD COLUMN IF NOT EXISTS with its CHECK in the column definition), so a dry run
-- can run the file twice inside one rolled-back transaction:
--   BEGIN;
--   \i V364__policy_unused_days_setting.sql
--   \i V364__policy_unused_days_setting.sql
--   SELECT expiring_horizon_days, unused_days FROM policy_schedule_settings;   -- 14, 90 on a fresh database
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V364_policy_unused_days_setting', true);
SELECT set_config('app.action_id', 'policy_schedule_settings_by_migration', true);

-- The CHECK is part of the column definition: the migration stays additive (expand only) for an older image, and IF NOT EXISTS
-- keeps the whole statement repeatable.
ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS unused_days INTEGER NOT NULL DEFAULT 90
    CONSTRAINT ck_policy_schedule_settings_unused_days CHECK (unused_days BETWEEN 1 AND 3650);

COMMENT ON TABLE policy_schedule_settings IS
    'Policy schedule and hygiene settings, one row. expiring_horizon_days (default 14, 1 to 90): a schedule whose end lies within this many days is shown as expiring; an ended schedule is expired whatever the value. unused_days (default 90, 1 to 3650): a rule without a hit for this many days is shown as unused.';
