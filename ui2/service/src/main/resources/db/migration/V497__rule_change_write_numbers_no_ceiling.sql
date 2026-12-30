-- barrier-release: V497 widens two CHECKs (rule_change_daily_limit) by values only new code writes; no table, column, grant or function changes and an older image keeps working on this schema.
-- V497 -- Rule changes: the two numbers of a manager (new rules a day, new rules in one job) only warn (PO 2026-12-29,
-- the same for Check Point and Palo Alto). V474 and V475 capped them at 10000 and 100, which mattered only while the
-- numbers refused. They stay 1 or more; the INTEGER column is the technical limit. Storage only; no device command.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V497_rule_change_write_numbers_no_ceiling', true);
SELECT set_config('app.action_id', 'rule_change_write_numbers_migration', true);

ALTER TABLE rule_change_daily_limit DROP CONSTRAINT IF EXISTS rule_change_daily_limit_new_rules_per_day_check;
ALTER TABLE rule_change_daily_limit ADD CONSTRAINT rule_change_daily_limit_new_rules_per_day_check
    CHECK (new_rules_per_day >= 1);
ALTER TABLE rule_change_daily_limit DROP CONSTRAINT IF EXISTS rule_change_daily_limit_new_rules_per_job_check;
ALTER TABLE rule_change_daily_limit ADD CONSTRAINT rule_change_daily_limit_new_rules_per_job_check
    CHECK (new_rules_per_job >= 1);
