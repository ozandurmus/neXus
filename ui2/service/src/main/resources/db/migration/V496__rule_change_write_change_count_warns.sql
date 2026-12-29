-- barrier-release: V496 widens one CHECK (rule_change_write.change_count) by values only new code writes; no table, column, grant or function changes and an older image keeps working on this schema.
-- V496 -- Rule changes: a number warns and never refuses a write job (PO 2026-12-28, "no limit; a warning is another
-- matter"; 2026-12-29, the same for Check Point and Palo Alto). V474 refused more than 100 changes in one job at the
-- table; the product now warns of it before approval. Storage only; no device command is sent by this migration.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V496_rule_change_write_change_count_warns', true);
SELECT set_config('app.action_id', 'rule_change_write_change_count_migration', true);

ALTER TABLE rule_change_write DROP CONSTRAINT IF EXISTS rule_change_write_change_count_check;
ALTER TABLE rule_change_write ADD CONSTRAINT rule_change_write_change_count_check CHECK (change_count >= 0);
