-- Zone matrix: how long a finding resolved by a version change stays listed becomes an operator setting
-- (docs/design/ZONE_MATRIX_CONTRACT.md sections 3.5 and 7.2, Amendment 2026-12-09; PO rule 2026-12-02 01:00
-- "configurable, not constant"). One more column on the one row of zone_matrix_settings (V339).
-- resolved_window_days NULL means "no value set": the product then uses the shipped default of 7 days and prints it as the
-- default. A set value is an operator's (security_admin), 1 to 90 days. The range is an engineering range, not a bank value:
-- one day is the finest grain the tabs print, and 90 days is the longest the stored resolved findings stay meaningful for a
-- quarter-long look back.
-- Audit: the table already carries trg_audit_zone_matrix_settings (V339), which captures every column; the write route sets
-- app.actor_fingerprint / app.action_id. The statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice
-- inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V374_zone_matrix_resolved_window', true);
SELECT set_config('app.action_id', 'zone_matrix_settings_by_migration', true);

ALTER TABLE zone_matrix_settings
    ADD COLUMN IF NOT EXISTS resolved_window_days INTEGER
        CHECK (resolved_window_days IS NULL OR resolved_window_days BETWEEN 1 AND 90);

COMMENT ON COLUMN zone_matrix_settings.resolved_window_days IS
    'Days a finding resolved by a matrix version change stays on the Violations and Versions tabs, in the stored summary and in the evidence report sentence. NULL = no value set = the default 7 days; a value is set by a security_admin, 1 to 90 days.';
