-- V390 -- the log detection expected window after a software upgrade or policy install becomes an operator setting.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 4.6: a layer B finding inside a software-upgrade or policy-install window is
-- labelled EXPECTED_WINDOW and capped at INFO; "Duration: 30 minutes after the event (PO 2026-11-30)". The PO rule 2026-12-02 01:00
-- "configurable, not constant": the 30 minutes were a compiled constant (EXPECTED_WINDOW_AFTER_EVENT) in the layer B evaluator, so the
-- shadow review could not widen the window without a release.
--
-- log_detection_settings gains one NOT NULL column with the shipped number as its default, so the singleton row (and an image
-- that does not know the column) keeps working and nothing visible changes until a security administrator edits it: same row,
-- same audit trigger (trg_audit_log_detection_settings, V272), same security_admin write action (log_detection_settings_write).
--   expected_window_minutes  default 30, 1..240   minutes after a software upgrade or policy install in which a layer B finding is EXPECTED_WINDOW
-- An engineering range, not a policy limit (the screen warns about the rest). A change applies only to evaluations made after it:
-- stored findings are never rewritten. The failover-run window is not affected (it is the run's own start and end).
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V390__log_expected_window_setting.sql; \i V390__log_expected_window_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V390_log_expected_window_setting', true);
SELECT set_config('app.action_id', 'log_expected_window_setting_by_migration', true);

ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS expected_window_minutes INTEGER NOT NULL DEFAULT 30
        CONSTRAINT log_detection_settings_expected_window_minutes_check CHECK (expected_window_minutes BETWEEN 1 AND 240);

COMMENT ON COLUMN log_detection_settings.expected_window_minutes IS
    'Minutes after a software upgrade or policy install in which a layer B finding is labelled EXPECTED_WINDOW and capped INFO (design 4.6). PO 2026-11-30 default 30; PO rule 2026-12-02: configurable, not constant. Applies to evaluations made after a change; stored findings are not rewritten.';
