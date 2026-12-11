-- V383 -- the share of unparsed lines that makes a log detection window UNPARSED_HIGH becomes an operator setting.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.4 (coverage state UNPARSED_HIGH: more than 5 % of the window's lines are
-- unparsed or unmatched, PROVISIONAL, revisited at the shadow review) and the PO rule 2026-12-02 01:00 "configurable, not
-- constant". V340 and V373 made the fleet finding rule tunable; the 5 % of the coverage engine was still a compiled constant, so
-- the shadow review could not widen or tighten it without a release.
--
-- log_detection_settings gains one NOT NULL column with the shipped number as its default, so the singleton row (and an image that
-- does not know the column) keeps working and nothing visible changes until a security administrator edits it: same row, same
-- audit trigger (trg_audit_log_detection_settings, V272), same security_admin write action (log_detection_settings_write).
--   unparsed_share_bp   default 500, 100..5000   basis points of the window's lines (500 = 5 %); more unparsed lines than this
--                                                 share make the window UNPARSED_HIGH (the window is not evaluated)
-- Engineering range 1 % to 50 %, not a policy limit (the screen warns about the rest): below 1 % ordinary noise would blind the
-- engine, above 50 % most of a window may be unreadable and still counted as evaluated.
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V383__log_unparsed_share_setting.sql; \i V383__log_unparsed_share_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V383_log_unparsed_share_setting', true);
SELECT set_config('app.action_id', 'log_unparsed_share_setting_by_migration', true);

ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS unparsed_share_bp INTEGER NOT NULL DEFAULT 500
        CONSTRAINT log_detection_settings_unparsed_share_bp_check CHECK (unparsed_share_bp BETWEEN 100 AND 5000);

COMMENT ON COLUMN log_detection_settings.unparsed_share_bp IS
    'Coverage: a window with more than this share of unparsed lines (basis points of lines, 500 = 5 %) is UNPARSED_HIGH and not evaluated. PROVISIONAL, default 500 (design 7.4), revisited at the shadow review; PO rule 2026-12-02: configurable, not constant.';
