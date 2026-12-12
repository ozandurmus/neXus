-- V384 -- the two scenario card thresholds of log detection layer C become operator settings.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 5 (layer C): card.memory.dimm is raised by 10 or more corrected memory
-- errors (hw.edac.ce) on one slot-label token in one device-local day, card.disk by 3 or more io.error lines in one device-local
-- hour; both numbers are PROVISIONAL and revisited at the shadow review. The PO rule 2026-12-02 01:00 "configurable, not
-- constant": the 10 and the 3 were compiled constants, so the shadow review could not widen or tighten them without a release.
--
-- log_detection_settings gains two NOT NULL columns with the shipped numbers as their defaults, so the singleton row (and an image
-- that does not know the columns) keeps working and nothing visible changes until a security administrator edits them: same row,
-- same audit trigger (trg_audit_log_detection_settings, V272), same security_admin write action (log_detection_settings_write).
--   card_ce_threshold        default 10, 2..1000   corrected memory error lines on one slot-label token in one device-local day
--   card_io_error_threshold  default 3,  1..100    io.error lines in one device-local hour
-- Engineering ranges, not policy limits (the screen warns about the rest). An unconditional trigger is not a count and stays out
-- of these settings: any hw.edac.ue line and any fs.readonly line raise their card at any threshold.
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V384__log_card_threshold_settings.sql; \i V384__log_card_threshold_settings.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V384_log_card_threshold_settings', true);
SELECT set_config('app.action_id', 'log_card_threshold_settings_by_migration', true);

ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS card_ce_threshold INTEGER NOT NULL DEFAULT 10
        CONSTRAINT log_detection_settings_card_ce_threshold_check CHECK (card_ce_threshold BETWEEN 2 AND 1000);

ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS card_io_error_threshold INTEGER NOT NULL DEFAULT 3
        CONSTRAINT log_detection_settings_card_io_error_threshold_check CHECK (card_io_error_threshold BETWEEN 1 AND 100);

COMMENT ON COLUMN log_detection_settings.card_ce_threshold IS
    'Layer C card.memory.dimm: corrected memory error lines (hw.edac.ce) on one slot-label token in one device-local day that raise the card. PROVISIONAL, default 10 (design 5), revisited at the shadow review; PO rule 2026-12-02: configurable, not constant.';
COMMENT ON COLUMN log_detection_settings.card_io_error_threshold IS
    'Layer C card.disk: io.error lines in one device-local hour that raise the card. PROVISIONAL, default 3 (design 5), revisited at the shadow review; PO rule 2026-12-02: configurable, not constant.';
