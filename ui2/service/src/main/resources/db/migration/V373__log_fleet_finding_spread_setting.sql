-- V373 -- the fleet finding first-seen spread of the log detection engine becomes an operator setting.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 4.3 and 9 (fleet findings), PO decision 2026-12-01 Group B 6 = A (the same
-- new template first seen on >= 3 devices of one vendor within 24 h, PROVISIONAL, revisited at the 2026-12-09 shadow review) and
-- the PO rule 2026-12-02 01:00 "configurable, not constant". V340 made the device threshold tunable; the "within 24 hours" half
-- of the same provisional rule was still a compiled constant (first days at most 1 day apart), so the 2026-12-09 shadow review
-- could not widen or tighten it without a release. It is not a layer B parameter: no catalog or score computation reads it, only
-- the fleet findings list and its label.
--
-- log_detection_settings gains one NOT NULL column with the shipped number as its default, so the singleton row (and an image that
-- does not know the column) keeps working and nothing visible changes until a security administrator edits it: same row, same
-- audit trigger (trg_audit_log_detection_settings, V272), same security_admin write action (log_detection_settings_write).
--   fleet_finding_spread_days   default 1, 1..7   the first-seen days of the devices of one fleet finding are at most this many days apart
-- Engineering range, not a policy limit (the screen warns about the rest): the data is per device-local day, so one day is the
-- finest grain and 7 days is the longest staged rollout the screen can plausibly call one event. The days read by the list are
-- derived, never stored: spread_days + 1 closed days (the default 1 gives today's 2).
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V373__log_fleet_finding_spread_setting.sql; \i V373__log_fleet_finding_spread_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V373_log_fleet_finding_spread_setting', true);
SELECT set_config('app.action_id', 'log_fleet_finding_spread_setting_by_migration', true);

ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS fleet_finding_spread_days INTEGER NOT NULL DEFAULT 1
        CONSTRAINT log_detection_settings_fleet_finding_spread_days_check CHECK (fleet_finding_spread_days BETWEEN 1 AND 7);

COMMENT ON COLUMN log_detection_settings.fleet_finding_spread_days IS
    'Fleet finding: the first-seen device-local days of the devices of one finding are at most this many days apart; 1 is "within 24 hours" (the same or the neighbouring day). PROVISIONAL, default 1 (PO 2026-12-01 Group B 6 = A), revisited at the 2026-12-09 shadow review; PO rule 2026-12-02: configurable, not constant. The read window is spread + 1 closed days.';
