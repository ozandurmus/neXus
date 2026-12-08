-- V340 -- the fleet finding device threshold and the alert budget targets of the log detection engine become operator settings.
--
-- LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.2 (alert budget: "a tuning target and a release gate, not a runtime filter")
-- and PO decision 2026-12-01 Group B 6 = A (fleet finding: the same new template first seen on >= 3 devices of one vendor within
-- 24 h, PROVISIONAL, revisited at the 2026-12-09 shadow review). Until now these numbers were compiled constants, so the
-- revisit needed a release; PO 2026-12-02: configurable, not a constant.
--
-- log_detection_settings gains four NOT NULL columns with the contract defaults, so the singleton row (and an image that does not
-- know the columns) keeps working: same row, same audit trigger (trg_audit_log_detection_settings, V272), same security_admin
-- write action (log_detection_settings_write). Only the technical range is enforced here; the screen warns about the rest.
--   fleet_finding_min_devices   default 3,  2..50   devices of one vendor that first counted the same new template
--   budget_median_device_week   default 1,  1..20   ATTENTION-or-higher findings per device-week, median target
--   budget_p95_device_week      default 5,  1..50   the same, 95th percentile target
--   budget_fleet_day            default 20, 1..500  ATTENTION-or-higher findings per fleet-day target
-- plus median <= p95. Layer A and layer B thresholds, scores and windows stay with the catalog version (design 6.3 and 6.5).
-- Every statement is repeatable (IF NOT EXISTS, guarded DO block), so the dry run can run the file twice inside one rolled-back
-- transaction:
--   BEGIN; \i V340__log_detection_tuning_settings.sql; \i V340__log_detection_tuning_settings.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V312_log_detection_tuning_settings', true);
SELECT set_config('app.action_id', 'log_detection_tuning_settings_by_migration', true);

-- One statement, so the ACCESS EXCLUSIVE lock on the one-row table is taken once.
ALTER TABLE log_detection_settings
    ADD COLUMN IF NOT EXISTS fleet_finding_min_devices INTEGER NOT NULL DEFAULT 3
        CONSTRAINT log_detection_settings_fleet_finding_min_devices_check CHECK (fleet_finding_min_devices BETWEEN 2 AND 50),
    ADD COLUMN IF NOT EXISTS budget_median_device_week INTEGER NOT NULL DEFAULT 1
        CONSTRAINT log_detection_settings_budget_median_device_week_check CHECK (budget_median_device_week BETWEEN 1 AND 20),
    ADD COLUMN IF NOT EXISTS budget_p95_device_week INTEGER NOT NULL DEFAULT 5
        CONSTRAINT log_detection_settings_budget_p95_device_week_check CHECK (budget_p95_device_week BETWEEN 1 AND 50),
    ADD COLUMN IF NOT EXISTS budget_fleet_day INTEGER NOT NULL DEFAULT 20
        CONSTRAINT log_detection_settings_budget_fleet_day_check CHECK (budget_fleet_day BETWEEN 1 AND 500);

COMMENT ON COLUMN log_detection_settings.fleet_finding_min_devices IS
    'Fleet finding: the same new template first counted on at least this many devices of one vendor within 24 h (device-local days). PROVISIONAL, default 3 (PO 2026-12-01 Group B 6 = A), revisited at the 2026-12-09 shadow review.';
COMMENT ON COLUMN log_detection_settings.budget_median_device_week IS
    'Alert budget target (design section 7.2, PROVISIONAL): median ATTENTION-or-higher findings per device-week. A tuning target, not a filter. Default 1; not above budget_p95_device_week.';
COMMENT ON COLUMN log_detection_settings.budget_p95_device_week IS
    'Alert budget target (design section 7.2, PROVISIONAL): 95th percentile ATTENTION-or-higher findings per device-week. A tuning target, not a filter. Default 5.';
COMMENT ON COLUMN log_detection_settings.budget_fleet_day IS
    'Alert budget target (design section 7.2, PROVISIONAL): ATTENTION-or-higher findings per fleet-day. A tuning target, not a filter. Default 20.';

-- The cross-column check is added NOT VALID (MigrationAdditiveFenceTest): the one existing row holds the defaults (1 <= 5), and a
-- NOT VALID check is enforced on every insert and update from the moment it exists. The DO block makes the statement repeatable.
DO $checks$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.log_detection_settings'::regclass
            AND conname = 'log_detection_settings_budget_median_le_p95_check') THEN
        ALTER TABLE log_detection_settings ADD CONSTRAINT log_detection_settings_budget_median_le_p95_check
            CHECK (budget_median_device_week <= budget_p95_device_week) NOT VALID;
    END IF;
END
$checks$;
