-- V357 -- rule object usage ledger: the two retention windows as operator settings (RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md
-- (FROZEN) section 11; PO rule 2026-12-02 01:00 "retention days are settings, not constants"). Extends the singleton rou_ledger_settings of V342.
-- value_set_retention_days: how long observed value sets (tuple-derived traffic metadata) are kept. Default and CEILING 90 (PO Q6, D15): the
--   window may only be shortened; a longer one is a Product Owner decision, not a setting.
-- removal_retention_days: how long cumulative usage, coverage and the upload registry of a removed rule or member are kept after removal.
--   Default 400 (one year end); floor 100 because the frozen D1 evidence needs more than 90 days; ceiling 800, the most the amendment's
--   one-year-end reasoning plus a margin supports.
-- The 35-day correction window stays a constant. Audit: the table already carries trg_audit_rou_ledger_settings (V342), so a write of the
-- new columns is audited like the limits. Additive and repeatable (ADD COLUMN IF NOT EXISTS with the CHECK inline, so an old image keeps working
-- on the new schema and the dry run can run the file twice inside one rolled-back transaction).
SELECT set_config('app.actor_fingerprint', 'migration:V357_rou_ledger_retention', true);
SELECT set_config('app.action_id', 'rou_ledger_settings_by_migration', true);

ALTER TABLE rou_ledger_settings
    ADD COLUMN IF NOT EXISTS value_set_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (value_set_retention_days BETWEEN 1 AND 90);
ALTER TABLE rou_ledger_settings
    ADD COLUMN IF NOT EXISTS removal_retention_days INTEGER NOT NULL DEFAULT 400 CHECK (removal_retention_days BETWEEN 100 AND 800);

COMMENT ON COLUMN rou_ledger_settings.value_set_retention_days IS
    'Days an observed value set is kept (1..90, default 90; 90 is the PO Q6 ceiling for tuple-derived traffic metadata).';
COMMENT ON COLUMN rou_ledger_settings.removal_retention_days IS
    'Days the cumulative, coverage and registry rows of a removed rule or member are kept after removal (100..800, default 400; D1 evidence needs more than 90).';
