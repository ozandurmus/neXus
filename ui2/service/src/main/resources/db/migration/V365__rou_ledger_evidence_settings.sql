-- V365 -- rule object usage ledger: the evidence thresholds as operator settings (RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md
-- (FROZEN) decision D9 and row L9; PO rule 2026-12-02 01:00 "configurable, not constant"). Extends the singleton rou_ledger_settings of V342/V357.
-- unattributable_tolerance_bp: the share of unattributable rows of an upload (rows no rule could be attributed to) above which the upload
--   makes the day of its gateways DEGRADED, in basis points = hundredths of a percent, a whole number (no floating point in the table):
--   0 = any unattributable row (today's behaviour, the default), 250 = 2.5 %, 10000 = 100 %.
-- value_set_max_entries: the most ranges one rule x cell x day keeps in an observed value set; over it the cell is "too diverse" (UNKNOWN,
--   no I14 proposal). Default 200 (today's constant); bounds 10..1000. A value set already stored is never rewritten.
-- min_value_set_days: the covered days of observed values I14 "Observed narrower" needs before it proposes anything. Default 30 (today's
--   constant); bounds 7..90 (90 is the value-set window, so a larger number could never be met).
-- Audit: the table already carries trg_audit_rou_ledger_settings (V342), so a write of the new columns is audited like the limits. Additive
-- and repeatable (ADD COLUMN IF NOT EXISTS with the CHECK inline, so an old image keeps working on the new schema and the dry run can run
-- the file twice inside one rolled-back transaction).
SELECT set_config('app.actor_fingerprint', 'migration:V365_rou_ledger_evidence', true);
SELECT set_config('app.action_id', 'rou_ledger_settings_by_migration', true);

ALTER TABLE rou_ledger_settings
    ADD COLUMN IF NOT EXISTS unattributable_tolerance_bp INTEGER NOT NULL DEFAULT 0 CHECK (unattributable_tolerance_bp BETWEEN 0 AND 10000);
ALTER TABLE rou_ledger_settings
    ADD COLUMN IF NOT EXISTS value_set_max_entries INTEGER NOT NULL DEFAULT 200 CHECK (value_set_max_entries BETWEEN 10 AND 1000);
ALTER TABLE rou_ledger_settings
    ADD COLUMN IF NOT EXISTS min_value_set_days INTEGER NOT NULL DEFAULT 30 CHECK (min_value_set_days BETWEEN 7 AND 90);

COMMENT ON COLUMN rou_ledger_settings.unattributable_tolerance_bp IS
    'Share of unattributable rows of an upload above which its gateways read DEGRADED for the day, in basis points = hundredths of a percent (0..10000, default 0 = any unattributable row).';
COMMENT ON COLUMN rou_ledger_settings.value_set_max_entries IS
    'Most ranges one rule x cell x day keeps in an observed value set before the cell is too diverse (10..1000, default 200).';
COMMENT ON COLUMN rou_ledger_settings.min_value_set_days IS
    'Covered days of observed values I14 Observed narrower needs before it proposes (7..90, default 30).';
