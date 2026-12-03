-- V303 -- system-log detection engine: suppression of a finding rule for the cohort (design section 7.3).
-- Authority: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md (FROZEN) section 7.3 "Suppress: a rule x (one device, a list of
-- devices, or the cohort)", section 6.4 "Prevalence is computed per vendor and source", glossary "Cohort: same vendor and same source";
-- docs/design/PO_DECISION_RECORD_2026_11_24_LOG_DETECTION_ENGINE.md (RATIFIED) row 10: vendor and source, model family later.
-- V282 holds one suppression as a list of 1 to 20 device ids. This adds the scope: DEVICES (as before; existing rows stay DEVICES) or
-- COHORT (two closed words: the vendor word the devices table uses, devices.vendor_hint, and the log source key the log tables use).
-- A cohort suppression holds a finding of its rule when the finding's device has that stored vendor and the finding has that source
-- key; a device whose vendor is not stored is never held (the finding stays visible). That decision is read-time SQL in
-- JooqLogSuppressionRepository, the twin of LogSuppressionRules; no row of log_finding changes.
-- The migration is additive (the migration fence: old images keep working while it rolls out): V282's device-count check stays, so a
-- COHORT row carries the one-element placeholder list {*} in device_ids (not a valid device id; the application shows a cohort row
-- with no devices and no code reads the placeholder). The new shape constraint is added NOT VALID and then validated.
-- The three new columns are closed words, not free text; they are classified tier 2 in audit_redaction_policy (over-redacted in the
-- audit view, which fails safe) so that no change to the audit presentation register is needed.
-- Every statement is repeatable so the dry run can run the file twice in one transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V301_log_finding_suppression_cohort', true);
SELECT set_config('app.action_id', 'log_finding_suppression_cohort_by_migration', true);

ALTER TABLE log_finding_suppression ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'DEVICES';
ALTER TABLE log_finding_suppression ADD COLUMN IF NOT EXISTS cohort_vendor TEXT;
ALTER TABLE log_finding_suppression ADD COLUMN IF NOT EXISTS cohort_source_key TEXT;

DO $shape$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'log_finding_suppression_scope_shape'
                     AND conrelid = 'public.log_finding_suppression'::regclass) THEN
        ALTER TABLE log_finding_suppression ADD CONSTRAINT log_finding_suppression_scope_shape CHECK (
            (scope = 'DEVICES' AND NOT ('*' = ANY (device_ids)) AND cohort_vendor IS NULL AND cohort_source_key IS NULL)
            OR (scope = 'COHORT' AND device_ids = ARRAY['*']::text[]
                AND cohort_vendor IS NOT NULL AND cohort_vendor ~ '^[a-z][a-z0-9_]{1,47}$'
                AND cohort_source_key IS NOT NULL AND cohort_source_key ~ '^[a-z][a-z0-9_]{1,39}$')) NOT VALID;
    END IF;
END
$shape$;
ALTER TABLE log_finding_suppression VALIDATE CONSTRAINT log_finding_suppression_scope_shape;

COMMENT ON COLUMN log_finding_suppression.scope IS 'DEVICES (device_ids lists 1 to 20 devices) or COHORT (device_ids is the placeholder {*}; every device of cohort_vendor with log source cohort_source_key, devices that join later included).';
COMMENT ON COLUMN log_finding_suppression.cohort_vendor IS 'Closed word: the devices.vendor_hint of the cohort. Null unless scope is COHORT.';
COMMENT ON COLUMN log_finding_suppression.cohort_source_key IS 'Closed word: the log source key of the cohort. Null unless scope is COHORT.';

-- The row stays immutable apart from the one revoke: V282's guard covers its columns and does not change; this second guard covers
-- the new ones (DELETE is already refused by the first).
CREATE OR REPLACE FUNCTION fn_log_finding_suppression_cohort_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.scope IS DISTINCT FROM OLD.scope
       OR NEW.cohort_vendor IS DISTINCT FROM OLD.cohort_vendor
       OR NEW.cohort_source_key IS DISTINCT FROM OLD.cohort_source_key THEN
        RAISE EXCEPTION 'LOG_FINDING_SUPPRESSION_IMMUTABLE';
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_log_finding_suppression_cohort_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS log_finding_suppression_cohort_guard ON log_finding_suppression;
CREATE TRIGGER log_finding_suppression_cohort_guard BEFORE UPDATE ON log_finding_suppression
    FOR EACH ROW EXECUTE FUNCTION fn_log_finding_suppression_cohort_guard();

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('log_finding_suppression', 'scope', 2, 'closed word; classified in the policy so the audit presentation register stays unchanged'),
    ('log_finding_suppression', 'cohort_vendor', 2, 'closed word; classified in the policy so the audit presentation register stays unchanged'),
    ('log_finding_suppression', 'cohort_source_key', 2, 'closed word; classified in the policy so the audit presentation register stays unchanged')
ON CONFLICT (table_name, column_name) DO NOTHING;
