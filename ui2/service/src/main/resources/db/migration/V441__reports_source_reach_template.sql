-- barrier-release: replaces the report_run template_id check constraint with a superset; no data change
-- Source reach part 2 (PO 2026-12-24): the closed report catalogue gains SRC-01, "Source reach across firewalls".
SELECT set_config('app.actor_fingerprint', 'migration:V441_reports_source_reach_template', true);
SELECT set_config('app.action_id', 'report_template_added_by_migration', true);

DO $$
DECLARE
    existing record;
BEGIN
    FOR existing IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'report_run'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%template_id%'
    LOOP
        EXECUTE format('ALTER TABLE report_run DROP CONSTRAINT %I', existing.conname);
    END LOOP;
END $$;

ALTER TABLE report_run ADD CONSTRAINT chk_report_run_template_id
    CHECK (template_id IN ('RPT-01', 'RPT-02', 'RPT-03', 'RPT-05', 'RPT-17', 'ZM-01', 'ACI-01', 'ADM-01', 'LIC-01',
                           'POL-01', 'ACC-01', 'EXP-01', 'SRC-01')) NOT VALID;
ALTER TABLE report_run VALIDATE CONSTRAINT chk_report_run_template_id;
