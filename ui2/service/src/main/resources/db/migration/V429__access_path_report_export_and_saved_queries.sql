-- V429 -- access path report screen and export (PO 2026-12-23, lane 20261223-1544-G2704-D21).
--   report_run.template_id admits 'ACC-01', the file export (PDF, CSV, XLSX) of one stored access path run.
--   access_path_query.saved   false: an unnamed check asked from the screen; it is not listed with the saved queries.
-- Expand-safe (V353 pattern): the named template_id CHECK is replaced by one that adds 'ACC-01', added NOT VALID and validated
-- at once. The column has a default, so an older image keeps writing saved queries. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V429_access_path_report_export', true);
SELECT set_config('app.action_id', 'access_path_report_export_by_migration', true);

ALTER TABLE access_path_query ADD COLUMN IF NOT EXISTS saved BOOLEAN NOT NULL DEFAULT true;

DO $tpl$
DECLARE v_name TEXT;
BEGIN
    FOR v_name IN SELECT conname FROM pg_constraint
                  WHERE conrelid = 'public.report_run'::regclass AND contype = 'c'
                    AND pg_get_constraintdef(oid) LIKE '%template_id%' LOOP
        EXECUTE format('ALTER TABLE report_run DROP CONSTRAINT %I', v_name);
    END LOOP;
END
$tpl$;

ALTER TABLE report_run ADD CONSTRAINT chk_report_run_template_id
    CHECK (template_id IN ('RPT-01', 'RPT-02', 'RPT-03', 'RPT-05', 'RPT-17', 'ZM-01', 'ACI-01', 'ADM-01', 'LIC-01', 'POL-01',
                           'ACC-01')) NOT VALID;
ALTER TABLE report_run VALIDATE CONSTRAINT chk_report_run_template_id;
