-- V285 -- Pre-cutover impact assessment export ACI-01 through Reports R1 (docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md
-- 4.7 and the step 1 row of section 10; PO decision record 2026-11-14, RATIFIED): widen report_run.template_id to admit 'ACI-01'.
--
-- Expand-safe (MigrationAdditiveFenceTest, V270 and V277 pattern): replaces the named template_id CHECK with one that adds
-- 'ACI-01' to the existing ids, added NOT VALID and validated immediately (report_run is small and every existing row
-- holds an admitted id). Older images write only their own ids and render unknown history ids cleanly.
-- No table or column is added, so audit triggers, AuditPresentationAllowlist and module role grants are unchanged.
SELECT set_config('app.actor_fingerprint', 'migration:V285_reports_cutover_assessment', true);
SELECT set_config('app.action_id', 'reports_cutover_assessment_schema_by_migration', true);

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
    CHECK (template_id IN ('RPT-01', 'RPT-02', 'RPT-03', 'RPT-05', 'RPT-17', 'ZM-01', 'ACI-01')) NOT VALID;
ALTER TABLE report_run VALIDATE CONSTRAINT chk_report_run_template_id;
