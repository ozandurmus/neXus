-- POL-01 (Policy Insights Part R lane R-6; PO 2026-12-07, Q-R3): the one-click Policy Insights cleanup and change proposal report
-- (PDF, CSV, XLSX). No new table, no new column, no device command: report_run.template_id only admits the new template id.
-- Expand-safe (V287 and V305 pattern): the named template_id CHECK is replaced by one that adds 'POL-01' to the existing ids,
-- added NOT VALID and validated at once (every existing row holds an admitted id). Older images write only their own ids and
-- render an unknown history id cleanly.
SELECT set_config('app.actor_fingerprint', 'migration:V353_report_pol01_policy_proposal', true);
SELECT set_config('app.action_id', 'report_pol01_policy_proposal_by_migration', true);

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
    CHECK (template_id IN ('RPT-01', 'RPT-02', 'RPT-03', 'RPT-05', 'RPT-17', 'ZM-01', 'ACI-01', 'ADM-01', 'LIC-01', 'POL-01')) NOT VALID;
ALTER TABLE report_run VALIDATE CONSTRAINT chk_report_run_template_id;
