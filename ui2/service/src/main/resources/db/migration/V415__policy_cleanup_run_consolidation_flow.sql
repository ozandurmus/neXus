-- barrier-release: V415 only widens the policy_cleanup_run flow CHECK by CONSOLIDATION; no column or application SQL of an older image changes, so an older image keeps working on this schema.
-- V415 -- Policy Insights cleanup workflows step 9: the consolidation flow (Lifecycle B) in the V413 cleanup run ledger.
-- Authority: docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md (FROZEN) sections 3, 6.7 to 6.9 and 16 step 9.
-- The flow column is closed to the earlier flows. This widens that check only; no new table, column or grant; W0 only. A
-- consolidation run has no age threshold: the NOT NULL column stores 1, which is never shown. The step stage check already
-- allows stage 3. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V415_policy_cleanup_run_flows', true);
SELECT set_config('app.action_id', 'policy_cleanup_run_flows_by_migration', true);

ALTER TABLE policy_cleanup_run DROP CONSTRAINT IF EXISTS policy_cleanup_run_flow_check;
ALTER TABLE policy_cleanup_run ADD CONSTRAINT policy_cleanup_run_flow_check
    CHECK (flow IN ('UNUSED', 'LONG_DISABLED', 'TIMED', 'SHADOWED', 'CONSOLIDATION'));
