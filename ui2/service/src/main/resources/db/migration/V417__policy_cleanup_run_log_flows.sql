-- barrier-release: V417 only widens CHECK constraints of the cleanup run and proposal ledgers by the log-flow words; no column or application SQL of an older image changes, so an older image keeps working on this schema.
-- V417 -- Policy Insights cleanup workflows step 11: the log-backed runs, Flow 5 (member removal from usage logs) and
-- Flow 9b (staged catch-all narrowing), in the V413 cleanup run ledger and the V344 proposal ledger.
-- Authority: docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md (FROZEN) sections 8, 12.3, 13 and 16 step 11.
-- New closed words only: two run flows; insight type I14; the options REMOVE_MEMBER and NARROW_RULE. No new table, column or
-- grant; W0 only. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V417_policy_cleanup_run_log_flows', true);
SELECT set_config('app.action_id', 'policy_cleanup_run_log_flows_by_migration', true);

ALTER TABLE policy_cleanup_run DROP CONSTRAINT IF EXISTS policy_cleanup_run_flow_check;
ALTER TABLE policy_cleanup_run ADD CONSTRAINT policy_cleanup_run_flow_check
    CHECK (flow IN ('UNUSED', 'LONG_DISABLED', 'TIMED', 'SHADOWED', 'CONSOLIDATION', 'UNUSED_OBJECTS', 'DUPLICATE_OBJECTS',
        'LOG_FINDINGS', 'NARROWING'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_insight_type_check;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_insight_type_check
    CHECK (insight_type IN ('I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'I7', 'I8', 'I9', 'I10', 'I11', 'I12', 'I13', 'I14'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_option_kind_check;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_option_kind_check
    CHECK (option_kind IN ('DELETE_RULE', 'DISABLE_RULE', 'REORDER_RULE', 'MERGE_RULES', 'KEEP_WITH_REASON', 'REMOVE_OBJECT',
        'CONSOLIDATE_OBJECT', 'REMOVE_MEMBER', 'NARROW_RULE'));
