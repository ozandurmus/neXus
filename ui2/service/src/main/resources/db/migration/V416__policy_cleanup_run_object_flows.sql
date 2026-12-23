-- barrier-release: V416 only widens CHECK constraints of the cleanup run and proposal ledgers by the object-flow words; no column or application SQL of an older image changes, so an older image keeps working on this schema.
-- V416 -- Policy Insights cleanup workflows step 10: object-scope proposals for Flow 4 (unused objects) and Flow 8 (duplicate
-- objects) in the V344 proposal ledger and the V413 cleanup run ledger.
-- Authority: docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md (FROZEN) sections 7, 12.2, 13 and 16 step 10.
-- New closed words only: two run flows; the finding queue 'objects'; insight types I11 and I12; the options REMOVE_OBJECT and
-- CONSOLIDATE_OBJECT (the second names its canonical object as the target); the observation REPLACE_OBSERVED. No new table,
-- column or grant; W0 only. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V416_policy_cleanup_run_object_flows', true);
SELECT set_config('app.action_id', 'policy_cleanup_run_object_flows_by_migration', true);

ALTER TABLE policy_cleanup_run DROP CONSTRAINT IF EXISTS policy_cleanup_run_flow_check;
ALTER TABLE policy_cleanup_run ADD CONSTRAINT policy_cleanup_run_flow_check
    CHECK (flow IN ('UNUSED', 'LONG_DISABLED', 'TIMED', 'SHADOWED', 'CONSOLIDATION', 'UNUSED_OBJECTS', 'DUPLICATE_OBJECTS'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_finding_queue_check;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_finding_queue_check
    CHECK (finding_queue IN ('expired', 'disabled', 'shadowed', 'unused', 'broad', 'reorder', 'objects'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_insight_type_check;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_insight_type_check
    CHECK (insight_type IN ('I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'I7', 'I8', 'I9', 'I10', 'I11', 'I12', 'I13'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_option_kind_check;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_option_kind_check
    CHECK (option_kind IN ('DELETE_RULE', 'DISABLE_RULE', 'REORDER_RULE', 'MERGE_RULES', 'KEEP_WITH_REASON', 'REMOVE_OBJECT',
        'CONSOLIDATE_OBJECT'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_item_observation_check;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_item_observation_check
    CHECK (item_observation IN ('PENDING', 'DISABLE_OBSERVED', 'REMOVAL_OBSERVED', 'REORDER_OBSERVED', 'MERGE_OBSERVED',
        'DRIFTED', 'KEPT_VALID', 'KEPT_INVALIDATED', 'REPLACE_OBSERVED'));

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_target;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_target CHECK (
    (option_kind IN ('REORDER_RULE', 'MERGE_RULES', 'CONSOLIDATE_OBJECT') AND target_rule_key IS NOT NULL
        AND target_rule_hash IS NOT NULL)
    OR (option_kind NOT IN ('REORDER_RULE', 'MERGE_RULES', 'CONSOLIDATE_OBJECT') AND target_rule_key IS NULL
        AND target_rule_hash IS NULL));

COMMENT ON COLUMN policy_change_proposal_item.rule_hash IS
    'Version pin of the decision subject: the rule hash (RuleVersion) of a rule item, or the object hash (name, type, values, members, schedule) of an object item (finding_queue objects).';
COMMENT ON COLUMN policy_change_proposal.policy_id IS
    'The policy snapshot of a rule proposal, or the object scope id (management domain, Shared or device group) of an object proposal.';
