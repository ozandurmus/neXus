-- V345 -- module structure step 2: the Policy Engineer role (role:policy_engineer).
-- Authority: docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md (FROZEN 2026-12-07) section 4.4, Option P1, ratified in
-- docs/design/PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md: role:policy_engineer owns the policy reads, policy
-- collection, offline rule-usage uploads, cutover writes and zone-matrix edits that role:onboarding_admin held. Its grants
-- live in ActionRegistry (the route authority); this row only makes the role listed and bindable like the other built-in
-- roles (V27 seeded six, V137 role:operation_admin), with no rbac_role_permissions rows (the plane fallback names it).
-- Repeatable: a second run inserts nothing.
-- rbac_roles carries trg_audit_rbac_roles (V153): fn_audit_capture refuses a write without both the actor fingerprint and
-- the action id (audit_context_missing), so both are set for this transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V345_policy_engineer_role', true);
SELECT set_config('app.action_id', 'policy_engineer_role_by_migration', true);

INSERT INTO rbac_roles (id, name, token_string, description, is_system)
SELECT gen_random_uuid(), 'Policy Engineer', 'role:policy_engineer',
       'Policy, trace, rule usage, cutover and zone matrix work', true
WHERE NOT EXISTS (SELECT 1 FROM rbac_roles WHERE token_string = 'role:policy_engineer');
