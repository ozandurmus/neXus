-- barrier-release: V493 adds one nullable column, widens the decision CHECK by one word only new code writes and inserts one gate row under a new id (rule_change_p10); no constraint an older image relies on, grant or function changes.
-- V493 -- Rule changes: the commit of everything to Panorama, asked of a person after a refused partial commit
-- (docs/design/PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md; RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md,
-- amendment of 2026-12-29 about waiting and asking). No device command is sent by this migration. No new table or grant.
--   rule_change_batch      pending_rules: how many rules of the device group were not committed before the job, counted
--                          when the manager refused the commit of our changes only.
--   rule_change_decision   one more decision word, COMMIT_ALL.
--   gate_registry          line P10: type=commit, cmd=<commit></commit>. It commits to Panorama only; nothing is pushed to
--                          a firewall (that is action=all, which stays prohibited).
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V493_rule_change_commit_everything', true);
SELECT set_config('app.action_id', 'rule_change_commit_everything_migration', true);

ALTER TABLE rule_change_batch ADD COLUMN IF NOT EXISTS pending_rules INTEGER CHECK (pending_rules >= 0);

ALTER TABLE rule_change_decision DROP CONSTRAINT IF EXISTS rule_change_decision_decision_check;
ALTER TABLE rule_change_decision ADD CONSTRAINT rule_change_decision_decision_check
    CHECK (decision IN ('CONTINUE', 'COMMIT_AGAIN', 'TAKE_BACK', 'COMPARE', 'RELEASE_LOCK', 'COMMIT_ALL'));

SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('rule_change_p10', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_p10',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, once per decision of a security_admin with a reason, after the manager refused the commit of our changes only; commits the whole candidate to Panorama, changes of other administrators included; install and push stay prohibited',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only; the request itself is bounded at 60 s; the job then reads the commit job as for P9',
     'an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md line P10 (PO 2026-12-29)')
ON CONFLICT (gate_id) DO NOTHING;
