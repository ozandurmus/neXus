-- barrier-release: V506 widens the kind CHECK and the request line CHECK of rule_change_write_item by one value each that only new code writes and adds text to nine gate rows; no table, column or grant changes and an older image keeps working on this schema.
-- V506 -- Rule changes: the job that merges the rules of one Policy Insights finding on Check Point
-- (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md, FROZEN; the request lines of its section 7 were approved by the
-- Product Owner on 2026-12-30). No device command is sent by this migration and every switch stays as it is.
--   rule_change_write_item.kind          now also OLD_RULE: a rule the merge disables.
--   rule_change_write_item.request_line  now also C3, the disable of such a rule.
--   9 gate rows                          C1, C2, C3, C4, C5, C7, W2, W8, W10: max_frequency and source_document_pointer also
--                                        name the new use. One row per line stays, because the rule change gate admits a line
--                                        only on exactly one row. Command, class, sign-off, timeout, retry and session are
--                                        unchanged.
-- Every statement is repeatable: the gate rows are matched on their former text.
SELECT set_config('app.actor_fingerprint', 'migration:V506_rule_merge_write_jobs', true);
SELECT set_config('app.action_id', 'rule_merge_write_jobs_migration', true);

ALTER TABLE rule_change_write_item DROP CONSTRAINT IF EXISTS rule_change_write_item_kind_check;
ALTER TABLE rule_change_write_item ADD CONSTRAINT rule_change_write_item_kind_check
    CHECK (kind IN ('LABEL', 'OBJECT', 'RULE', 'OLD_RULE'));

ALTER TABLE rule_change_write_item DROP CONSTRAINT IF EXISTS rule_change_write_item_request_line_check;
ALTER TABLE rule_change_write_item ADD CONSTRAINT rule_change_write_item_request_line_check
    CHECK (request_line IN ('W3', 'W4', 'W5', 'W6', 'W7', 'W8', 'W9', 'A1', 'A2', 'A3', 'A4', 'A6', 'C3'));

SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; login and logout, a new session each time; new use 2026-12-30, merging rules: a session of its own for the merge or its take back and one for the proof; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line C1 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line C1 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_c1'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; login and logout, a new session each time';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; show-access-rule, show-access-rulebase, show-package, show-task; new use 2026-12-30, merging rules: the package, the layer, the old rules, the rules in between, the merged rule and the publish task; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line C2 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line C2 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_c2'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; show-access-rule, show-access-rulebase, show-package, show-task';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; disable one rule and set its comment; new use 2026-12-30, merging rules: each old rule after the merged rule was created and read back, in the same session; a refusal discards everything; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line C3 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line C3 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_c3'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; disable one rule and set its comment';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; enable one rule again and restore its comment; new use 2026-12-30, merging rules: take back: each old rule with its old comment, before the merged rule is deleted; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line C4 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line C4 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_c4'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; enable one rule again and restore its comment';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; delete one rule by layer and rule UID; new use 2026-12-30, merging rules: take back: the merged rule, after the old rules were read as enabled again; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line C5 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line C5 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_c5'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; delete one rule by layer and rule UID';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job; publish, and discard of the job''s own session only; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; new use 2026-12-30, merging rules: one publish; the discard at every stop and in the rehearsal; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line C7 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line C7 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_c7'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; publish, and discard of the job''s own session only; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-object by UID; per reused object, per object of a narrowed cell of the old rule and per new object in the proof; new use 2026-12-30, merging rules: each object a proof of the merge needs, by UID; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W2 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line W2 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_w2'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-object by UID; per reused object, per object of a narrowed cell of the old rule and per new object in the proof';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-access-rule directly above the narrowed rule; at most 100 changes in one publish and 200 new rules a day per manager (changeable); new use 2026-12-30, merging rules: the merged rule directly above the first old rule; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W8 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line W8 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_w8'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; add-access-rule directly above the narrowed rule; at most 100 changes in one publish and 200 new rules a day per manager (changeable)';

UPDATE gate_registry SET
    max_frequency = 'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-sessions, once before the first write; new use 2026-12-30, merging rules: once before the first write of the merge; a rehearsal that discards before publish comes first, on test rules',
    source_document_pointer = 'docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md line W10 (FROZEN 2026-12-27; lines approved by the Product Owner 2026-12-27); new use: docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md line W10 (FROZEN; PO APPROVED 2026-12-30)'
WHERE gate_id = 'rule_change_w10'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal that discards before publish comes first, then three test rules; install and push stay prohibited; show-sessions, once before the first write';
