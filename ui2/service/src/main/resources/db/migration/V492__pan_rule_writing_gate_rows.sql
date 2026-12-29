-- V492 -- Writing new rules on Panorama: the request lines the Product Owner approved on 2026-12-29
-- (docs/design/PO_DECISION_RECORD_2026_12_29_PAN_RULE_WRITING_REQUESTS.md, RATIFIED;
-- docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md, FROZEN).
--   14 new rows     Q1-Q5 reads; A1-A7, V1, V2 class 3. Read by no program yet; GateResolver keeps refusing class 3 rows.
--   7 rows changed  P1-P4, P6, P7, P9: max_frequency and source_document_pointer also name the new use. One row per line stays,
--                   because the rule change gate admits a line only on exactly one row. Command, class, sign-off, timeout,
--                   retry and session are unchanged.
-- An older image keeps working: none of its steps looks up the new ids, and the changed columns are text for people.
-- No device command is sent by this migration. Repeatable: rows are matched on their id or their former text.
SELECT set_config('app.actor_fingerprint', 'migration:V492_pan_rule_writing_gate_rows', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('rule_change_q1', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_q1',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; show dg-hierarchy: parents and children of the device group; once at the check and once before commit; request still to be proven (the hierarchy read of the rehearsal): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line Q1 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_q2', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_q2',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; address objects, candidate and running, per scope (Shared, each parent, the group, each child group) before the first write; the group again before commit and after take back; request still to be proven (T2): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line Q2 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_q3', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_q3',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; address groups, candidate and running, per scope (Shared, each parent, the group, each child group) before the first write; the group again before commit and after take back; request still to be proven (T2): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line Q3 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_q4', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_q4',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; service objects, candidate and running, per scope (Shared, each parent, the group, each child group) before the first write; the group again before commit and after take back; request still to be proven (T2): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line Q4 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_q5', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_q5',
     'read', 'SIGNED_OFF', 120, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; service groups, candidate and running, per scope (Shared, each parent, the group, each child group) before the first write; the group again before commit and after take back; request still to be proven (T2): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'refused, unreadable or timed out -> nothing is taken as read and the job does not go on to a change',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line Q5 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a1', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a1',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; set one ip-netmask address in the device group, once per new object; request still to be proven (T2, T4): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A1 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a2', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a2',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; set one ip-range address in the device group, once per new range; request still to be proven (T2, T4): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A2 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a3', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a3',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; set one tcp or udp service in the device group, once per new service; request still to be proven (T4): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A3 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a4', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a4',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; set one new security rule from the narrowed rule''s own content, once per new rule; the number of new rules a day per manager is in contract section 10; request still to be proven (T5): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A4 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a5', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a5',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; move one new rule directly above the narrowed rule, once per new rule, right after its set; request still to be proven (T5): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A5 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a6', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a6',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; set the description of the narrowed rule: old text and label, once per job; request still to be proven (T6): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A6 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_a7', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_a7',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; delete one address or service this job created, by its exact path, after the rules; take back only, only when it reads back as written; request still to be proven (T7): until then only in the rehearsal',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'anything refused, unread or different ends the take back as unclear and the lock stays; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line A7 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_v1', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_v1',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; partial revert of the job''s own account in one device group; at most once per job, only after P6, P7 and A7 and only while the account is still listed; what it removes is still open (T8)',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'anything refused, unread or different ends the take back as unclear and the lock stays; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line V1 (FROZEN; PO APPROVED 2026-12-29)'),
    ('rule_change_v2', 'palo_alto', 'panorama', 'not_applicable', 'PAN_XML_API', /* id */ 'rule_change_v2',
     'configuration-write', 'SIGNED_OFF', 60, 'none',
     'sent only by ui2-change, inside an approved rule change job that writes new rules; a rehearsal without commit comes first, then three test rules; install and push stay prohibited; partial validate without device and network; once per job after the proof reads, in the rehearsal too; what it covers and answers is still open (T10)',
     'one request at a time and one job per manager; no redirect followed; the API key of this job''s sign-in, in the header only',
     'a refused or warned request takes back everything this job wrote; an answer that is lost, late or not understood is settled only by a read; a changing request is never sent twice',
     'no password, API key, session id or raw reply is kept or shown (rule change job contract section 9)',
     '["outcome", "reason"]'::jsonb,
     'docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line V2 (FROZEN; PO APPROVED 2026-12-29)')
ON CONFLICT (gate_id) DO NOTHING;

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; type=keygen once per sign-in; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: the sign-in; request still to be proven (the sign-in of the rehearsal): until then only in the rehearsal',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P1 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P1 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p1'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; type=keygen once per sign-in';

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; system info, pending changes, change summary, config locks, commit locks, one commit job; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: the same reads; request still to be proven (T1): until then only in the rehearsal',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P2 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P2 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p2'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; system info, pending changes, change summary, config locks, commit locks, one commit job';

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; candidate and running pre or post security rules of one device group; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: the narrowed rule, the order of the rulebase and the new rules; request still to be proven (T5): until then only in the rehearsal',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P3 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P3 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p3'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; as often as the job''s run needs it; the first real use is in the first real test; candidate and running pre or post security rules of one device group';

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; config-lock add and remove for one device group, only the job''s own lock; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: the same lock and its removal; request still to be proven (T3): until then only in the rehearsal',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P4 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P4 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p4'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; config-lock add and remove for one device group, only the job''s own lock; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited';

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; enable one rule again and restore its description; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: take back only: the old description of the narrowed rule; request still to be proven (T7): until then only in the rehearsal',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P6 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P6 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p6'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; enable one rule again and restore its description';

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; delete one rule by its exact path; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: take back only: a rule this job created; request still to be proven (T7): until then only in the rehearsal',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P7 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P7 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p7'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; one rule per request; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; delete one rule by its exact path';

UPDATE gate_registry
SET max_frequency = 'sent only by ui2-change, inside an approved rule change job; partial commit of the job''s own account and one device group; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited; new use 2026-12-29, writing new rules from a narrowing, after a rehearsal without commit and then three test rules: one partial commit per job; never in the rehearsal; request still to be proven (T9): first with the three test rules',
    source_document_pointer = 'docs/design/PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md line P9 (RATIFIED; approved lines, poll 2026-12-26); new use: docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md line P9 (FROZEN; PO APPROVED 2026-12-29)'
WHERE gate_id = 'rule_change_p9'
  AND max_frequency = 'sent only by ui2-change, inside an approved rule change job; partial commit of the job''s own account and one device group; first only on three rules made for the test that match no traffic, per vendor; 10, 100 and 500 rules are asked again; install and push stay prohibited';
