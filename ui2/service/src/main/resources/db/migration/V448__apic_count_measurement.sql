-- barrier-release: V448 only adds 13 MEASUREMENT_ONLY gate rows and widens the system_log_measurement vendor/source CHECK by the apic_measure_c sources; no mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V448 -- Cisco ACI APIC count reads, measurement only (PO APPROVED 2026-12-25, chat: one run of the 14 count requests on the one
-- registered APIC cluster; docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md). fvESg is A15 (V410); these are
-- the other 13, C1..C13. Every row is MEASUREMENT_ONLY and nothing runs until the server setting UI2_APIC_MEASURE_ALLOWED names it
-- (empty by default). No regular read and no detail read is approved.
--   1. The 13 rows, literals exactly as in the ACI contracts amendment section 7 B, class 0 read, retry none, 30 s. GateResolver
--      resolves MEASUREMENT_ONLY as UNKNOWN for every caller; only ApicCommandMeasurement resolves it.
--   2. system_log_measurement: the V437 vendor/source list plus one cisco_apic source per row (the gate id).
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create).
SELECT set_config('app.actor_fingerprint', 'migration:V448_apic_count_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('apic_measure_c1', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvRsProtBy.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C1 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c2', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvRsConsIf.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C2 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c3', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzRsAnyToConsIf.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C3 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c4', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvRsSecInherited.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C4 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c5', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvRsIntraEpg.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C5 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c6', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzProvLbl.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C6 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c7', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzConsLbl.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C7 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c8', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzProvSubjLbl.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C8 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c9', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzConsSubjLbl.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C9 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c10', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzProvCtrctLbl.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C10 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c11', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzConsCtrctLbl.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C11 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c12', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzException.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C12 (RATIFIED; one measurement run, no regular use)'),
    ('apic_measure_c13', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/l2extInstP.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job, one row once per job, only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default); PO 2026-12-25 approved one run, no regular use',
     'the run one A0a session token as the APIC-cookie; one request, no paging; after fvESg (A15) in the fixed issue order',
     'non-200 on a release without the class -> that construct stays UNKNOWN; the count answer shape is UNVERIFIED: only one moCount object with a number is a count, any other shape is SHAPE_NOT_KNOWN and never 0; a class the literal does not name, moCount apart, is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name (moCount apart), discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countShape", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md row C13 (RATIFIED; one measurement run, no regular use)')
ON CONFLICT (gate_id) DO NOTHING;

ALTER TABLE system_log_measurement DROP CONSTRAINT IF EXISTS system_log_measurement_vendor_source_check;
ALTER TABLE system_log_measurement ADD CONSTRAINT system_log_measurement_vendor_source_check CHECK (
    (vendor = 'palo_alto' AND source IN ('pan_system', 'pan_config'))
    OR (vendor = 'check_point' AND source IN (
        'cp_syslog_measure_stat', 'cp_syslog_measure_stat_ext',
        'cp_syslog_measure_ls_sa', 'cp_syslog_measure_ls_spike', 'cp_syslog_measure_ls_hcp', 'cp_syslog_measure_ls_crash',
        'cp_syslog_measure_tail_messages', 'cp_syslog_measure_tail_fwd', 'cp_syslog_measure_tail_cpd',
        'cp_syslog_measure_tail_cpwd', 'cp_syslog_measure_tail_fwk', 'cp_syslog_measure_tail_spike',
        'cp_syslog_measure_tail_spike_csv', 'cp_syslog_measure_head_sar', 'cp_syslog_measure_hcp_listing',
        'cp_spike_layout_review', 'cp_policy_global_properties_hit_count'))
    OR (vendor = 'cisco_nxos' AND source IN (
        'nxos_measure_n1', 'nxos_measure_n2', 'nxos_measure_n3', 'nxos_measure_n4', 'nxos_measure_n5', 'nxos_measure_n6',
        'nxos_measure_n7', 'nxos_measure_n8', 'nxos_measure_n9', 'nxos_measure_n10', 'nxos_measure_n11', 'nxos_measure_n12',
        'nxos_measure_n13', 'nxos_measure_n14', 'nxos_measure_n15', 'nxos_measure_n16'))
    OR (vendor = 'f5_bigip' AND source IN (
        'f5_measure_f0a', 'f5_measure_f1', 'f5_measure_f2', 'f5_measure_f3', 'f5_measure_f4', 'f5_measure_f5',
        'f5_measure_f6', 'f5_measure_f7', 'f5_measure_f8', 'f5_measure_f9',
        'f5_ssh_measure_s1', 'f5_ssh_measure_s2', 'f5_ssh_measure_s3', 'f5_ssh_measure_s4', 'f5_ssh_measure_s5',
        'f5_ssh_measure_s6', 'f5_ssh_measure_s7', 'f5_ssh_measure_s8', 'f5_ssh_measure_s9', 'f5_ssh_measure_s10'))
    OR (vendor = 'cisco_apic' AND source IN (
        'apic_measure_a0a', 'apic_measure_a0c', 'apic_measure_a0b', 'apic_measure_a1', 'apic_measure_a2', 'apic_measure_a3',
        'apic_measure_a4', 'apic_measure_a5', 'apic_measure_a6', 'apic_measure_a7', 'apic_measure_a8', 'apic_measure_a9',
        'apic_measure_a10', 'apic_measure_a11', 'apic_measure_a12', 'apic_measure_a13', 'apic_measure_a14', 'apic_measure_a15',
        'apic_measure_c1', 'apic_measure_c2', 'apic_measure_c3', 'apic_measure_c4', 'apic_measure_c5', 'apic_measure_c6', 'apic_measure_c7',
        'apic_measure_c8', 'apic_measure_c9', 'apic_measure_c10', 'apic_measure_c11', 'apic_measure_c12', 'apic_measure_c13'))
    OR (vendor = 'citrix_adc' AND source IN (
        'citrix_measure_n0a', 'citrix_measure_n15', 'citrix_measure_n5', 'citrix_measure_n6', 'citrix_measure_n7', 'citrix_measure_n9', 'citrix_measure_n11a', 'citrix_measure_n11b', 'citrix_measure_n12a', 'citrix_measure_n12b', 'citrix_measure_n12c', 'citrix_measure_n12d', 'citrix_measure_n13a', 'citrix_measure_n13b', 'citrix_measure_n0b')));
