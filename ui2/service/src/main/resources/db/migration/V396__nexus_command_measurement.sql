-- barrier-release: V396 replaces ui2_job_module (V363's mapping plus nexus_command_measurement in the diagnostics branch) and widens two CHECK constraints (gate_registry.sign_off_state gains MEASUREMENT_ONLY; system_log_measurement gains the cisco_nxos sources); no other mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V396 -- Cisco Nexus (NX-OS) read-only driver in measurement mode (PO 2026-12-16 "Devam edelim" to the build after reading the
-- 16-row list of docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md; authority PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md Q3).
-- This is NOT the per-command execution approval of AGENTS.md PO amendment 2026-09-26: every row below is MEASUREMENT_ONLY and
-- nothing runs until the server setting UI2_NEXUS_MEASURE_ALLOWED names it (empty by default).
--   1. gate_registry.sign_off_state accepts MEASUREMENT_ONLY. GateResolver resolves it UNKNOWN for every caller (only SIGNED_OFF is
--      KNOWN), so no collection, diagnostic read or capability step can issue such a row; only NexusCommandMeasurement resolves it.
--   2. The 16 rows N1..N16, literals exactly as the proposal writes them, CLASS_0 read, retry none, timeouts of the proposal.
--   3. ui2_job_module: V363's mapping byte-for-byte plus nexus_command_measurement in the diagnostics branch.
--   4. system_log_measurement: the V166 vendor/source list plus vendor cisco_nxos with one source per row (the gate id). The
--      V151 summary checks (typed status, no raw-body keys) are unchanged; a row holds the sanitized projection only.
-- Every statement is repeatable (drop-then-create, ON CONFLICT DO NOTHING), so the dry run can run the file twice inside one
-- rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V396_nexus_command_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

ALTER TABLE gate_registry DROP CONSTRAINT IF EXISTS gate_registry_sign_off_state_check;
ALTER TABLE gate_registry ADD CONSTRAINT gate_registry_sign_off_state_check CHECK (sign_off_state IN ('DRAFTED', 'SIGNED_OFF',
    'SIGNED_OFF_PENDING_HARDWARE_CONFIRMATION', 'BLOCKED', 'SUPERSEDED', 'MEASUREMENT_ONLY'));

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('nxos_measure_n1', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show version | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON or error -> identity UNKNOWN; read UNSUPPORTED for the device',
     'none expected; host name and board id are sensitive identity, compared locally, never stored; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N1 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n2', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show inventory | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON or no chassis entry -> chassis serial MISSING',
     'none expected; module and PSU serials are discarded in memory; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N2 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n3', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show vdc | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'absent or refused (expected on Nexus 9000) -> VDC_NOT_APPLICABLE, not an error',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N3 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n4', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show vrf | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> VRFs UNKNOWN',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N4 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n5', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show ip interface vrf all | json', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> interfaces UNKNOWN; an address-less VRF is a result',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N5 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n6', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show ip route vrf all | json', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> routes UNKNOWN; a timeout stores nothing for the run',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N6 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n7', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show hsrp brief', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'feature off -> FEATURE_OFF; refused while feature on -> UNSUPPORTED_FOR_ROLE',
     'the JSON form carries authentication data and is not proposed; any output line naming auth, key, pass or secret withdraws the row; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N7 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n8', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show vrrp | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'feature off -> FEATURE_OFF; non-JSON -> UNSUPPORTED',
     'UNKNOWN; any field name with auth, key, pass or secret withdraws the row; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N8 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n9', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show vrrpv3 | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'feature off -> FEATURE_OFF; non-JSON -> UNSUPPORTED',
     'none in the DevNet samples; same field-name check as N8; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N9 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n10', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show feature | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> every feature UNKNOWN',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N10 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n11', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show vpc | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'feature off -> FEATURE_OFF (no pair); non-JSON -> UNSUPPORTED',
     'none in the read sample; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N11 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n12', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show vpc role | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'as N11',
     'none expected; MACs are identifiers, compared locally; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N12 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n13', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show ip access-lists | json', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> ACLs UNKNOWN; no ACLs is a result',
     'none expected; remarks are free text and are not parsed; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N13 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n14', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show ip access-lists summary | json', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> bindings UNKNOWN',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N14 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n15', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show object-group | json', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'non-JSON -> referencing ACEs UNKNOWN; no groups is a result',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N15 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)'),
    ('nxos_measure_n16', 'cisco_nxos', 'cisco_nxos_switch', 'exec', 'SSH_INTERACTIVE',
     'show ip policy vrf all | json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the nexus_command_measurement job (security_admin), one row once per job, only while the server setting UI2_NEXUS_MEASURE_ALLOWED names this row (empty by default)',
     'one SSH session per device per job; every enabled row in that session in the approved order; pager answered in session, no terminal setting',
     'feature off -> no PBR; non-JSON -> PBR presence UNKNOWN',
     'none expected; in-memory projection only (no value stored), raw output discarded',
     '["outcome", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "jsonKeyNames", "tableRowCounts", "secretPresence", "identity"]'::jsonb,
     'docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md row N16 (DRAFT, PO 2026-12-16 ''Devam edelim'' to build; execution needs the per-row PO measurement approval)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

ALTER TABLE system_log_measurement DROP CONSTRAINT IF EXISTS system_log_measurement_vendor_source_check;
ALTER TABLE system_log_measurement ADD CONSTRAINT system_log_measurement_vendor_source_check CHECK (
    (vendor = 'palo_alto' AND source IN ('pan_system', 'pan_config'))
    OR (vendor = 'check_point' AND source IN (
        'cp_syslog_measure_stat', 'cp_syslog_measure_stat_ext',
        'cp_syslog_measure_ls_sa', 'cp_syslog_measure_ls_spike', 'cp_syslog_measure_ls_hcp', 'cp_syslog_measure_ls_crash',
        'cp_syslog_measure_tail_messages', 'cp_syslog_measure_tail_fwd', 'cp_syslog_measure_tail_cpd',
        'cp_syslog_measure_tail_cpwd', 'cp_syslog_measure_tail_fwk', 'cp_syslog_measure_tail_spike',
        'cp_syslog_measure_tail_spike_csv', 'cp_syslog_measure_head_sar', 'cp_syslog_measure_hcp_listing',
        'cp_spike_layout_review'))
    OR (vendor = 'cisco_nxos' AND source IN (
        'nxos_measure_n1', 'nxos_measure_n2', 'nxos_measure_n3', 'nxos_measure_n4', 'nxos_measure_n5', 'nxos_measure_n6',
        'nxos_measure_n7', 'nxos_measure_n8', 'nxos_measure_n9', 'nxos_measure_n10', 'nxos_measure_n11', 'nxos_measure_n12',
        'nxos_measure_n13', 'nxos_measure_n14', 'nxos_measure_n15', 'nxos_measure_n16')));
