-- barrier-release: V408 replaces ui2_job_module (V404's mapping plus f5_bigip_command_measurement in the diagnostics branch) and widens the system_log_measurement vendor/source CHECK by the f5_bigip sources; no other mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V408 -- F5 BIG-IP read-only driver in measurement mode (PO 2026-12-17: onboarding order network, then load balancer, then APIC;
-- the orchestrator starts the next step; docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 2-4, DRAFT; same pattern
-- as V396, the Cisco Nexus measurement). This is NOT the per-command execution approval of AGENTS.md PO amendment 2026-09-26: every
-- row below is MEASUREMENT_ONLY and nothing runs until the server setting UI2_F5_MEASURE_ALLOWED names it (empty by default).
--   1. The ten request rows F0a, F1..F9, literals exactly as the proposal writes them, class 0 read (F0a is the session start, a
--      POST that creates a token and changes no configuration object), retry none, 30 s each. sign_off_state MEASUREMENT_ONLY
--      (accepted since V396): GateResolver resolves it UNKNOWN for every caller, so no collection, diagnostic read or capability
--      step can issue such a row; only F5BigIpCommandMeasurement resolves it. F0b (logout) is not proposed and has no row.
--   2. ui2_job_module: V404's mapping byte-for-byte plus f5_bigip_command_measurement in the diagnostics branch.
--   3. system_log_measurement: the V404 vendor/source list plus vendor f5_bigip with one source per row (the gate id). The V151
--      summary checks (typed status, no raw-body keys) are unchanged; a row holds the sanitized projection only.
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file twice inside one
-- rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V408_f5_bigip_command_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('f5_measure_f0a', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'POST /mgmt/shared/authn/login', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'one F0a per run, the first request of the run; its one token is sent as X-F5-Auth-Token on every enabled row of that run; logins serialized per address and port; no token refresh, no logout (F0b not proposed, the token is left to expire)',
     '401 -> run FAILED (AUTH_FAILED), no further row issued; any other non-200, non-JSON or no token -> FAILED (SESSION_START_FAILED); a remote login provider is not proposed',
     'high: the request body (Content-Type application/json, loginProviderName tmos) carries the password from the credential store, in memory only, never logged; the response carries the token, kept in memory only, never written to disk, log or audit row; only presence, token.timeout and a partition value class are projected; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "tokenPresent", "tokenTimeoutPresent", "tokenTimeoutSeconds", "tokenPartitionClass", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F0a (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f1', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/net/self?$select=name,partition,fullPath,address,vlan,floating,trafficGroup', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result',
     'none documented; description, appService, firewall and service policies are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F1 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f2', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/net/route?$select=name,partition,fullPath,network,gw,tmInterface,blackhole,pool', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result; a route with none of gw, tmInterface, blackhole, pool -> next-hop kind UNKNOWN',
     'none documented; description, appService and mtu are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F2 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f3', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/net/route-domain?$select=name,partition,fullPath,id,parent,strict,vlans', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result; a parent naming no read route domain, or strict not enabled -> context UNKNOWN (LB_CONTEXT_UNPROVEN)',
     'none documented; description, appService, policies and routing-protocol lists are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F3 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f4', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/ltm/virtual?expandSubcollections=true', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 or non-JSON -> FAILED; nextLink present -> TRUNCATED, not used; a virtual server with an unknown type marker -> kind UNKNOWN',
     'no password, key or certificate field documented; iRules by name only, never bodies; profile, policy, firewall, metadata and description subtrees are never projected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F4 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f5', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/ltm/pool?expandSubcollections=true', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 or non-JSON -> FAILED; nextLink present -> TRUNCATED, not used; a member with an fqdn structure -> address UNKNOWN (LB_MEMBER_ADDRESS_DYNAMIC)',
     'no secret field documented; monitor objects are not read; member health is not read; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F5 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f6', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/ltm/snatpool?$select=name,partition,fullPath,members', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result',
     'none documented; description and appService are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F6 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f7', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/ltm/snat-translation?$select=name,partition,fullPath,address', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result',
     'none documented; description, appService and timeouts are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F7 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f8', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/ltm/snat?$select=name,partition,fullPath,origins,translation,snatpool,automap,vlans,vlansEnabled,vlansDisabled', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result; the address key inside origins is undocumented: origins UNKNOWN until measured (M-F14); optional row, PO question FQ-3',
     'none documented; description, appService and metadata are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F8 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)'),
    ('f5_measure_f9', 'f5_bigip', 'f5_bigip_ltm', 'not_applicable', 'HTTPS',
     'GET /mgmt/tm/ltm/nat?$select=name,partition,fullPath,originatingAddress,translationAddress,vlans,vlansEnabled,vlansDisabled,enabled,disabled', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_command_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_MEASURE_ALLOWED names this row (empty by default)',
     'the run''s one F0a token sent as X-F5-Auth-Token; requests strictly serial in the approved order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no token refresh',
     '400 on the query -> QUERY_FORM_REJECTED, the unfiltered form is not a fallback; non-JSON -> NOT_JSON; nextLink present -> TRUNCATED, not used; empty items is a result; optional row, PO question FQ-3',
     'none documented; description, appService and arp are not selected; any key naming pass, secret, key, cert, community, token or apiAnonymous withdraws the row; key names and counts only, raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "itemCount", "nextLinkPresent", "totalItemsPresent", "keyNames", "secretPresence"]'::jsonb,
     'docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md row F9 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the per-row PO measurement approval)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement') THEN 'diagnostics'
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
        'cp_spike_layout_review', 'cp_policy_global_properties_hit_count'))
    OR (vendor = 'cisco_nxos' AND source IN (
        'nxos_measure_n1', 'nxos_measure_n2', 'nxos_measure_n3', 'nxos_measure_n4', 'nxos_measure_n5', 'nxos_measure_n6',
        'nxos_measure_n7', 'nxos_measure_n8', 'nxos_measure_n9', 'nxos_measure_n10', 'nxos_measure_n11', 'nxos_measure_n12',
        'nxos_measure_n13', 'nxos_measure_n14', 'nxos_measure_n15', 'nxos_measure_n16'))
    OR (vendor = 'f5_bigip' AND source IN (
        'f5_measure_f0a', 'f5_measure_f1', 'f5_measure_f2', 'f5_measure_f3', 'f5_measure_f4', 'f5_measure_f5',
        'f5_measure_f6', 'f5_measure_f7', 'f5_measure_f8', 'f5_measure_f9')));
