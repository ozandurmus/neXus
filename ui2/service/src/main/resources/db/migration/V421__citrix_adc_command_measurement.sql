-- barrier-release: V421 replaces ui2_job_module (V410's mapping plus citrix_adc_command_measurement in the diagnostics branch) and widens the system_log_measurement vendor/source CHECK by the citrix_adc sources; no other mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V421 -- Citrix ADC (NetScaler) read-only driver in measurement mode (PO 2026-12-23: add one NetScaler as a test device and test
-- reading; docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md, DRAFT; same pattern as V408 and V410). This is NOT the
-- per-command execution approval of AGENTS.md PO amendment 2026-09-26: every row below is MEASUREMENT_ONLY and nothing runs until
-- the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names it (empty by default).
--   1. The 15 request rows N0a (login), N15 .. N13b (13 reads) and N0b (logout), literals exactly as the proposal writes them,
--      class 0 read (N0a and N0b are the only POSTs: they start and end a NITRO session for the read account and change no
--      configuration object), retry none, 30 s each. sign_off_state MEASUREMENT_ONLY: GateResolver resolves it UNKNOWN for every
--      caller, so no collection, diagnostic read or capability step can issue such a row; only CitrixAdcCommandMeasurement does.
--   2. ui2_job_module: V410's mapping byte-for-byte plus citrix_adc_command_measurement in the diagnostics branch.
--   3. system_log_measurement: the V410 vendor/source list plus vendor citrix_adc with one source per row (the gate id). A row
--      holds the sanitized projection only.
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create).
SELECT set_config('app.actor_fingerprint', 'migration:V421_citrix_adc_command_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('citrix_measure_n0a', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'POST /nitro/v1/config/login', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'one N0a per run, the first request; every named read runs in that one session; N0b after success and after failure; no second session',
     '401 -> run FAILED (AUTH_FAILED); any other non-2xx or no session cookie -> FAILED (SESSION_START_FAILED); no read is sent, no second attempt',
     'high: the request body carries the user and secret from the credential store (kind api_password), body only, never URL or log, sent only to the pinned certificate; the session cookie value is kept in memory only and never written',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "sessionCookiePresent"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N0a (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n15', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/nsmode', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N15 (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n5', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/nsip?attrs=ipaddress,netmask,type,td,state,arp', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N5 (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n6', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/vlan_nsip_binding?bulkbindings=yes', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N6 (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n7', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,Static,permanent,direct', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N7 (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n9', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,backupvserver,listenpolicy,netprofile', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N9 (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n11a', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N11a (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n11b', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N11b (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n12a', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N12a (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n12b', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N12b (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n12c', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,serviceconftype2', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N12c (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n12d', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/server?attrs=name,ipaddress,domain,td', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N12d (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n13a', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,listenpolicy,netprofile', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N13a (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n13b', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one N0a session: its NITRO_AUTH_TOKEN sent as the Cookie header; requests strictly serial in the fixed issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; no paging',
     'non-2xx -> that read FAILED with its outcome class (400 on a query -> QUERY_FORM_REJECTED), the run continues; a NITRO error number other than 0 -> NITRO_ERROR; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; no retry, no other form',
     'none documented; key names and counts only, no value is kept; a key name containing pass, secret, key, cert, community or token withdraws the row; raw response discarded',
     '["outcome", "httpStatus", "errorCode", "elapsedMs", "sizeBucket", "itemCount", "keyNames"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N13b (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('citrix_measure_n0b', 'citrix_adc', 'citrix_adc_lb', 'not_applicable', 'HTTPS',
     'POST /nitro/v1/config/logout', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the citrix_adc_command_measurement job (security_admin), one row once per job, only while the server setting UI2_CITRIX_ADC_MEASURE_ALLOWED names this row (empty by default)',
     'the last request of the run, sent whenever N0a was answered with a session cookie, after success and after failure',
     'any outcome is recorded and does not change the result of the reads; no retry',
     'the Cookie header carries the session token; the body is a fixed empty logout object; the answer is not parsed beyond key names',
     '["outcome", "httpStatus", "errorCode", "elapsedMs"]'::jsonb,
     'docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md row N0b (DRAFT; PO 2026-12-23 one NetScaler test device: build in measurement mode; execution needs the PO measurement approval of the row set)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','citrix_adc_command_measurement') THEN 'diagnostics'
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
        'f5_measure_f6', 'f5_measure_f7', 'f5_measure_f8', 'f5_measure_f9'))
    OR (vendor = 'cisco_apic' AND source IN (
        'apic_measure_a0a', 'apic_measure_a0c', 'apic_measure_a0b', 'apic_measure_a1', 'apic_measure_a2', 'apic_measure_a3',
        'apic_measure_a4', 'apic_measure_a5', 'apic_measure_a6', 'apic_measure_a7', 'apic_measure_a8', 'apic_measure_a9',
        'apic_measure_a10', 'apic_measure_a11', 'apic_measure_a12', 'apic_measure_a13', 'apic_measure_a14', 'apic_measure_a15'))
    OR (vendor = 'citrix_adc' AND source IN (
        'citrix_measure_n0a', 'citrix_measure_n15', 'citrix_measure_n5', 'citrix_measure_n6', 'citrix_measure_n7', 'citrix_measure_n9', 'citrix_measure_n11a', 'citrix_measure_n11b', 'citrix_measure_n12a', 'citrix_measure_n12b', 'citrix_measure_n12c', 'citrix_measure_n12d', 'citrix_measure_n13a', 'citrix_measure_n13b', 'citrix_measure_n0b')));
