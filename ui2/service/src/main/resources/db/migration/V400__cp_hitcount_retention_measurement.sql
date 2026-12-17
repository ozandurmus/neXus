-- barrier-release: V400 replaces ui2_job_module (V396's mapping plus cp_hitcount_retention_measurement in the diagnostics branch) and widens the system_log_measurement vendor/source CHECK by one Check Point source; no other mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V400 -- Check Point hit-count retention: ONE PO-approved measurement (PO 2026-12-16 poll answer B, "Onayliyorum";
-- docs/design/PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md D5/D6;
-- docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 2-3). This is NOT a sign-off of the command for
-- routine policy collection (proposal section 1, step 3, stays a separate PO-approved migration): the row is MEASUREMENT_ONLY.
--   1. One gate row cp_policy_global_properties_hit_count, literal exactly as the proposal writes it, CLASS_0 read, retry none, 30 s,
--      sign-off state MEASUREMENT_ONLY (accepted since V396): GateResolver resolves it UNKNOWN for every caller, so no policy collection
--      or other capability step can issue it; only CpHitCountRetentionMeasurement.gate resolves it, and the job only while the server
--      setting UI2_CP_RETENTION_MEASURE_DOMAIN_ID names the one domain (empty by default).
--   2. ui2_job_module: V396's mapping byte-for-byte plus cp_hitcount_retention_measurement in the diagnostics branch.
--   3. system_log_measurement: the V396 vendor/source list plus the check_point source cp_policy_global_properties_hit_count. The V151
--      summary checks (typed status, no raw-body keys) are unchanged; a row holds the sanitized projection only.
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file twice inside one
-- rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V400_cp_hitcount_retention_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('cp_policy_global_properties_hit_count', 'check_point', 'cp_multi_domain_server', 'expert', 'SSH_EXEC',
     'mgmt_cli -r true -d ''<DOMAIN>'' -f json show-global-properties', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: exactly one PO-approved diagnostic measurement on one domain, issued solely by the cp_hitcount_retention_measurement job (security_admin), only while the server setting UI2_CP_RETENTION_MEASURE_DOMAIN_ID names that domain (empty by default); never part of policy collection',
     'existing policy SSH session transport and management credential; one session, one command, serial',
     'UNKNOWN; pre-R81.20 unknown command, authorization refusal, non-JSON output, missing hit-count object or an unrecognised keep-hit-count-data-up-to value is recorded as a closed outcome; no retry',
     'global properties object; response held in memory only and discarded; parse only hit-count.enable-hit-count and hit-count.keep-hit-count-data-up-to; only a closed-token projection is stored',
     '["outcome", "elapsedMs", "sizeBucket", "hasHitCountObject", "hitCountFieldNames", "enableHitCount", "retentionBucket", "topLevelKeyCount", "sensitiveKeyNamePresentOutsideHitCount"]'::jsonb,
     'docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 2-3; PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md D5/D6 (PO 2026-12-16 poll answer B)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement') THEN 'diagnostics'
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
        'nxos_measure_n13', 'nxos_measure_n14', 'nxos_measure_n15', 'nxos_measure_n16')));
