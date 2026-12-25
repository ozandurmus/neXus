-- barrier-release: V455 replaces ui2_job_module (V453's mapping plus f5_bigip_topology_read in the diagnostics branch) and
-- widens one CHECK of credential_failure_alert by digits; no column or application SQL changes, so an older image keeps
-- working on this schema.
-- V455 -- F5 BIG-IP regular read job (F5_REGULAR_READ_CONTRACT_2026_12_25.md lane R6).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED). The ten SIGNED_OFF gate rows of the
-- read exist since V453; no gate row, command or frequency is added or changed. Started by hand only, no schedule.
--   1. credential_failure_alert.vendor admits digits: the hold after a refused F5 login is the existing alert of the
--      credential (contract 4.3), and the V207 check refuses the vendor word f5_bigip.
--   2. ui2_job_module: V453's mapping byte-for-byte plus f5_bigip_topology_read (diagnostics).
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V455_f5_bigip_topology_read', true);
SELECT set_config('app.action_id', 'f5_topology_read_by_migration', true);

ALTER TABLE credential_failure_alert DROP CONSTRAINT IF EXISTS credential_failure_alert_vendor_check;
ALTER TABLE credential_failure_alert ADD CONSTRAINT credential_failure_alert_vendor_check
    CHECK (vendor ~ '^[a-z0-9_]{1,32}$');

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_citrix_adc','device_confirm_f5_bigip','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','netscaler_topology_read','f5_bigip_ssh_measurement','f5_bigip_topology_read') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;
