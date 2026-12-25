-- barrier-release: V445 replaces ui2_job_module (V443's mapping plus nxos_configuration_read in the configuration branch); everything else only adds one gate row and one table.
-- V445 -- Cisco NX-OS switch: the configuration text (PO APPROVED 2026-12-24, chat;
-- docs/design/PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT.md). Manual runs only; the one registered switch.
--   1. One literal, "show running-config", class 0 read, retry none, under its own scope cisco_nxos_switch_config, so the
--      eight rows of V442 are unchanged.
--   2. ui2_job_module: V443's mapping byte-for-byte plus the new job type.
--   3. switch_config_version: one row per stored version. The text is in the encrypted artefact store only; no column of
--      this table holds any of it. No backup_artefact row is written: a backup download would hand out the unmasked text.
-- Collected answers only: no operator writes this table, so it carries no audit trigger.
SELECT set_config('app.actor_fingerprint', 'migration:V445_nxos_configuration_read', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('nxos_config_c1', 'cisco_nxos', 'cisco_nxos_switch_config', 'exec', 'SSH_INTERACTIVE',
     'show running-config', 'read', 'SIGNED_OFF', 300, 'none',
     'manual only: issued by the nxos_configuration_read job, each started by hand by a security_admin, on the one registered switch; no schedule',
     'one SSH session per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; the literal sent once',
     'refused, timed out, session lost, over 32 MiB or not recognisable as a configuration -> the job fails, the answer is not complete and nothing stored is replaced; no retry',
     'the whole answer holds secrets: it is written only to the encrypted artefact store, never to a log, transcript, audit row or column; every reader gets the masked text only',
     '["outcome", "reason", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT.md (RATIFIED; PO APPROVED 2026-12-24, chat)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','f5_bigip_ssh_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

CREATE TABLE IF NOT EXISTS switch_config_version (
    version_id        TEXT        PRIMARY KEY,
    device_id         TEXT        NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    job_id            TEXT        NOT NULL,
    artefact_ref      TEXT        NOT NULL,
    wrapped_data_key  BYTEA       NOT NULL,
    key_id            TEXT        NOT NULL,
    content_sha256    TEXT        NOT NULL,
    plaintext_bytes   BIGINT      NOT NULL CHECK (plaintext_bytes >= 0),
    line_count        INTEGER     NOT NULL CHECK (line_count >= 0),
    first_read_at     TIMESTAMPTZ NOT NULL,
    last_read_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS switch_config_version_device ON switch_config_version (device_id, first_read_at DESC);

GRANT SELECT, INSERT, UPDATE, DELETE ON switch_config_version TO ui2_app;

DO $grants$
DECLARE
    v_role TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT ON TABLE public.switch_config_version TO ui2_service;
    END IF;
    FOREACH v_role IN ARRAY ARRAY['ui2_inventory', 'ui2_worker_general']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.switch_config_version TO %I', v_role);
        END IF;
    END LOOP;
END
$grants$;
