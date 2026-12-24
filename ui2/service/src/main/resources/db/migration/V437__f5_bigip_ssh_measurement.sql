-- barrier-release: V437 replaces ui2_job_module (V421's mapping plus f5_bigip_ssh_measurement in the diagnostics branch) and widens the system_log_measurement vendor/source CHECK by the f5_ssh_measure sources; no other mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V437 -- F5 BIG-IP measurement over SSH (PO APPROVED 2026-12-24, chat: the registered unit answers no iControl REST request and
-- port 22 answers; one run of exactly ten read-only tmsh commands;
-- docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md). Every row is MEASUREMENT_ONLY and nothing runs until the
-- server setting UI2_F5_SSH_MEASURE_ALLOWED names it (empty by default). No regular read is approved.
--   1. The ten rows S1..S10, literals exactly as approved, class 0 read, retry none. GateResolver resolves MEASUREMENT_ONLY as
--      UNKNOWN for every caller, so no collection, diagnostic read or capability step can issue such a row; only
--      F5BigIpSshMeasurement resolves it.
--   2. ui2_job_module: V421's mapping byte-for-byte plus f5_bigip_ssh_measurement in the diagnostics branch.
--   3. system_log_measurement: the V421 vendor/source list plus one f5_bigip source per row (the gate id). A row holds the
--      sanitized projection only.
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create).
SELECT set_config('app.actor_fingerprint', 'migration:V437_f5_bigip_ssh_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('f5_ssh_measure_s1', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'show sys version', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "versionMajorMinor"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S1 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s2', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list auth partition', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S2 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s3', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list net route-domain id parent partition strict vlans', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S3 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s4', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list net self', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S4 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s5', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list net route', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S5 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s6', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'show net route static dynamic field-fmt', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S6 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s7', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm virtual recursive', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S7 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s8', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm pool recursive', 'read', 'MEASUREMENT_ONLY', 120, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S8 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s9', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm snatpool recursive', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S9 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)'),
    ('f5_ssh_measure_s10', 'f5_bigip', 'f5_bigip_ltm', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm snat-translation recursive', 'read', 'MEASUREMENT_ONLY', 60, 'none',
     'measurement only: issued solely by the f5_bigip_ssh_measurement job (security_admin), one row once per job, only while the server setting UI2_F5_SSH_MEASURE_ALLOWED names this row (empty by default); the PO approval of 2026-12-24 is for one run',
     'one SSH session and one login attempt per job, host key checked before the login; the rows in the approved order, strictly serial, on one tmsh shell (a new shell on the same session after a timeout or an over-limit answer); run ceiling 15 minutes; no terminal or preference setting is changed (pager: space, (END): q, Display all items question: y)',
     'a refused command -> REFUSED with the vendor error class; empty -> EMPTY; open braces -> NOT_COMPLETE; TIMEOUT; over 16 MiB -> OVER_LIMIT; a login shell that is not tmsh -> NOT_TMSH, the run ends; no retry, no other form',
     'configuration text is held in memory only and discarded; only counts, property names of a strict shape, presence booleans and (s1) the major.minor version are kept, never a name, address or value; a property name containing pass, secret, key, cert, community, token or apiAnonymous withdraws the row',
     '["outcome", "errorClass", "errorCode", "elapsedMs", "sizeBucket", "lineCount", "pagerPrompts", "secretPresence", "objectCount", "propertyNames", "routeDomainSuffixPresent", "partitionCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md row S10 (RATIFIED; PO APPROVED 2026-12-24, chat: one measurement run on the one registered F5)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','citrix_adc_command_measurement','f5_bigip_ssh_measurement') THEN 'diagnostics'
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
        'f5_measure_f6', 'f5_measure_f7', 'f5_measure_f8', 'f5_measure_f9',
        'f5_ssh_measure_s1', 'f5_ssh_measure_s2', 'f5_ssh_measure_s3', 'f5_ssh_measure_s4', 'f5_ssh_measure_s5',
        'f5_ssh_measure_s6', 'f5_ssh_measure_s7', 'f5_ssh_measure_s8', 'f5_ssh_measure_s9', 'f5_ssh_measure_s10'))
    OR (vendor = 'cisco_apic' AND source IN (
        'apic_measure_a0a', 'apic_measure_a0c', 'apic_measure_a0b', 'apic_measure_a1', 'apic_measure_a2', 'apic_measure_a3',
        'apic_measure_a4', 'apic_measure_a5', 'apic_measure_a6', 'apic_measure_a7', 'apic_measure_a8', 'apic_measure_a9',
        'apic_measure_a10', 'apic_measure_a11', 'apic_measure_a12', 'apic_measure_a13', 'apic_measure_a14', 'apic_measure_a15'))
    OR (vendor = 'citrix_adc' AND source IN (
        'citrix_measure_n0a', 'citrix_measure_n15', 'citrix_measure_n5', 'citrix_measure_n6', 'citrix_measure_n7', 'citrix_measure_n9', 'citrix_measure_n11a', 'citrix_measure_n11b', 'citrix_measure_n12a', 'citrix_measure_n12b', 'citrix_measure_n12c', 'citrix_measure_n12d', 'citrix_measure_n13a', 'citrix_measure_n13b', 'citrix_measure_n0b')));
