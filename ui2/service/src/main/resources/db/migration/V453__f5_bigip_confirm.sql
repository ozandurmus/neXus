-- barrier-release: V453 replaces ui2_job_module (V446's mapping plus device_confirm_f5_bigip in the inventory branch) and adds gate rows; no column or application SQL changes, so an older image keeps working on this schema.
-- V453 -- F5 BIG-IP enrolment confirm (F5_REGULAR_READ_CONTRACT_2026_12_25.md lane R5) and the regular read's gate rows.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED; D-1 the ten commands, D-2 the confirm).
-- Read-only; started by hand only, no schedule.
--   1. The ten tmsh commands S1-S10, byte for byte as the contract's section 4.1 writes them, class 0 read, retry none, with
--      their own platform scope, so the measurement rows (V437, MEASUREMENT_ONLY) keep their own keys. Today only the
--      confirm issues one of them (S1); the regular read is lane R6.
--   2. ui2_job_module: V446's mapping byte-for-byte plus device_confirm_f5_bigip (inventory).
-- Every statement is repeatable (ON CONFLICT DO NOTHING, replace).
SELECT set_config('app.actor_fingerprint', 'migration:V453_f5_bigip_confirm', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('f5_read_s1', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'show sys version', 'read', 'SIGNED_OFF', 30, 'none',
     'issued by the device_confirm_f5_bigip job (S1 once) and the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'a refused login -> run FAILED (AUTH_FAILED); a changed host key -> HOST_KEY_MISMATCH, nothing sent; a login that cannot run tmsh -> TMSH_NOT_AVAILABLE; a refused, empty, timed out or unreadable answer fails the confirm; no retry, no other form',
     'the answer is held in memory and discarded; only the major.minor version is kept; the unit identity stays UNKNOWN',
     '["outcome"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S1'),
    ('f5_read_s2', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list auth partition', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S2'),
    ('f5_read_s3', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list net route-domain id parent partition strict vlans', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S3'),
    ('f5_read_s4', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list net self', 'read', 'SIGNED_OFF', 60, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S4'),
    ('f5_read_s5', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list net route', 'read', 'SIGNED_OFF', 60, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S5'),
    ('f5_read_s6', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'show net route static dynamic field-fmt', 'read', 'SIGNED_OFF', 120, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S6'),
    ('f5_read_s7', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm virtual recursive', 'read', 'SIGNED_OFF', 120, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S7'),
    ('f5_read_s8', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm pool recursive', 'read', 'SIGNED_OFF', 120, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S8'),
    ('f5_read_s9', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm snatpool recursive', 'read', 'SIGNED_OFF', 60, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S9'),
    ('f5_read_s10', 'f5_bigip', 'f5_bigip_topology_source', 'tmsh', 'SSH_INTERACTIVE',
     'list ltm snat-translation recursive', 'read', 'SIGNED_OFF', 60, 'none',
     'issued solely by the F5 regular read job (contract lane R6, not built yet), started by hand by a security_admin until the unit kind is REAL_ENV_VALIDATED; then at most one scheduled run per unit per day in the 06:00 job window (no schedule exists yet)',
     'one SSH session and one login attempt per run, the credential sent once, the login ledgered before it is made and never repeated, the host key checked first; the rows in the contract order, strictly serial, each sent once; 16 MiB per answer, 15 minutes per run; no device setting is changed (pager: space, (END): q, Display all items question: y); one unit alone until one has logged in, then at most two',
     'refused -> REFUSED; blank -> NO_OBJECTS_RETURNED; unbalanced braces or quotes -> NOT_COMPLETE; timed out; over 16 MiB -> OVER_LIMIT; earlier data kept, the next row is read; session lost -> the rest not sent, run PARTIAL; no retry',
     'configuration text is held in memory only, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels; a secret-shaped property name discards the whole answer',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED); docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md section 4.1 row S10')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_citrix_adc','device_confirm_f5_bigip','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','netscaler_topology_read','f5_bigip_ssh_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;
