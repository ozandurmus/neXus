-- barrier-release: V442 replaces ui2_job_module (V437's mapping plus device_confirm_cisco_nxos and nxos_inventory_read in the inventory branch); everything else only adds rows and tables.
-- V442 -- Cisco NX-OS switch: enrolment and regular read (PO APPROVED 2026-12-24, chat;
-- docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md; contract
-- docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md sections 3.1, 3.4, 4.1 and 6.1). Manual runs only.
--   1. The eight literals of section 3.1, class 0 read, retry none, under their own scope cisco_nxos_switch_read, so the
--      MEASUREMENT_ONLY rows of V396 (scope cisco_nxos_switch) are unchanged.
--   2. ui2_job_module: V437's mapping byte-for-byte plus the two new job types in the inventory branch.
--   3. Tables for what the inventory tables cannot hold. Interfaces and routes go into device_inventory_run.
-- No raw answer is stored. Collected answers only: no operator writes these tables, so they carry no audit trigger.
SELECT set_config('app.actor_fingerprint', 'migration:V442_nxos_switch_regular_read', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('nxos_read_n1', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show version | json', 'read', 'SIGNED_OFF', 30, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N1; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n2', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show inventory | json', 'read', 'SIGNED_OFF', 30, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N2; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n10', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show feature | json', 'read', 'SIGNED_OFF', 30, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N10; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n3', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show vdc | json', 'read', 'SIGNED_OFF', 30, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N3; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n4', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show vrf | json', 'read', 'SIGNED_OFF', 30, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N4; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n5', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show ip interface vrf all | json', 'read', 'SIGNED_OFF', 60, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N5; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n6', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show ip route vrf all | json', 'read', 'SIGNED_OFF', 120, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N6; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)'),
    ('nxos_read_n7', 'cisco_nxos', 'cisco_nxos_switch_read', 'exec', 'SSH_INTERACTIVE',
     'show hsrp brief', 'read', 'SIGNED_OFF', 30, 'none',
     'manual only, until the unit kind is validated on a real unit: issued by the nxos_inventory_read job (and, for n1 and n2, the device_confirm_cisco_nxos confirm), each started by hand; no schedule',
     'one SSH session per device per run, the persistent interactive shell, EXEC mode, no enable, no terminal setting, pager answered with a space; each literal sent once',
     'refused, empty, unreadable, timed out or over 16 MiB -> that class is not read and the next row is sent; a lost session -> the rest NOT_SENT; no retry',
     'the answer is held in memory only, parsed and discarded; host name, MAC addresses, counters, descriptions, route tags and peer addresses are not stored; a secret-shaped answer is not read',
     '["outcome", "reason", "itemCount", "skippedCount", "sizeBytes", "lineCount"]'::jsonb,
     'docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N7; docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; PO APPROVED 2026-12-24, chat)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','citrix_adc_command_measurement','f5_bigip_ssh_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

CREATE TABLE IF NOT EXISTS switch_read_run (
    run_id            TEXT        PRIMARY KEY,
    device_id         TEXT        NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    job_id            TEXT        NOT NULL,
    inventory_run_id  TEXT        REFERENCES device_inventory_run(run_id) ON DELETE SET NULL,
    started_at        TIMESTAMPTZ NOT NULL,
    finished_at       TIMESTAMPTZ NOT NULL,
    state             TEXT        NOT NULL CHECK (state IN ('COMPLETE', 'PARTIAL', 'FAILED'))
);
CREATE INDEX IF NOT EXISTS switch_read_run_device ON switch_read_run (device_id, finished_at DESC);

CREATE TABLE IF NOT EXISTS switch_read_row (
    run_id         TEXT        NOT NULL REFERENCES switch_read_run(run_id) ON DELETE CASCADE,
    row_id         TEXT        NOT NULL CHECK (row_id IN ('N1', 'N2', 'N10', 'N3', 'N4', 'N5', 'N6', 'N7')),
    outcome        TEXT        NOT NULL CHECK (outcome IN ('OK', 'NOT_READ', 'NOT_SENT')),
    reason         TEXT        CHECK (reason ~ '^[A-Z][A-Z0-9_]{0,59}$'),
    item_count     INTEGER     CHECK (item_count >= 0),
    skipped_count  INTEGER     NOT NULL DEFAULT 0 CHECK (skipped_count >= 0),
    read_at        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (run_id, row_id)
);

CREATE TABLE IF NOT EXISTS switch_vrf (
    run_id   TEXT    NOT NULL REFERENCES switch_read_run(run_id) ON DELETE CASCADE,
    ordinal  INTEGER NOT NULL,
    name     TEXT    NOT NULL,
    state    TEXT    NOT NULL CHECK (state IN ('up', 'down', 'unknown')),
    PRIMARY KEY (run_id, ordinal)
);

CREATE TABLE IF NOT EXISTS switch_feature (
    run_id   TEXT NOT NULL REFERENCES switch_read_run(run_id) ON DELETE CASCADE,
    feature  TEXT NOT NULL CHECK (feature IN ('hsrp', 'vrrp', 'vpc', 'interface_vlan', 'nat', 'pbr')),
    state    TEXT NOT NULL CHECK (state IN ('enabled', 'enabled_not_running', 'disabled', 'unknown')),
    PRIMARY KEY (run_id, feature)
);

CREATE TABLE IF NOT EXISTS switch_vdc (
    run_id   TEXT    NOT NULL REFERENCES switch_read_run(run_id) ON DELETE CASCADE,
    ordinal  INTEGER NOT NULL,
    vdc_id   TEXT,
    state    TEXT    NOT NULL CHECK (state IN ('active', 'unknown')),
    PRIMARY KEY (run_id, ordinal)
);

CREATE TABLE IF NOT EXISTS switch_hsrp_group (
    run_id           TEXT    NOT NULL REFERENCES switch_read_run(run_id) ON DELETE CASCADE,
    ordinal          INTEGER NOT NULL,
    interface_name   TEXT    NOT NULL,
    group_no         INTEGER NOT NULL,
    ipv6             BOOLEAN NOT NULL,
    priority         INTEGER,
    preempt          BOOLEAN NOT NULL,
    state            TEXT    NOT NULL CHECK (state IN ('initial', 'learn', 'listen', 'speak', 'standby', 'active', 'unknown')),
    virtual_address  TEXT,
    PRIMARY KEY (run_id, ordinal)
);

CREATE TABLE IF NOT EXISTS switch_route_detail (
    route_id      TEXT    PRIMARY KEY REFERENCES device_route(route_id) ON DELETE CASCADE,
    source        TEXT    CHECK (source IN ('direct', 'local', 'static', 'hsrp', 'ospf', 'bgp')),
    preference    BIGINT,
    next_hop_vrf  TEXT,
    attached      BOOLEAN
);

-- Grants: ui2_app, ui2_service reads, and the workers that run the job (the inventory module and the general worker).
GRANT SELECT, INSERT, UPDATE, DELETE ON switch_read_run, switch_read_row, switch_vrf, switch_feature, switch_vdc, switch_hsrp_group, switch_route_detail TO ui2_app;

DO $grants$
DECLARE
    v_role TEXT;
    v_table TEXT;
BEGIN
    FOREACH v_table IN ARRAY ARRAY['switch_read_run', 'switch_read_row', 'switch_vrf', 'switch_feature', 'switch_vdc', 'switch_hsrp_group', 'switch_route_detail']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
            EXECUTE format('GRANT SELECT ON TABLE public.%I TO ui2_service', v_table);
        END IF;
        FOREACH v_role IN ARRAY ARRAY['ui2_inventory', 'ui2_worker_general']
        LOOP
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
                EXECUTE format('GRANT SELECT, INSERT ON TABLE public.%I TO %I', v_table, v_role);
            END IF;
        END LOOP;
    END LOOP;
END
$grants$;
