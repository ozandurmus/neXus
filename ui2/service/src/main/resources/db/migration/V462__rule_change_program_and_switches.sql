-- barrier-release: V462 adds four rule change tables and the module 'change', replaces ui2_job_module (V456's mapping plus the two rule change job types) and ui2_current_role_module (plus one role) and widens two CHECK constraints by values only new code writes; an older image keeps working on this schema.
-- V462 -- Rule change jobs: own program, own database role, switches (PO APPROVED 2026-12-26;
-- docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md sections 2, 3 and 8, FROZEN). No gate row and no device command.
--   1. jobs target shape: target_kind 'rule_change' for rule_change_pan and rule_change_cp only.
--   2. Module 'change' claims these two job types. No other worker lists them, and the release tools never hand the module
--      to the general worker (no CHECK here: an older rollback tool resets every module it does not know).
--   3. Switches: per vendor (default OFF), per target (default no), per (credential, manager) (default no).
--   4. Manager certificate: the program records what it was shown as PENDING; only the service sets ACTIVE.
--   5. Database role ui2_change and its grants.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V462_rule_change_program_and_switches', true);
SELECT set_config('app.action_id', 'rule_change_program_migration', true);

ALTER TABLE jobs DROP CONSTRAINT chk_jobs_target_shape;
ALTER TABLE jobs ADD CONSTRAINT chk_jobs_target_shape
    CHECK (
        (target_kind = 'device' AND target_device_id IS NOT NULL AND target_ref IS NULL)
        OR (target_kind = 'discovery_run' AND target_ref IS NOT NULL AND target_device_id IS NULL)
        OR (target_kind = 'packet_analysis_case' AND target_ref IS NOT NULL AND target_device_id IS NULL
            AND capability_id = 'packet_analysis_run')
        OR (target_kind = 'script' AND target_ref IS NOT NULL AND target_device_id IS NULL
            AND capability_id = 'script_run')
        OR (target_kind = 'rule_change' AND target_ref IS NOT NULL AND target_device_id IS NULL
            AND capability_id IN ('rule_change_pan', 'rule_change_cp'))
    );

-- V459's mapping byte-for-byte plus rule_change_pan and rule_change_cp -> change.
CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_citrix_adc','device_confirm_f5_bigip','device_confirm_cisco_nxos','nxos_inventory_read','device_confirm_cisco_router','cisco_router_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','netscaler_topology_read','f5_bigip_ssh_measurement','f5_bigip_topology_read','router_command_trial') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 WHEN capability IN ('rule_change_pan','rule_change_cp') THEN 'change'
 ELSE NULL END
$$;

ALTER TABLE module_runtime_control DROP CONSTRAINT IF EXISTS module_runtime_control_module_check;
ALTER TABLE module_runtime_control ADD CONSTRAINT module_runtime_control_module_check
    CHECK (module IN ('policy','backup','inventory','failover','diagnostics','configuration','compliance','scheduler',
                      'general','packet_analysis','script_runner','change'));
INSERT INTO module_runtime_control(module, effective_owner, fallback_enabled, last_reason)
VALUES ('change', 'change', FALSE, 'V462: dedicated rule change pod; owns rule_change_pan and rule_change_cp only')
ON CONFLICT (module) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_current_role_module()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $fn$
    SELECT CASE current_user
        WHEN 'ui2_policy'          THEN 'policy'
        WHEN 'ui2_packet_analysis' THEN 'packet_analysis'
        WHEN 'ui2_backup'          THEN 'backup'
        WHEN 'ui2_inventory'       THEN 'inventory'
        WHEN 'ui2_diagnostics'     THEN 'diagnostics'
        WHEN 'ui2_failover'        THEN 'failover'
        WHEN 'ui2_configuration'   THEN 'configuration'
        WHEN 'ui2_compliance'      THEN 'compliance'
        WHEN 'ui2_scheduler'       THEN 'scheduler'
        WHEN 'ui2_service'         THEN 'service'
        WHEN 'ui2_worker_general'  THEN 'general'
        WHEN 'ui2_change'          THEN 'change'
        ELSE 'none'
    END;
$fn$;

-- Contract section 3 switch 2: per vendor, default OFF.
CREATE TABLE IF NOT EXISTS rule_change_vendor_switch (
    vendor      TEXT        PRIMARY KEY CHECK (vendor IN ('palo_alto', 'check_point')),
    enabled     BOOLEAN     NOT NULL DEFAULT FALSE,
    reason      TEXT        CHECK (reason IS NULL OR char_length(reason) <= 500),
    changed_by  TEXT,
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Switch 3: write permission per target (manager and device group or domain); no row means no.
-- The target's name is redacted in the audit log, so it is not part of the primary key (row_pk is never redacted).
CREATE TABLE IF NOT EXISTS rule_change_target_permission (
    permission_id     BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    manager_device_id TEXT        NOT NULL,
    target_name       TEXT        NOT NULL CHECK (char_length(target_name) BETWEEN 1 AND 255),
    allowed           BOOLEAN     NOT NULL DEFAULT FALSE,
    reason            TEXT        CHECK (reason IS NULL OR char_length(reason) <= 500),
    changed_by        TEXT        NOT NULL CHECK (btrim(changed_by) <> ''),
    changed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (manager_device_id, target_name)
);

-- Switch 4: write permission of one credential for one manager; no row means no.
CREATE TABLE IF NOT EXISTS rule_change_account_permission (
    credential_reference_id TEXT        NOT NULL,
    manager_device_id       TEXT        NOT NULL,
    allowed                 BOOLEAN     NOT NULL DEFAULT FALSE,
    reason                  TEXT        CHECK (reason IS NULL OR char_length(reason) <= 500),
    changed_by              TEXT        NOT NULL CHECK (btrim(changed_by) <> ''),
    changed_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (credential_reference_id, manager_device_id)
);

-- Contract section 8: the manager's leaf certificate, accepted once by a person and pinned.
CREATE TABLE IF NOT EXISTS rule_change_manager_certificate (
    entry_id           TEXT        PRIMARY KEY,
    manager_device_id  TEXT        NOT NULL,
    fingerprint_sha256 TEXT        NOT NULL CHECK (fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
    subject_cn         TEXT        NOT NULL,
    issuer_cn          TEXT        NOT NULL,
    not_after          TIMESTAMPTZ NOT NULL,
    status             TEXT        NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACTIVE', 'SUPERSEDED')),
    first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    authorized_by      TEXT,
    authorized_at      TIMESTAMPTZ,
    CHECK (status <> 'ACTIVE' OR (authorized_by IS NOT NULL AND authorized_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_change_cert_active
    ON rule_change_manager_certificate (manager_device_id) WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_change_cert_open
    ON rule_change_manager_certificate (manager_device_id, fingerprint_sha256) WHERE status IN ('PENDING', 'ACTIVE');

DROP TRIGGER IF EXISTS trg_audit_rule_change_vendor_switch ON rule_change_vendor_switch;
CREATE TRIGGER trg_audit_rule_change_vendor_switch AFTER INSERT OR UPDATE OR DELETE ON rule_change_vendor_switch
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('vendor');
DROP TRIGGER IF EXISTS trg_audit_rule_change_target_permission ON rule_change_target_permission;
CREATE TRIGGER trg_audit_rule_change_target_permission AFTER INSERT OR UPDATE OR DELETE ON rule_change_target_permission
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('permission_id');
DROP TRIGGER IF EXISTS trg_audit_rule_change_account_permission ON rule_change_account_permission;
CREATE TRIGGER trg_audit_rule_change_account_permission AFTER INSERT OR UPDATE OR DELETE ON rule_change_account_permission
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('credential_reference_id');
DROP TRIGGER IF EXISTS trg_audit_rule_change_manager_certificate ON rule_change_manager_certificate;
CREATE TRIGGER trg_audit_rule_change_manager_certificate AFTER INSERT OR UPDATE OR DELETE ON rule_change_manager_certificate
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('entry_id');

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('rule_change_vendor_switch', 'reason', 2, 'operator free text (rule change switch reason)'),
    ('rule_change_target_permission', 'reason', 2, 'operator free text (target permission reason)'),
    ('rule_change_account_permission', 'reason', 2, 'operator free text (account permission reason)'),
    ('rule_change_target_permission', 'target_name', 2, 'V462: device group or domain name of the estate'),
    ('rule_change_manager_certificate', 'subject_cn', 2, 'V462: certificate subject may name the manager'),
    ('rule_change_manager_certificate', 'issuer_cn', 2, 'V462: certificate issuer may name the internal authority')
ON CONFLICT (table_name, column_name) DO NOTHING;

-- The two vendor switches start OFF.
INSERT INTO rule_change_vendor_switch (vendor, enabled) VALUES ('palo_alto', FALSE), ('check_point', FALSE)
ON CONFLICT (vendor) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON rule_change_vendor_switch, rule_change_target_permission,
    rule_change_account_permission, rule_change_manager_certificate TO ui2_app;

DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.rule_change_vendor_switch, public.rule_change_target_permission,
            public.rule_change_account_permission, public.rule_change_manager_certificate TO ui2_service;
    END IF;
END
$grants$;

-- The database login role of the change pod. Created NOLOGIN here or by create-app-role.sh;
-- tools/delivery/change_db_login.py sets LOGIN and the SCRAM verifier and calls this function again. It reads the
-- switches and permissions and cannot write them; of a certificate it can only add the observation (status is the
-- column default, PENDING), never accept it.
CREATE OR REPLACE FUNCTION ui2_apply_change_role_grants(p_role TEXT DEFAULT 'ui2_change')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_rec RECORD;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        BEGIN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', p_role);
        EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
            NULL;
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        RAISE NOTICE 'database role % does not exist; its grants are skipped until it exists', p_role;
        RETURN 1;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', p_role);
    BEGIN
        EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), p_role);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'CONNECT on database % was not granted to % (not the database owner)', current_database(), p_role;
    END;
    FOR v_rec IN SELECT * FROM (VALUES
        ('jobs', 'SELECT, UPDATE'),
        ('job_step_attempt', 'SELECT, INSERT, UPDATE'),
        ('module_runtime_control', 'SELECT'),
        ('runtime_task_lease', 'SELECT, UPDATE, DELETE'),
        ('endpoint_admission', 'SELECT, UPDATE, DELETE'),
        ('runtime_instance_heartbeat', 'SELECT, INSERT, UPDATE'),
        ('event_trigger_settings', 'SELECT'),
        ('devices', 'SELECT'),
        ('endpoints', 'SELECT'),
        ('credentials', 'SELECT'),
        ('credential_references', 'SELECT'),
        ('gate_registry', 'SELECT'),
        ('rule_change_vendor_switch', 'SELECT'),
        ('rule_change_target_permission', 'SELECT'),
        ('rule_change_account_permission', 'SELECT'),
        ('rule_change_manager_certificate', 'SELECT')
    ) AS g(tbl_name, privs)
    LOOP
        IF to_regclass('public.' || v_rec.tbl_name) IS NOT NULL THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, p_role);
        END IF;
    END LOOP;
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_release_orphan_quarantines()'),
        ('ui2_quarantine_owner_gone(text)'),
        ('ui2_release_settled_failover_leases(text)'),
        ('ui2_failover_lease_settled(text)'),
        ('ui2_release_settled_config_sync_leases()'),
        ('ui2_config_sync_lease_settled(text)'),
        ('ui2_current_role_module()'),
        ('ui2_schema_version_check(text)'),
        ('ui2_capability_owner_module(text)'),
        ('ui2_next_task_lease_epoch()'),
        ('ui2_job_owner_valid(text,bigint)'),
        ('ui2_manager_reads_paused(text,text)'),
        ('ui2_job_manager_reads_paused(text)')
    ) AS f(signature)
    LOOP
        IF to_regprocedure('public.' || v_rec.signature) IS NOT NULL THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.signature, p_role);
        END IF;
    END LOOP;
    EXECUTE format('GRANT UPDATE (admission_grants, admission_wait_ms, drain_ack_at, drain_ack_generation, '
        || 'drain_generation, drain_requested, owner_heartbeat_at, owner_instance, pool_active, pool_idle, pool_pending, '
        || 'pool_timeouts, pool_wait_nanos) ON TABLE public.module_runtime_control TO %I', p_role);
    EXECUTE format('GRANT INSERT (entry_id, manager_device_id, fingerprint_sha256, subject_cn, issuer_cn, not_after) '
        || 'ON TABLE public.rule_change_manager_certificate TO %I', p_role);
    RETURN 0;
END
$fn$;
REVOKE ALL ON FUNCTION ui2_apply_change_role_grants(TEXT) FROM PUBLIC;

SELECT ui2_apply_change_role_grants();
