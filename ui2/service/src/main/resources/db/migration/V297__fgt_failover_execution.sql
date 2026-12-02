-- barrier-release: V297 widens failover CHECKs and replaces ui2_job_module / ui2_failover_run_guard only to admit the FortiGate single-address unit (no existing row and no older writer is affected).
-- V297 -- FortiGate (FGCP active-passive) failover execution (docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md,
-- FROZEN -- PO APPROVED 2026-12-02 09:45; docs/design/PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md, RATIFIED).
--   1. One write gate row, inserted SIGNED_OFF on the PO's chat approval of the exact literal (2026-12-02 09:45):
--      diagnose sys ha reset-uptime, CLASS_2 operational state change like the Check Point and Palo Alto failover writes,
--      once per FortiGate failover run (1 per request), on the verified primary only, global context when VDOMs are on.
--   2. The readiness reads the run reuses (already SIGNED_OFF) record their failover use in max_frequency: once in the
--      pre-check, once in the post-check, and get system status / get system ha status once per confirmation poll pass.
--      No read is added: diagnose sys ha dump-by group is already gated (V247); diagnose sys ha history read and show
--      system ha are not used (the contract's command table says so).
--   3. failover_approval.vendor accepts 'fortinet'; an approval and a run of a FortiGate single-address unit
--      (cluster_ref 'fgt-single|<device id>') bind exactly one member, that device. Every other unit still binds two.
--   4. failover_dispatch_intent.delivery accepts SESSION_DROPPED_AFTER_SEND: the literal was written to the channel and
--      the session ended before the prompt returned. Never a reply; only the role observation confirms it.
--   5. ui2_job_module() maps fgt_cluster_failover to the failover module (V258's mapping plus this one capability).
--   6. failover_vendor_execution_switch: the audited security_admin switch of FortiGate failover execution, seeded OFF.
-- Every statement is repeatable, so the dry run can execute the file twice inside one rolled-back transaction:
--   BEGIN; \i V297__fgt_failover_execution.sql; \i V297__fgt_failover_execution.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V297_fgt_failover_execution', true);
SELECT set_config('app.action_id', 'fgt_failover_execution_by_migration', true);

-- 1. The write gate row.
INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
 ('fgt_failover_reset_uptime', 'fortinet', 'fortigate', 'top_or_global', 'SSH_EXEC', 'diagnose sys ha reset-uptime',
  'operational-state-change', 'SIGNED_OFF', 30, 'none',
  'once per FortiGate failover run (1 per request), on the verified primary only; never console-submittable',
  'its own SSH session on the enrolled cluster address (global context when VDOMs are on), after get system status on the same session names the pre-check primary',
  'reply, timeout or dropped session after the literal was written -> sent, confirmed only by the role poll (else OUTCOME_UNKNOWN); a CLI error or any prompt is never answered -> OUTCOME_UNKNOWN',
  'none expected; the answer is not stored or recorded in the transcript',
  '[]'::jsonb, 'Fortinet Technical Tip 99013 (diagnose sys ha reset-uptime, override disabled) and 144672; docs/design/FGT_HA_FAILOVER_COMMAND_RESEARCH_2026_12_02.md; contract docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md section 3; PO decision record docs/design/PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md (PO chat approval 2026-12-02 09:45)')
ON CONFLICT (gate_id) DO NOTHING;

-- 2. The reused reads say so (bounded: the named rows, only once).
UPDATE gate_registry
   SET max_frequency = max_frequency || '; FortiGate failover run (PO 2026-12-02): once in the pre-check and once in the post-check'
 WHERE gate_id IN ('fgt_show_full_configuration_system_ha', 'fgt_failover_checksum_cluster', 'fgt_failover_dump_by_group',
                   'fgt_failover_ha_failover_status', 'fgt_failover_performance_status', 'fgt_failover_arp',
                   'fgt_show_system_interface', 'fgt_context_moves')
   AND max_frequency NOT LIKE '%FortiGate failover run (PO 2026-12-02)%';
UPDATE gate_registry
   SET max_frequency = max_frequency || '; FortiGate failover run (PO 2026-12-02): once in the pre-check, once before the write, once per confirmation poll pass (default every 10 s for at most 300 s) and once in the post-check'
 WHERE gate_id IN ('fgt_get_system_status', 'fgt_get_system_ha_status')
   AND max_frequency NOT LIKE '%FortiGate failover run (PO 2026-12-02)%';

-- 3. Approvals and runs of a FortiGate single-address unit.
ALTER TABLE failover_approval DROP CONSTRAINT IF EXISTS failover_approval_vendor_check;
ALTER TABLE failover_approval ADD CONSTRAINT failover_approval_vendor_check
    CHECK (vendor IN ('check_point', 'palo_alto', 'fortinet'));

ALTER TABLE failover_approval DROP CONSTRAINT IF EXISTS failover_request_binding;
ALTER TABLE failover_approval ADD CONSTRAINT failover_request_binding CHECK (
 request_revision IS NULL OR (
  request_revision=1 AND unit_ref IS NOT NULL AND member_set_revision IS NOT NULL
  AND target_member_ids IS NOT NULL
  AND (jsonb_array_length(target_member_ids)=2
       OR vendor='fortinet' AND jsonb_array_length(target_member_ids)=1 AND vs_id IS NULL
          AND cluster_ref = 'fgt-single|' || (target_member_ids->>0))
  AND operation IS NOT NULL AND operation IN ('FAILOVER','FAILOVER_ALL_VIRTUAL_SYSTEMS')
  AND (operation='FAILOVER' OR vs_id IS NULL AND parent_approval_id IS NULL)
  AND (parent_approval_id IS NULL OR operation='FAILOVER' AND vs_id IS NOT NULL)
  AND policy IS NOT NULL AND policy IN ('ADMIN_SINGLE','OPERATION_ADMIN_TWO_PERSON')
  AND policy_version IS NOT NULL AND policy_version=1 AND initiated_by IS NOT NULL AND execution_nonce IS NOT NULL
  AND (approved_by IS NULL OR policy='ADMIN_SINGLE' AND approved_by=initiated_by
       OR policy='OPERATION_ADMIN_TWO_PERSON' AND approved_by<>initiated_by)));

-- V169's guard, byte for byte except the bound-target test: two distinct members, or (FortiGate single-address unit only)
-- the one device the unit reference names. V261's SECURITY DEFINER and search_path are restated (CREATE OR REPLACE resets them).
CREATE OR REPLACE FUNCTION ui2_failover_run_guard() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(136, 1);
 IF TG_OP='UPDATE' THEN
  IF ROW(NEW.cluster_ref,NEW.vs_id,NEW.vendor,NEW.run_kind,NEW.target_member_ids)
     IS DISTINCT FROM ROW(OLD.cluster_ref,OLD.vs_id,OLD.vendor,OLD.run_kind,OLD.target_member_ids)
     OR (OLD.mutation_possible AND NOT NEW.mutation_possible) THEN
   RAISE EXCEPTION 'FAILOVER_TARGET_IMMUTABLE';
  END IF;
  IF OLD.state IN ('DONE','STOPPED') AND NEW.state NOT IN ('DONE','STOPPED') THEN
   RAISE EXCEPTION 'FAILOVER_TERMINAL';
  END IF;
 END IF;
 IF NEW.run_kind='FAILOVER' AND NEW.state NOT IN ('DONE','STOPPED') THEN
  IF jsonb_typeof(NEW.target_member_ids)<>'array' THEN RAISE EXCEPTION 'TARGET_NOT_BOUND'; END IF;
  IF NOT (
      jsonb_array_length(NEW.target_member_ids)=2
      AND jsonb_typeof(NEW.target_member_ids->0)='string' AND jsonb_typeof(NEW.target_member_ids->1)='string'
      AND NEW.target_member_ids->0 <> NEW.target_member_ids->1
     OR NEW.vendor='fortinet' AND NEW.vs_id IS NULL AND jsonb_array_length(NEW.target_member_ids)=1
      AND jsonb_typeof(NEW.target_member_ids->0)='string'
      AND NEW.cluster_ref = 'fgt-single|' || (NEW.target_member_ids->>0)) THEN RAISE EXCEPTION 'TARGET_NOT_BOUND'; END IF;
  IF EXISTS (SELECT 1 FROM failover_quarantine q WHERE q.active AND
      (q.cluster_ref=NEW.cluster_ref OR EXISTS (
       SELECT 1 FROM jsonb_array_elements_text(q.quarantined_member_ids) AS m(member_id)
       WHERE NEW.target_member_ids @> jsonb_build_array(m.member_id)))) THEN
   RAISE EXCEPTION 'OPEN_INCIDENT';
  END IF;
 END IF;
 IF NEW.run_kind='FAILOVER' AND NEW.state='STOPPED' AND NEW.mutation_possible
    AND NOT (NEW.outcome IS NOT DISTINCT FROM 'MUTATION_DISABLED_BEFORE_SEND' AND EXISTS (
      SELECT 1 FROM failover_dispatch_intent i WHERE i.run_id=NEW.run_id AND i.delivery='NOT_SENT')
      AND NOT EXISTS (SELECT 1 FROM failover_dispatch_intent i WHERE i.run_id=NEW.run_id
        AND i.delivery<>'NOT_SENT')) THEN
  INSERT INTO failover_quarantine(cluster_ref,execution_id,reason,quarantined_member_ids)
   VALUES(NEW.cluster_ref,NEW.run_id,'MUTATION_STOPPED',NEW.target_member_ids)
   ON CONFLICT(cluster_ref,execution_id) DO NOTHING;
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.ui2_failover_run_guard() FROM PUBLIC;

-- 4. The FortiGate write's delivery when the session ended after the literal was written.
ALTER TABLE failover_dispatch_intent DROP CONSTRAINT IF EXISTS failover_dispatch_intent_delivery_check;
ALTER TABLE failover_dispatch_intent ADD CONSTRAINT failover_dispatch_intent_delivery_check
    CHECK (delivery IN ('MAY_HAVE_BEEN_SENT','REPLY_RECEIVED','UNKNOWN','NOT_SENT','SESSION_DROPPED_AFTER_SEND'));

-- 5. The failover run's job of a FortiGate unit belongs to the failover module (V258 plus fgt_cluster_failover).
CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

-- 6. The FortiGate failover execution switch: one row, OFF until a security_admin turns it on (audited, reason required).
CREATE TABLE IF NOT EXISTS failover_vendor_execution_switch (
    vendor TEXT PRIMARY KEY CHECK (vendor = 'fortinet'),
    enabled BOOLEAN NOT NULL DEFAULT false,
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE failover_vendor_execution_switch IS
    'FortiGate failover execution switch (PO 2026-12-02, FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md section 2): read by the service and the worker before every FortiGate failover request and run; a missing or unreadable row means off. Changed only through the audited security_admin path; never deleted.';

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('failover_vendor_execution_switch', 'reason', 2, 'operator free text (FortiGate failover execution switch reason)'),
    ('failover_vendor_execution_switch', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS trg_audit_failover_vendor_execution_switch ON failover_vendor_execution_switch;
CREATE TRIGGER trg_audit_failover_vendor_execution_switch
    AFTER INSERT OR UPDATE OR DELETE ON failover_vendor_execution_switch
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('vendor');

GRANT SELECT, INSERT, UPDATE ON failover_vendor_execution_switch TO ui2_app;
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, UPDATE'),
        ('ui2_failover', 'SELECT'),
        ('ui2_worker_general', 'SELECT')
    ) AS g(role_name, privs)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.failover_vendor_execution_switch TO %I', v_rec.privs, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

INSERT INTO failover_vendor_execution_switch (vendor, enabled, reason, updated_by) VALUES
    ('fortinet', false, 'Seeded OFF: fail-closed default (PO 2026-12-02 FortiGate failover execution contract)', 'migration:V297')
ON CONFLICT (vendor) DO NOTHING;
