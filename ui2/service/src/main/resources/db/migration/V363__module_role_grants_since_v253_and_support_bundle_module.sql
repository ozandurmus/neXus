-- barrier-release: V363 replaces ui2_job_module only to map the four *_support_bundle types (NULL until now) to diagnostics, and replaces ui2_apply_module_role_grants only to add rows (V261's body is kept as it is; GRANT only, never REVOKE); no other mapping and no application SQL changes, so an older image keeps working on this schema.
-- V363 -- Module independence phase 2, step 5 (truth sync; docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md sections 4 and 5, PO approval
-- 2026-12-09 00:20): per-module database role grants for every table created since V253, and the claim path of the support bundles (C-3).
--
-- 1. Grant refresh. ui2_apply_module_role_grants() (V242, V261) knew the tables up to V252. The 65 tables created by V256..V362 were granted only
--    by the one-off statements of their own migrations, and only to roles that existed when that migration ran (ui2_service almost everywhere): a
--    module role created later, or a grant run again, never got them. The function below is V261's body plus 103 table rows, nine function rows and
--    nothing else; the hook of deploy/ui2/10-configmap.yaml keeps calling it unchanged. It is repeatable (GRANT only, a role that does not exist is
--    skipped with a NOTICE, as before) and it revokes nothing, so ui2_app and every earlier grant stay as they are. No role is created or altered,
--    no workload switches its login, no secret appears here.
--
-- 2. Which role gets a table (rule R1). A module role gets a table when code that runs in that role's own pod touches it, with the privileges
--    that code needs (the carried-over ui2_scheduler rows are the exception: its producers run in the service today). Every one of the 65 tables is read or written by ui2_service; a table owned by another unit but touched only by service code
--    (all log_*, rou_ledger_*, zone_matrix_*, policy_change_*, event_*, script_*) is granted to ui2_service alone: the owning unit's pod would
--    gain access it never uses, and the day a producer moves into that pod its grant is added in that step. The rows that came from the tables'
--    own migrations (V256, V258, V260, V266, V268, V272, V273, V281-V283, V286-V288, V291, V297, V300, V313, V322-V331, V338, V339, V342, V344,
--    V354, V355, V359, V360, V362) are carried over unchanged, including the ui2_scheduler rows of the script and failover tables. One row set is
--    new: ui2_diagnostics gets the five snmp_* / device_metric_* tables with the same privileges ui2_worker_general holds today, because the SNMP
--    poller is diagnostics code (MODULE_MAP: snmp -> diagnostics) that runs in the general worker until D2 retires it.
--
-- 3. Owning unit of every table created since V253 (unit names as in ui2/MODULE_MAP.yaml, persistence package or service package; failover and
--    diagnostics separate per D2; the same list, machine readable, is ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv,
--    which ModuleRoleGrantDecisionFenceTest requires for every later table):
--   unit failover  (persistence/failover (D2: its own unit); the failover worker reads, the service writes)
--     failover_sequence  V256;  failover_actor_authority  V260;  failover_vendor_execution_switch  V297;
--   unit script  (persistence/script; only service code touches these tables (the broker pod reads none of them))
--     script_run  V258;  script_run_notification  V266;  script_execution_settings  V338;
--   unit policy  (persistence/policy, zonematrix, changes; the policy worker touches only pan_policy_*, the rest is service code)
--     zone_matrix_finding  V267;  zone_matrix_run  V267;  pan_policy_json_chunk  V288;
--     pan_policy_object_inventory  V288;  pan_policy_snapshot_scope  V288;  cutover_settings  V313;
--     zone_matrix_settings  V339;  policy_change_proposal  V344;  policy_change_proposal_event  V344;
--     policy_change_proposal_item  V344;  change_feed_settings  V354;  policy_schedule_settings  V360;
--     overview_attention_settings  V362;
--   unit diagnostics  (persistence/snmp, logdetect, rouledger (D2: its own unit); the SNMP poller is worker code, log detection and the ledger run in the service today)
--     device_metric_hourly  V268;  device_metric_sample  V268;  snmp_poll_state  V268;  snmp_polling_override  V268;
--     snmp_polling_settings  V268;  log_coverage  V272;  log_detection_settings  V272;  log_event_count  V272;
--     log_finding  V272;  log_finding_action  V272;  log_index_state  V272;  log_provisional_template  V273;
--     log_template  V273;  log_template_catalog  V273;  log_template_count  V273;  log_template_device_stat  V273;
--     log_template_device_window  V273;  log_template_index_state  V273;  log_finding_suppression  V282;
--     log_template_reclassification  V283;  rou_ledger_coverage  V286;  rou_ledger_cumulative  V286;
--     rou_ledger_daily  V286;  rou_ledger_gateway_alias  V286;  rou_ledger_rule  V286;  rou_ledger_upload  V286;
--     rou_ledger_value_set  V286;  log_event_count_daily  V300;  log_retention_state  V300;  log_review_label  V331;
--     log_review_sample  V331;  log_review_sample_item  V331;  rou_ledger_settings  V342;
--   unit configuration  (persistence/device/configuration; the configuration collector writes, the service reads)
--     device_admin_account  V287;
--   unit backup  (service/device/backup (the repository sits in the shared core package artefact))
--     backup_deviation_settings  V355;
--   unit reporting  (persistence/report, service/report)
--     report_settings  V359;
--   unit platform-shared  (persistence/advisory, eventtrigger (service only); event_trigger_settings is read by every claiming role)
--     advisory_fix_rule_decision  V281;  event_trigger_settings  V291;  event_intake_counter_hour  V322;
--     event_trigger_scope  V323;  policy_change_event  V323;  event_intake_limit_setting  V324;
--     event_intake_retention_setting  V325;  event_intake_counter_setting  V327;  event_intake_listener_setting  V330;
--     event_intake_source  V330;
--   UNKNOWN (no module role is granted, ui2_app keeps its access): none. Two placements are by package only and are the PO's to confirm:
--   overview_attention_settings (Home screen thresholds, repository in persistence/changes, so unit policy) and backup_deviation_settings
--   (repository in the shared core package artefact, service class in service/device/backup, so unit backup).
--
-- 4. Also here, because the same roles call them: EXECUTE on audit_script_output_download (V258, ui2_service) and on ui2_failover_actor_standing /
--    ui2_failover_same_person (V260, service, scheduler, failover, general), and SELECT on event_trigger_settings for ui2_script_runner when that
--    role exists (the claim statement reads it; ui2_apply_script_runner_role_grants of V258 does not list it and is not replaced here).
--
-- 5. C-3. ui2_job_module() returned NULL for cp_support_bundle, pan_support_bundle, asa_support_bundle and fgt_support_bundle although the general
--    worker lists them (WorkerClaimLoop) and ui2_capability_owner_module (V261) already says diagnostics. The claim statement joins on the module of the
--    capability and the claim fence trigger (V128, ui2_fence_claim) raises CLAIM_OWNER_OR_CAPACITY_DENIED when it finds none, so a support bundle job
--    could not be claimed at all. The mapping below is V297's plus those four capabilities in the diagnostics branch (diagnostics 8 + 4 support
--    bundles, Q2) and nothing else; PathValidationFenceTest pins that. Claimed by whom: diagnostics is still on the general fallback (phase 2 step 7 lists six fallback rows), so the general
--    worker claims them, exactly as its claim list already expects. Any support bundle job still REQUESTED when this runs becomes claimable at once;
--    count them first (dry run below).
--
-- Dry run (a scratch database, or a transaction that is rolled back; on the live database never without the ROLLBACK):
--   BEGIN;
--   \i V363__module_role_grants_since_v253_and_support_bundle_module.sql
--   \i V363__module_role_grants_since_v253_and_support_bundle_module.sql              -- the second run must change nothing
--   SELECT ui2_job_module(c) FROM unnest(ARRAY['cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle']) AS c;   -- four times diagnostics
--   SELECT ui2_apply_module_role_grants();                                              -- 0 when the eleven module roles exist
--   SELECT count(*) FROM jobs WHERE state = 'REQUESTED' AND capability_id LIKE '%\_support\_bundle';   -- jobs that become claimable
--   SELECT has_table_privilege('ui2_diagnostics', 'public.snmp_poll_state', 'INSERT');  -- true when ui2_diagnostics exists
--   ROLLBACK;

CREATE OR REPLACE FUNCTION ui2_apply_module_role_grants(p_role_prefix TEXT DEFAULT 'ui2_')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_suffixes CONSTANT TEXT[] := ARRAY['service', 'policy', 'packet_analysis', 'backup', 'inventory',
        'diagnostics', 'failover', 'configuration', 'compliance', 'scheduler', 'worker_general'];
    v_suffix  TEXT;
    v_role    TEXT;
    v_present TEXT[] := ARRAY[]::TEXT[];
    v_missing INTEGER := 0;
    v_rec     RECORD;
    v_privs   TEXT;
BEGIN
    FOREACH v_suffix IN ARRAY v_suffixes LOOP
        v_role := p_role_prefix || v_suffix;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            v_present := array_append(v_present, v_suffix);
            EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', v_role);
            BEGIN
                EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), v_role);
            EXCEPTION WHEN insufficient_privilege THEN
                RAISE NOTICE 'CONNECT on database % was not granted to % (not the database owner); grant it as the owner',
                    current_database(), v_role;
            END;
        ELSE
            v_missing := v_missing + 1;
            RAISE NOTICE 'module database role % does not exist; its grants are skipped until it exists (then run SELECT ui2_apply_module_role_grants())', v_role;
        END IF;
    END LOOP;

    -- Tables and views: (relation, role suffix, privilege letters).
    FOR v_rec IN
        SELECT g.table_name, g.role_suffix, g.privs
        FROM (VALUES
        ('actor_authz_state', 'service', 'SIUD'),
        ('advisory', 'service', 'SIUD'),
        ('advisory', 'compliance', 'S'),
        ('advisory_feed_run', 'service', 'SIUD'),
        ('advisory_feed_run', 'scheduler', 'SIU'),
        ('advisory_feed_run', 'worker_general', 'SIU'),
        ('advisory_product_rule', 'service', 'S'),
        ('advisory_product_rule', 'compliance', 'S'),
        ('artefact_retention_ledger', 'service', 'SI'),
        ('artefact_retention_ledger', 'backup', 'SI'),
        ('artefact_retention_ledger', 'worker_general', 'SI'),
        ('artefact_store_quota', 'service', 'SIUD'),
        ('artefact_store_quota', 'backup', 'S'),
        ('artefact_store_quota', 'diagnostics', 'S'),
        ('artefact_store_quota', 'configuration', 'S'),
        ('artefact_store_quota', 'worker_general', 'S'),
        ('artefact_store_refusal', 'service', 'SI'),
        ('artefact_store_refusal', 'backup', 'I'),
        ('artefact_store_refusal', 'diagnostics', 'I'),
        ('artefact_store_refusal', 'configuration', 'I'),
        ('artefact_store_refusal', 'worker_general', 'I'),
        ('asa_config_relation', 'service', 'SIUD'),
        ('asa_config_relation', 'backup', 'SIU'),
        ('asa_config_relation', 'worker_general', 'SIU'),
        ('audit_log', 'service', 'S'),
        ('audit_log', 'scheduler', 'S'),
        ('audit_log', 'worker_general', 'S'),
        ('authz_decisions', 'service', 'SI'),
        ('backup_artefact', 'service', 'SUD'),
        ('backup_artefact', 'backup', 'SIUD'),
        ('backup_artefact', 'configuration', 'S'),
        ('backup_artefact', 'compliance', 'S'),
        ('backup_artefact', 'scheduler', 'S'),
        ('backup_artefact', 'worker_general', 'SIUD'),
        ('backup_artefact_content_listing', 'service', 'SD'),
        ('backup_artefact_content_listing', 'backup', 'SIUD'),
        ('backup_artefact_content_listing', 'worker_general', 'SIUD'),
        ('backup_artefact_deletion_request', 'service', 'SIUD'),
        ('backup_artefact_deletion_request', 'backup', 'SU'),
        ('backup_artefact_deletion_request', 'worker_general', 'SU'),
        ('backup_artefact_entry', 'service', 'SD'),
        ('backup_artefact_entry', 'backup', 'SIUD'),
        ('backup_artefact_entry', 'configuration', 'S'),
        ('backup_artefact_entry', 'worker_general', 'SIUD'),
        ('backup_artefact_retrieval', 'service', 'SI'),
        ('backup_baseline', 'service', 'SIUD'),
        ('backup_baseline', 'backup', 'SIU'),
        ('backup_baseline', 'worker_general', 'SIU'),
        ('backup_deviation_record', 'service', 'SU'),
        ('backup_deviation_record', 'backup', 'SIU'),
        ('backup_deviation_record', 'worker_general', 'SIU'),
        ('backup_endpoint_ineligibility', 'service', 'SD'),
        ('backup_endpoint_ineligibility', 'backup', 'SID'),
        ('backup_endpoint_ineligibility', 'scheduler', 'S'),
        ('backup_endpoint_ineligibility', 'worker_general', 'SID'),
        ('backup_policy', 'service', 'SU'),
        ('backup_policy', 'backup', 'S'),
        ('backup_policy', 'scheduler', 'SU'),
        ('backup_policy', 'worker_general', 'SU'),
        ('checkpoint_jumbo_page_load', 'service', 'SIUD'),
        ('checkpoint_jumbo_statement', 'service', 'SIUD'),
        ('cluster_member_diff', 'service', 'SID'),
        ('cluster_member_diff', 'configuration', 'SID'),
        ('cluster_member_diff', 'compliance', 'S'),
        ('cluster_member_diff', 'worker_general', 'SID'),
        ('compliance_evaluation', 'service', 'SIUD'),
        ('compliance_evaluation', 'compliance', 'SIUD'),
        ('configuration_artefact', 'service', 'SD'),
        ('configuration_artefact', 'diagnostics', 'S'),
        ('configuration_artefact', 'failover', 'S'),
        ('configuration_artefact', 'configuration', 'SIU'),
        ('configuration_artefact', 'compliance', 'S'),
        ('configuration_artefact', 'worker_general', 'SIU'),
        ('configuration_notification', 'service', 'SUD'),
        ('configuration_notification', 'configuration', 'SIU'),
        ('configuration_notification', 'scheduler', 'SU'),
        ('configuration_notification', 'worker_general', 'SIU'),
        ('configuration_run_deviation_entry', 'service', 'SIUD'),
        ('configuration_run_deviation_entry', 'configuration', 'SIUD'),
        ('configuration_run_deviation_entry', 'compliance', 'S'),
        ('configuration_run_deviation_entry', 'worker_general', 'SIUD'),
        ('configuration_run_deviation_summary', 'service', 'SIUD'),
        ('configuration_run_deviation_summary', 'configuration', 'SIUD'),
        ('configuration_run_deviation_summary', 'compliance', 'S'),
        ('configuration_run_deviation_summary', 'worker_general', 'SIUD'),
        ('cp_device_archive', 'service', 'S'),
        ('cp_device_archive', 'backup', 'SIU'),
        ('cp_device_archive', 'configuration', 'S'),
        ('cp_device_archive', 'worker_general', 'SIU'),
        ('cp_domain_server_placement', 'service', 'SD'),
        ('cp_domain_server_placement', 'policy', 'SIUD'),
        ('cp_domain_server_placement', 'inventory', 'SIUD'),
        ('cp_domain_server_placement', 'worker_general', 'SIUD'),
        ('cp_inventory_projection', 'service', 'SD'),
        ('cp_inventory_projection', 'inventory', 'SIUD'),
        ('cp_inventory_projection', 'worker_general', 'SIUD'),
        ('cp_policy_domain_run', 'service', 'SD'),
        ('cp_policy_domain_run', 'policy', 'SIU'),
        ('cp_policy_domain_run', 'worker_general', 'SIU'),
        ('cp_policy_json_chunk', 'service', 'SD'),
        ('cp_policy_json_chunk', 'policy', 'SIUD'),
        ('cp_policy_json_chunk', 'worker_general', 'SIUD'),
        ('cp_policy_object_inventory', 'service', 'SD'),
        ('cp_policy_object_inventory', 'policy', 'SIUD'),
        ('cp_policy_object_inventory', 'worker_general', 'SIUD'),
        ('credential_failure_alert', 'service', 'SU'),
        ('credential_failure_alert', 'policy', 'SIU'),
        ('credential_failure_alert', 'backup', 'SIU'),
        ('credential_failure_alert', 'inventory', 'SIU'),
        ('credential_failure_alert', 'diagnostics', 'SIU'),
        ('credential_failure_alert', 'failover', 'SIU'),
        ('credential_failure_alert', 'configuration', 'SIU'),
        ('credential_failure_alert', 'scheduler', 'S'),
        ('credential_failure_alert', 'worker_general', 'SIU'),
        ('credential_references', 'service', 'SIUD'),
        ('credential_references', 'policy', 'S'),
        ('credential_references', 'backup', 'S'),
        ('credential_references', 'inventory', 'S'),
        ('credential_references', 'diagnostics', 'S'),
        ('credential_references', 'failover', 'S'),
        ('credential_references', 'configuration', 'S'),
        ('credential_references', 'worker_general', 'S'),
        ('credentials', 'service', 'SIUD'),
        ('credentials', 'policy', 'S'),
        ('credentials', 'backup', 'S'),
        ('credentials', 'inventory', 'S'),
        ('credentials', 'diagnostics', 'S'),
        ('credentials', 'failover', 'S'),
        ('credentials', 'configuration', 'S'),
        ('credentials', 'worker_general', 'S'),
        ('cutover_assessment', 'service', 'SIUD'),
        ('cutover_assessment_flow', 'service', 'SIUD'),
        ('cutover_segment', 'service', 'SIUD'),
        ('device_configuration_index', 'service', 'SD'),
        ('device_configuration_index', 'configuration', 'SIUD'),
        ('device_configuration_index', 'compliance', 'S'),
        ('device_configuration_index', 'worker_general', 'SIUD'),
        ('device_configuration_override', 'service', 'SIUD'),
        ('device_configuration_override', 'configuration', 'S'),
        ('device_configuration_override', 'compliance', 'S'),
        ('device_configuration_override', 'worker_general', 'S'),
        ('device_configuration_run', 'service', 'SD'),
        ('device_configuration_run', 'diagnostics', 'S'),
        ('device_configuration_run', 'failover', 'S'),
        ('device_configuration_run', 'configuration', 'SIU'),
        ('device_configuration_run', 'compliance', 'S'),
        ('device_configuration_run', 'scheduler', 'S'),
        ('device_configuration_run', 'worker_general', 'SIU'),
        ('device_crash_alert', 'service', 'SUD'),
        ('device_crash_alert', 'inventory', 'SIU'),
        ('device_crash_alert', 'diagnostics', 'SIU'),
        ('device_crash_alert', 'scheduler', 'S'),
        ('device_crash_alert', 'worker_general', 'SIU'),
        ('device_crash_entry', 'service', 'SD'),
        ('device_crash_entry', 'inventory', 'SIU'),
        ('device_crash_entry', 'diagnostics', 'SIU'),
        ('device_crash_entry', 'worker_general', 'SIU'),
        ('device_identity_check', 'service', 'SIUD'),
        ('device_identity_check', 'policy', 'SI'),
        ('device_identity_check', 'backup', 'SI'),
        ('device_identity_check', 'inventory', 'SIU'),
        ('device_identity_check', 'diagnostics', 'SI'),
        ('device_identity_check', 'failover', 'SI'),
        ('device_identity_check', 'configuration', 'SI'),
        ('device_identity_check', 'worker_general', 'SIU'),
        ('device_install_event', 'service', 'SIUD'),
        ('device_install_event', 'backup', 'SIU'),
        ('device_install_event', 'inventory', 'SIU'),
        ('device_install_event', 'configuration', 'SIU'),
        ('device_install_event', 'worker_general', 'SIU'),
        ('device_interface', 'service', 'SD'),
        ('device_interface', 'inventory', 'SIUD'),
        ('device_interface', 'diagnostics', 'SIU'),
        ('device_interface', 'worker_general', 'SIUD'),
        ('device_interface_address', 'service', 'SD'),
        ('device_interface_address', 'inventory', 'SIUD'),
        ('device_interface_address', 'diagnostics', 'SIU'),
        ('device_interface_address', 'worker_general', 'SIUD'),
        ('device_inventory_ha', 'service', 'SD'),
        ('device_inventory_ha', 'inventory', 'SIUD'),
        ('device_inventory_ha', 'failover', 'S'),
        ('device_inventory_ha', 'compliance', 'S'),
        ('device_inventory_ha', 'worker_general', 'SIUD'),
        ('device_inventory_run', 'service', 'SD'),
        ('device_inventory_run', 'inventory', 'SIU'),
        ('device_inventory_run', 'failover', 'S'),
        ('device_inventory_run', 'compliance', 'S'),
        ('device_inventory_run', 'scheduler', 'S'),
        ('device_inventory_run', 'worker_general', 'SIU'),
        ('device_license_item', 'service', 'SIUD'),
        ('device_license_item', 'inventory', 'SIUD'),
        ('device_license_item', 'compliance', 'S'),
        ('device_license_item', 'worker_general', 'SIUD'),
        ('device_lifecycle_read', 'service', 'SIUD'),
        ('device_lifecycle_read', 'inventory', 'SIU'),
        ('device_lifecycle_read', 'compliance', 'S'),
        ('device_lifecycle_read', 'worker_general', 'SIU'),
        ('device_live_patch_item', 'service', 'SIUD'),
        ('device_live_patch_item', 'inventory', 'SIUD'),
        ('device_live_patch_item', 'compliance', 'S'),
        ('device_live_patch_item', 'worker_general', 'SIUD'),
        ('device_onboarding', 'service', 'SIUD'),
        ('device_onboarding', 'inventory', 'SIU'),
        ('device_onboarding', 'worker_general', 'SIU'),
        ('device_platform_facts', 'service', 'SIUD'),
        ('device_platform_facts', 'policy', 'S'),
        ('device_platform_facts', 'backup', 'SIU'),
        ('device_platform_facts', 'inventory', 'SIU'),
        ('device_platform_facts', 'diagnostics', 'S'),
        ('device_platform_facts', 'failover', 'S'),
        ('device_platform_facts', 'configuration', 'SIU'),
        ('device_platform_facts', 'compliance', 'S'),
        ('device_platform_facts', 'worker_general', 'SIU'),
        ('device_policy_install', 'service', 'SD'),
        ('device_policy_install', 'policy', 'S'),
        ('device_policy_install', 'inventory', 'SIUD'),
        ('device_policy_install', 'compliance', 'S'),
        ('device_policy_install', 'worker_general', 'SIUD'),
        ('device_route', 'service', 'SD'),
        ('device_route', 'inventory', 'SIUD'),
        ('device_route', 'diagnostics', 'S'),
        ('device_route', 'worker_general', 'SIUD'),
        ('device_secret_reference', 'service', 'SIUD'),
        ('device_secret_reference', 'policy', 'S'),
        ('device_secret_reference', 'backup', 'S'),
        ('device_secret_reference', 'inventory', 'S'),
        ('device_secret_reference', 'diagnostics', 'S'),
        ('device_secret_reference', 'failover', 'S'),
        ('device_secret_reference', 'configuration', 'S'),
        ('device_secret_reference', 'worker_general', 'S'),
        ('device_software_version_history', 'service', 'SIUD'),
        ('device_software_version_history', 'backup', 'SIU'),
        ('device_software_version_history', 'inventory', 'SIU'),
        ('device_software_version_history', 'configuration', 'SIU'),
        ('device_software_version_history', 'worker_general', 'SIU'),
        ('devices', 'service', 'SIUD'),
        ('devices', 'policy', 'S'),
        ('devices', 'backup', 'S'),
        ('devices', 'inventory', 'SU'),
        ('devices', 'diagnostics', 'S'),
        ('devices', 'failover', 'S'),
        ('devices', 'configuration', 'S'),
        ('devices', 'compliance', 'S'),
        ('devices', 'scheduler', 'S'),
        ('devices', 'worker_general', 'SU'),
        ('discovery_acknowledgement', 'service', 'SIUD'),
        ('discovery_candidate', 'service', 'SIUD'),
        ('discovery_candidate', 'inventory', 'SIU'),
        ('discovery_candidate', 'failover', 'S'),
        ('discovery_candidate', 'worker_general', 'SIU'),
        ('discovery_run', 'service', 'SIUD'),
        ('discovery_run', 'inventory', 'SIU'),
        ('discovery_run', 'scheduler', 'SI'),
        ('discovery_run', 'worker_general', 'SIU'),
        ('endpoint_admission', 'service', 'SIUD'),
        ('endpoint_admission', 'policy', 'SIUD'),
        ('endpoint_admission', 'backup', 'SIUD'),
        ('endpoint_admission', 'inventory', 'SIUD'),
        ('endpoint_admission', 'diagnostics', 'SIUD'),
        ('endpoint_admission', 'failover', 'SIUD'),
        ('endpoint_admission', 'configuration', 'SIUD'),
        ('endpoint_admission', 'worker_general', 'SIUD'),
        ('endpoints', 'service', 'SIUD'),
        ('endpoints', 'policy', 'S'),
        ('endpoints', 'backup', 'S'),
        ('endpoints', 'inventory', 'SU'),
        ('endpoints', 'diagnostics', 'S'),
        ('endpoints', 'failover', 'S'),
        ('endpoints', 'configuration', 'S'),
        ('endpoints', 'compliance', 'S'),
        ('endpoints', 'scheduler', 'S'),
        ('endpoints', 'worker_general', 'SU'),
        ('failover_approval', 'service', 'SIUD'),
        ('failover_approval', 'failover', 'SU'),
        ('failover_approval', 'scheduler', 'S'),
        ('failover_approval', 'worker_general', 'SU'),
        ('failover_check_result', 'service', 'SD'),
        ('failover_check_result', 'failover', 'SIU'),
        ('failover_check_result', 'worker_general', 'SIU'),
        ('failover_dispatch_intent', 'service', 'SD'),
        ('failover_dispatch_intent', 'failover', 'SIU'),
        ('failover_dispatch_intent', 'worker_general', 'SIU'),
        ('failover_grant_consumption', 'service', 'SI'),
        ('failover_grant_consumption', 'failover', 'SI'),
        ('failover_grant_consumption', 'scheduler', 'SI'),
        ('failover_grant_consumption', 'worker_general', 'SI'),
        ('failover_quarantine', 'service', 'SIUD'),
        ('failover_quarantine', 'failover', 'SIU'),
        ('failover_quarantine', 'scheduler', 'S'),
        ('failover_quarantine', 'worker_general', 'SIU'),
        ('failover_resume', 'service', 'SIU'),
        ('failover_resume', 'failover', 'SU'),
        ('failover_resume', 'worker_general', 'SU'),
        ('failover_run', 'service', 'SIUD'),
        ('failover_run', 'failover', 'SU'),
        ('failover_run', 'scheduler', 'SIU'),
        ('failover_run', 'worker_general', 'SIU'),
        ('failover_schedule_ledger', 'service', 'SI'),
        ('failover_schedule_ledger', 'failover', 'SI'),
        ('failover_schedule_ledger', 'scheduler', 'SI'),
        ('failover_schedule_ledger', 'worker_general', 'SI'),
        ('failover_schedules', 'service', 'SIUD'),
        ('failover_schedules', 'failover', 'SU'),
        ('failover_schedules', 'scheduler', 'SU'),
        ('failover_schedules', 'worker_general', 'SU'),
        ('gate_registry', 'service', 'SIUD'),
        ('gate_registry', 'policy', 'S'),
        ('gate_registry', 'packet_analysis', 'S'),
        ('gate_registry', 'backup', 'S'),
        ('gate_registry', 'inventory', 'S'),
        ('gate_registry', 'diagnostics', 'S'),
        ('gate_registry', 'failover', 'S'),
        ('gate_registry', 'configuration', 'S'),
        ('gate_registry', 'compliance', 'S'),
        ('gate_registry', 'scheduler', 'S'),
        ('gate_registry', 'worker_general', 'S'),
        ('grid_member', 'service', 'SD'),
        ('grid_member', 'inventory', 'SIUD'),
        ('grid_member', 'worker_general', 'SIUD'),
        ('ha_pair_identity', 'service', 'S'),
        ('ha_pair_identity', 'inventory', 'SIU'),
        ('ha_pair_identity', 'failover', 'S'),
        ('ha_pair_identity', 'configuration', 'S'),
        ('ha_pair_identity', 'worker_general', 'SIU'),
        ('https_endpoint_cert_trust', 'service', 'SIUD'),
        ('https_endpoint_cert_trust', 'policy', 'SIU'),
        ('https_endpoint_cert_trust', 'backup', 'SIU'),
        ('https_endpoint_cert_trust', 'inventory', 'SIU'),
        ('https_endpoint_cert_trust', 'diagnostics', 'SIU'),
        ('https_endpoint_cert_trust', 'failover', 'SIU'),
        ('https_endpoint_cert_trust', 'configuration', 'SIU'),
        ('https_endpoint_cert_trust', 'worker_general', 'SIU'),
        ('infoblox_grid_summary', 'service', 'SD'),
        ('infoblox_grid_summary', 'inventory', 'SIUD'),
        ('infoblox_grid_summary', 'worker_general', 'SIUD'),
        ('job_reconciliation', 'service', 'S'),
        ('job_reconciliation', 'scheduler', 'SI'),
        ('job_reconciliation', 'worker_general', 'SI'),
        ('job_step_attempt', 'service', 'S'),
        ('job_step_attempt', 'policy', 'SIU'),
        ('job_step_attempt', 'packet_analysis', 'SIU'),
        ('job_step_attempt', 'backup', 'SIU'),
        ('job_step_attempt', 'inventory', 'SIU'),
        ('job_step_attempt', 'diagnostics', 'SIU'),
        ('job_step_attempt', 'failover', 'SIU'),
        ('job_step_attempt', 'configuration', 'SIU'),
        ('job_step_attempt', 'scheduler', 'SU'),
        ('job_step_attempt', 'worker_general', 'SIU'),
        ('job_steps', 'service', 'SIUD'),
        ('job_steps', 'policy', 'SIU'),
        ('job_steps', 'packet_analysis', 'SIU'),
        ('job_steps', 'backup', 'SIU'),
        ('job_steps', 'inventory', 'SIU'),
        ('job_steps', 'diagnostics', 'SIU'),
        ('job_steps', 'failover', 'SIU'),
        ('job_steps', 'configuration', 'SIU'),
        ('job_steps', 'scheduler', 'SU'),
        ('job_steps', 'worker_general', 'SIU'),
        ('jobs', 'service', 'SIUD'),
        ('jobs', 'policy', 'SU'),
        ('jobs', 'packet_analysis', 'SU'),
        ('jobs', 'backup', 'SU'),
        ('jobs', 'inventory', 'SIU'),
        ('jobs', 'diagnostics', 'SU'),
        ('jobs', 'failover', 'SU'),
        ('jobs', 'configuration', 'SU'),
        ('jobs', 'scheduler', 'SIU'),
        ('jobs', 'worker_general', 'SIU'),
        ('known_exploited_cve', 'service', 'SIUD'),
        ('known_exploited_cve', 'compliance', 'S'),
        ('ldap_settings', 'service', 'SIU'),
        ('lifecycle_catalog', 'service', 'SIU'),
        ('lifecycle_catalog', 'compliance', 'S'),
        ('lifecycle_catalog_upload', 'service', 'SIUD'),
        ('lifecycle_feed_run', 'service', 'SIUD'),
        ('lifecycle_vendor_entry', 'service', 'SIUD'),
        ('local_auth_mode_settings', 'service', 'SIU'),
        ('local_break_glass_event', 'service', 'SI'),
        ('local_credentials', 'service', 'SIUD'),
        ('local_password_history', 'service', 'SID'),
        ('local_password_policy_settings', 'service', 'SIUD'),
        ('management_endpoint_pan_cert_trust', 'service', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'policy', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'backup', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'inventory', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'diagnostics', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'failover', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'configuration', 'SIU'),
        ('management_endpoint_pan_cert_trust', 'worker_general', 'SIU'),
        ('management_endpoint_ssh_trust', 'service', 'SIU'),
        ('management_endpoint_ssh_trust', 'policy', 'SIU'),
        ('management_endpoint_ssh_trust', 'backup', 'SIU'),
        ('management_endpoint_ssh_trust', 'inventory', 'SIU'),
        ('management_endpoint_ssh_trust', 'diagnostics', 'SIU'),
        ('management_endpoint_ssh_trust', 'failover', 'SIU'),
        ('management_endpoint_ssh_trust', 'configuration', 'SIU'),
        ('management_endpoint_ssh_trust', 'worker_general', 'SIU'),
        ('module_runtime_control', 'service', 'S'),
        ('module_runtime_control', 'policy', 'S'),
        ('module_runtime_control', 'packet_analysis', 'S'),
        ('module_runtime_control', 'backup', 'S'),
        ('module_runtime_control', 'inventory', 'S'),
        ('module_runtime_control', 'diagnostics', 'S'),
        ('module_runtime_control', 'failover', 'S'),
        ('module_runtime_control', 'configuration', 'S'),
        ('module_runtime_control', 'compliance', 'S'),
        ('module_runtime_control', 'scheduler', 'S'),
        ('module_runtime_control', 'worker_general', 'S'),
        ('notification_routes', 'service', 'SIUD'),
        ('notification_routes', 'scheduler', 'S'),
        ('notification_routes', 'worker_general', 'S'),
        ('notification_settings', 'service', 'SU'),
        ('notification_settings', 'scheduler', 'S'),
        ('notification_settings', 'worker_general', 'S'),
        ('notification_state', 'service', 'SIUD'),
        ('notification_state', 'scheduler', 'SIU'),
        ('notification_state', 'worker_general', 'SIU'),
        ('packet_analysis_capture', 'service', 'SIUD'),
        ('packet_analysis_capture', 'packet_analysis', 'SUD'),
        ('packet_analysis_case', 'service', 'SIUD'),
        ('packet_analysis_case', 'packet_analysis', 'SUD'),
        ('packet_analysis_host_telemetry', 'service', 'SIUD'),
        ('packet_analysis_host_telemetry', 'packet_analysis', 'SUD'),
        ('packet_analysis_ledger', 'service', 'SI'),
        ('packet_analysis_ledger', 'packet_analysis', 'SI'),
        ('packet_analysis_run', 'service', 'SIUD'),
        ('packet_analysis_run', 'packet_analysis', 'SUD'),
        ('pan_config_sync', 'service', 'SIU'),
        ('pan_config_sync', 'failover', 'SU'),
        ('pan_config_sync', 'worker_general', 'SU'),
        ('pan_vsys_zone_set', 'service', 'SIUD'),
        ('pan_vsys_zone_set', 'inventory', 'SIUD'),
        ('pan_vsys_zone_set', 'worker_general', 'SIUD'),
        ('panorama_assignment', 'service', 'SD'),
        ('panorama_assignment', 'inventory', 'SIUD'),
        ('panorama_assignment', 'configuration', 'SIUD'),
        ('panorama_assignment', 'worker_general', 'SIUD'),
        ('path_validation', 'service', 'SI'),
        ('path_validation', 'diagnostics', 'SI'),
        ('path_validation', 'worker_general', 'SI'),
        ('path_validation_hop', 'service', 'S'),
        ('path_validation_hop', 'diagnostics', 'SI'),
        ('path_validation_hop', 'worker_general', 'SI'),
        ('policy_change_actor_link', 'service', 'SD'),
        ('policy_change_actor_link', 'policy', 'SIU'),
        ('policy_change_actor_link', 'worker_general', 'SIU'),
        ('policy_change_cursor', 'service', 'SD'),
        ('policy_change_cursor', 'policy', 'SIU'),
        ('policy_change_cursor', 'worker_general', 'SIU'),
        ('policy_change_evidence', 'service', 'SD'),
        ('policy_change_evidence', 'policy', 'SIU'),
        ('policy_change_evidence', 'worker_general', 'SIU'),
        ('policy_collection_domain', 'service', 'SIUD'),
        ('policy_collection_domain', 'policy', 'SIU'),
        ('policy_collection_domain', 'scheduler', 'S'),
        ('policy_collection_domain', 'worker_general', 'SIU'),
        ('policy_collection_request', 'service', 'SIUD'),
        ('policy_collection_request', 'policy', 'SU'),
        ('policy_collection_request', 'scheduler', 'SIU'),
        ('policy_collection_request', 'worker_general', 'SIU'),
        ('policy_offline_analysis', 'service', 'SIUD'),
        ('policy_revision', 'service', 'SD'),
        ('policy_revision', 'policy', 'SIU'),
        ('policy_revision', 'worker_general', 'SIU'),
        ('policy_rule_history', 'service', 'SD'),
        ('policy_rule_history', 'policy', 'S'),
        ('policy_rule_history', 'compliance', 'S'),
        ('policy_rule_history', 'worker_general', 'S'),
        ('policy_rule_history_baseline', 'service', 'SD'),
        ('policy_rule_history_baseline', 'policy', 'S'),
        ('policy_rule_history_baseline', 'compliance', 'S'),
        ('policy_rule_history_baseline', 'worker_general', 'S'),
        ('policy_snapshot', 'service', 'SD'),
        ('policy_snapshot', 'policy', 'SIU'),
        ('policy_snapshot', 'compliance', 'S'),
        ('policy_snapshot', 'worker_general', 'SIU'),
        ('policy_target_binding', 'service', 'SD'),
        ('policy_target_binding', 'policy', 'SIUD'),
        ('policy_target_binding', 'compliance', 'S'),
        ('policy_target_binding', 'worker_general', 'SIUD'),
        ('policy_unit_checkpoint', 'service', 'SD'),
        ('policy_unit_checkpoint', 'policy', 'SIUD'),
        ('policy_unit_checkpoint', 'worker_general', 'SIUD'),
        ('provenance_records', 'service', 'SD'),
        ('provenance_records', 'policy', 'SI'),
        ('provenance_records', 'packet_analysis', 'SI'),
        ('provenance_records', 'backup', 'SI'),
        ('provenance_records', 'inventory', 'SI'),
        ('provenance_records', 'diagnostics', 'SI'),
        ('provenance_records', 'failover', 'SI'),
        ('provenance_records', 'configuration', 'SI'),
        ('provenance_records', 'worker_general', 'SI'),
        ('pseudonym_registry', 'service', 'SI'),
        ('pseudonym_registry', 'packet_analysis', 'SI'),
        ('rbac_permissions', 'service', 'S'),
        ('rbac_role_permissions', 'service', 'SIUD'),
        ('rbac_roles', 'service', 'SIUD'),
        ('report_run', 'service', 'SIU'),
        ('role_bindings', 'service', 'SIUD'),
        ('root_identity', 'service', 'SI'),
        ('runtime_instance_heartbeat', 'service', 'S'),
        ('runtime_instance_heartbeat', 'policy', 'SIU'),
        ('runtime_instance_heartbeat', 'packet_analysis', 'SIU'),
        ('runtime_instance_heartbeat', 'backup', 'SIU'),
        ('runtime_instance_heartbeat', 'inventory', 'SIU'),
        ('runtime_instance_heartbeat', 'diagnostics', 'SIU'),
        ('runtime_instance_heartbeat', 'failover', 'SIU'),
        ('runtime_instance_heartbeat', 'configuration', 'SIU'),
        ('runtime_instance_heartbeat', 'compliance', 'SIU'),
        ('runtime_instance_heartbeat', 'scheduler', 'SIU'),
        ('runtime_instance_heartbeat', 'worker_general', 'SIU'),
        ('runtime_task_lease', 'service', 'SIUD'),
        ('runtime_task_lease', 'policy', 'SIUD'),
        ('runtime_task_lease', 'packet_analysis', 'SIUD'),
        ('runtime_task_lease', 'backup', 'SIUD'),
        ('runtime_task_lease', 'inventory', 'SIUD'),
        ('runtime_task_lease', 'diagnostics', 'SIUD'),
        ('runtime_task_lease', 'failover', 'SIUD'),
        ('runtime_task_lease', 'configuration', 'SIUD'),
        ('runtime_task_lease', 'compliance', 'SIUD'),
        ('runtime_task_lease', 'scheduler', 'SIUD'),
        ('runtime_task_lease', 'worker_general', 'SIUD'),
        ('saml_settings', 'service', 'SIU'),
        ('sanitize_job', 'service', 'SIU'),
        ('sanitize_ledger', 'service', 'SI'),
        ('sanitize_revert_job', 'service', 'SIU'),
        ('sanitize_vault_entry', 'service', 'SI'),
        ('scheduled_job_family', 'service', 'SU'),
        ('scheduled_job_family', 'scheduler', 'SIU'),
        ('scheduled_job_family', 'worker_general', 'SIU'),
        ('script', 'service', 'SIU'),
        ('script', 'scheduler', 'S'),
        ('script', 'worker_general', 'S'),
        ('script_version', 'service', 'SI'),
        ('script_version', 'scheduler', 'S'),
        ('script_version', 'worker_general', 'S'),
        ('secrets_metadata', 'service', 'SIUD'),
        ('secrets_metadata', 'policy', 'S'),
        ('secrets_metadata', 'backup', 'S'),
        ('secrets_metadata', 'inventory', 'S'),
        ('secrets_metadata', 'diagnostics', 'S'),
        ('secrets_metadata', 'failover', 'S'),
        ('secrets_metadata', 'configuration', 'S'),
        ('secrets_metadata', 'worker_general', 'S'),
        ('sessions', 'service', 'SIUD'),
        ('ssh_host_key_observation', 'service', 'SIUD'),
        ('ssh_host_key_observation', 'policy', 'SIU'),
        ('ssh_host_key_observation', 'backup', 'SIU'),
        ('ssh_host_key_observation', 'inventory', 'SIU'),
        ('ssh_host_key_observation', 'diagnostics', 'SIU'),
        ('ssh_host_key_observation', 'failover', 'SIU'),
        ('ssh_host_key_observation', 'configuration', 'SIU'),
        ('ssh_host_key_observation', 'worker_general', 'SIU'),
        ('ssh_trust_settings', 'service', 'SU'),
        ('ssh_trust_settings', 'policy', 'S'),
        ('ssh_trust_settings', 'backup', 'S'),
        ('ssh_trust_settings', 'inventory', 'S'),
        ('ssh_trust_settings', 'diagnostics', 'S'),
        ('ssh_trust_settings', 'failover', 'S'),
        ('ssh_trust_settings', 'configuration', 'S'),
        ('ssh_trust_settings', 'worker_general', 'S'),
        ('static_route_preview', 'service', 'SIU'),
        ('static_route_preview', 'diagnostics', 'SIU'),
        ('static_route_preview', 'worker_general', 'SIU'),
        ('support_bundle_item', 'service', 'SIU'),
        ('support_bundle_item', 'worker_general', 'SIU'),
        ('support_bundle_request', 'service', 'SIU'),
        ('support_bundle_request', 'worker_general', 'SIU'),
        ('support_bundle_upload', 'service', 'SIU'),
        ('support_bundle_upload_host_key', 'service', 'SIU'),
        ('system_log_chunk', 'service', 'SD'),
        ('system_log_chunk', 'diagnostics', 'SIUD'),
        ('system_log_chunk', 'worker_general', 'SIUD'),
        ('system_log_cursor', 'service', 'SD'),
        ('system_log_cursor', 'diagnostics', 'SIUD'),
        ('system_log_cursor', 'worker_general', 'SIUD'),
        ('system_log_file', 'service', 'SD'),
        ('system_log_file', 'diagnostics', 'SIUD'),
        ('system_log_file', 'worker_general', 'SIUD'),
        ('system_log_gap', 'service', 'SD'),
        ('system_log_gap', 'diagnostics', 'SIUD'),
        ('system_log_gap', 'worker_general', 'SIUD'),
        ('system_log_measurement', 'service', 'SD'),
        ('system_log_measurement', 'diagnostics', 'SIU'),
        ('system_log_measurement', 'worker_general', 'SIU'),
        ('system_log_run', 'service', 'SIUD'),
        ('system_log_run', 'diagnostics', 'SIUD'),
        ('system_log_run', 'scheduler', 'SI'),
        ('system_log_run', 'worker_general', 'SIUD'),
        ('system_log_settings', 'service', 'SIUD'),
        ('system_log_settings', 'diagnostics', 'S'),
        ('system_log_settings', 'scheduler', 'S'),
        ('system_log_settings', 'worker_general', 'S'),
        ('system_log_spike_directory', 'service', 'SD'),
        ('system_log_spike_directory', 'diagnostics', 'SIUD'),
        ('system_log_spike_directory', 'worker_general', 'SIUD'),
        ('topology_conflict', 'service', 'SID'),
        ('topology_link_override', 'service', 'SIU'),
        ('topology_snapshot', 'service', 'SID'),
        ('zone_matrix_access_log', 'service', 'SI'),
        ('zone_matrix_reference_confirmation', 'service', 'SI'),
        ('zone_matrix_revision', 'service', 'SI'),
        ('zone_matrix_version', 'service', 'SIU'),
        -- Step 0 read-only SECURITY DEFINER projection views
        ('v_latest_effective_running_config', 'service', 'S'),
        ('v_latest_effective_running_config', 'inventory', 'S'),
        ('v_latest_effective_running_config', 'diagnostics', 'S'),
        ('v_latest_effective_running_config', 'failover', 'S'),
        ('v_latest_effective_running_config', 'configuration', 'S'),
        ('v_latest_effective_running_config', 'compliance', 'S'),
        ('v_latest_effective_running_config', 'worker_general', 'S'),
        ('v_compliance_device_evidence', 'service', 'S'),
        ('v_compliance_device_evidence', 'compliance', 'S'),
        ('v_active_pseudonym_lookup', 'service', 'S'),
        ('v_active_pseudonym_lookup', 'packet_analysis', 'S'),
        -- V253 .. V362 tables (this migration): per table, the roles whose own code touches it; see the header of V363.
        -- A table owned by one unit but read and written only by service code is granted to service alone.
        -- unit failover
        ('failover_sequence', 'service', 'SIU'),
        ('failover_sequence', 'failover', 'S'),
        ('failover_sequence', 'scheduler', 'SIU'),
        ('failover_sequence', 'worker_general', 'S'),
        ('failover_actor_authority', 'service', 'SI'),
        ('failover_actor_authority', 'failover', 'S'),
        ('failover_actor_authority', 'scheduler', 'S'),
        ('failover_actor_authority', 'worker_general', 'S'),
        ('failover_vendor_execution_switch', 'service', 'SU'),
        ('failover_vendor_execution_switch', 'failover', 'S'),
        ('failover_vendor_execution_switch', 'worker_general', 'S'),
        -- unit script
        ('script_run', 'service', 'SIU'),
        ('script_run', 'scheduler', 'SIU'),
        ('script_run_notification', 'service', 'SI'),
        ('script_run_notification', 'scheduler', 'S'),
        ('script_execution_settings', 'service', 'SIU'),
        ('script_execution_settings', 'scheduler', 'S'),
        -- unit policy
        ('zone_matrix_finding', 'service', 'SI'),
        ('zone_matrix_run', 'service', 'SIU'),
        ('pan_policy_json_chunk', 'service', 'SD'),
        ('pan_policy_json_chunk', 'policy', 'SIUD'),
        ('pan_policy_json_chunk', 'worker_general', 'SIUD'),
        ('pan_policy_object_inventory', 'service', 'SD'),
        ('pan_policy_object_inventory', 'policy', 'SIUD'),
        ('pan_policy_object_inventory', 'worker_general', 'SIUD'),
        ('pan_policy_snapshot_scope', 'service', 'SD'),
        ('pan_policy_snapshot_scope', 'policy', 'SIUD'),
        ('pan_policy_snapshot_scope', 'worker_general', 'SIUD'),
        ('cutover_settings', 'service', 'SIU'),
        ('zone_matrix_settings', 'service', 'SIU'),
        ('policy_change_proposal', 'service', 'SIU'),
        ('policy_change_proposal_event', 'service', 'SI'),
        ('policy_change_proposal_item', 'service', 'SIUD'),
        ('change_feed_settings', 'service', 'SIU'),
        ('policy_schedule_settings', 'service', 'SIU'),
        ('overview_attention_settings', 'service', 'SIU'),
        -- unit diagnostics
        ('device_metric_hourly', 'service', 'S'),
        ('device_metric_hourly', 'diagnostics', 'SIUD'),
        ('device_metric_hourly', 'worker_general', 'SIUD'),
        ('device_metric_sample', 'service', 'S'),
        ('device_metric_sample', 'diagnostics', 'SID'),
        ('device_metric_sample', 'worker_general', 'SID'),
        ('snmp_poll_state', 'service', 'S'),
        ('snmp_poll_state', 'diagnostics', 'SIUD'),
        ('snmp_poll_state', 'worker_general', 'SIUD'),
        ('snmp_polling_override', 'service', 'SIUD'),
        ('snmp_polling_override', 'diagnostics', 'S'),
        ('snmp_polling_override', 'worker_general', 'S'),
        ('snmp_polling_settings', 'service', 'SIUD'),
        ('snmp_polling_settings', 'diagnostics', 'S'),
        ('snmp_polling_settings', 'worker_general', 'S'),
        ('log_coverage', 'service', 'SIUD'),
        ('log_detection_settings', 'service', 'SIU'),
        ('log_event_count', 'service', 'SIUD'),
        ('log_finding', 'service', 'SIUD'),
        ('log_finding_action', 'service', 'SID'),
        ('log_index_state', 'service', 'SIUD'),
        ('log_provisional_template', 'service', 'SIU'),
        ('log_template', 'service', 'SIUD'),
        ('log_template_catalog', 'service', 'SIUD'),
        ('log_template_count', 'service', 'SIUD'),
        ('log_template_device_stat', 'service', 'SIUD'),
        ('log_template_device_window', 'service', 'SIUD'),
        ('log_template_index_state', 'service', 'SIUD'),
        ('log_finding_suppression', 'service', 'SIU'),
        ('log_template_reclassification', 'service', 'SI'),
        ('rou_ledger_coverage', 'service', 'SIUD'),
        ('rou_ledger_cumulative', 'service', 'SIUD'),
        ('rou_ledger_daily', 'service', 'SIUD'),
        ('rou_ledger_gateway_alias', 'service', 'SIUD'),
        ('rou_ledger_rule', 'service', 'SIUD'),
        ('rou_ledger_upload', 'service', 'SIUD'),
        ('rou_ledger_value_set', 'service', 'SIUD'),
        ('log_event_count_daily', 'service', 'SIUD'),
        ('log_retention_state', 'service', 'SIU'),
        ('log_review_label', 'service', 'SIU'),
        ('log_review_sample', 'service', 'SI'),
        ('log_review_sample_item', 'service', 'SI'),
        ('rou_ledger_settings', 'service', 'SIU'),
        -- unit configuration
        ('device_admin_account', 'service', 'S'),
        ('device_admin_account', 'configuration', 'SID'),
        ('device_admin_account', 'worker_general', 'SID'),
        -- unit backup
        ('backup_deviation_settings', 'service', 'SIU'),
        -- unit reporting
        ('report_settings', 'service', 'SIU'),
        -- unit platform-shared
        ('advisory_fix_rule_decision', 'service', 'SI'),
        ('event_trigger_settings', 'service', 'SIU'),
        ('event_trigger_settings', 'policy', 'S'),
        ('event_trigger_settings', 'packet_analysis', 'S'),
        ('event_trigger_settings', 'backup', 'S'),
        ('event_trigger_settings', 'inventory', 'S'),
        ('event_trigger_settings', 'diagnostics', 'S'),
        ('event_trigger_settings', 'failover', 'S'),
        ('event_trigger_settings', 'configuration', 'S'),
        ('event_trigger_settings', 'scheduler', 'S'),
        ('event_trigger_settings', 'worker_general', 'S'),
        ('event_intake_counter_hour', 'service', 'SIUD'),
        ('event_trigger_scope', 'service', 'SIUD'),
        ('policy_change_event', 'service', 'SIUD'),
        ('event_intake_limit_setting', 'service', 'SIU'),
        ('event_intake_retention_setting', 'service', 'SIU'),
        ('event_intake_counter_setting', 'service', 'SIU'),
        ('event_intake_listener_setting', 'service', 'SIU'),
        ('event_intake_source', 'service', 'SIUD')
        ) AS g(table_name, role_suffix, privs)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        v_privs := concat_ws(', ',
            CASE WHEN v_rec.privs LIKE '%S%' THEN 'SELECT' END,
            CASE WHEN v_rec.privs LIKE '%I%' THEN 'INSERT' END,
            CASE WHEN v_rec.privs LIKE '%U%' THEN 'UPDATE' END,
            CASE WHEN v_rec.privs LIKE '%D%' THEN 'DELETE' END);
        EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_privs, v_rec.table_name,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Column-level UPDATE:
    -- 1. module_runtime_control: each worker updates its own heartbeat / drain / pool metrics.
    -- 2. devices: SSH-contacting workers update ssh_identity_unverified (SshHostKeyPolicyStore, design §6.2 F2),
    --    and configuration updates observed facts and HA pair claim columns without table-level UPDATE on devices.
    FOR v_rec IN
        SELECT g.role_suffix, g.table_name, g.column_list
        FROM (VALUES
        ('policy', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('packet_analysis', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('backup', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('inventory', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('diagnostics', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('failover', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('configuration', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('compliance', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('scheduler', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('worker_general', 'module_runtime_control', 'admission_grants,admission_wait_ms,drain_ack_at,drain_ack_generation,drain_generation,drain_requested,owner_heartbeat_at,owner_instance,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos'),
        ('policy', 'devices', 'ssh_identity_unverified'),
        ('backup', 'devices', 'ssh_identity_unverified'),
        ('diagnostics', 'devices', 'ssh_identity_unverified'),
        ('failover', 'devices', 'ssh_identity_unverified'),
        ('configuration', 'devices', 'ssh_identity_unverified,observed_hostname,observed_model,observed_software_version,observed_ha_role,ha_pair_claim,ha_unit_token,cluster_member_ref')
        ) AS g(role_suffix, table_name, column_list)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        EXECUTE format('GRANT UPDATE (%s) ON TABLE public.%I TO %I',
            (SELECT string_agg(format('%I', c), ', ') FROM unnest(string_to_array(v_rec.column_list, ',')) AS c),
            v_rec.table_name, p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Sequences (only those a non-identity INSERT or nextval() needs; identity columns need no grant).
    FOR v_rec IN
        SELECT g.role_suffix, g.sequence_name
        FROM (VALUES
        ('service', 'endpoint_permit_epoch'),
        ('policy', 'endpoint_permit_epoch'),
        ('backup', 'endpoint_permit_epoch'),
        ('inventory', 'endpoint_permit_epoch'),
        ('diagnostics', 'endpoint_permit_epoch'),
        ('failover', 'endpoint_permit_epoch'),
        ('configuration', 'endpoint_permit_epoch'),
        ('worker_general', 'endpoint_permit_epoch'),
        ('service', 'failover_schedule_ledger_id_seq'),
        ('failover', 'failover_schedule_ledger_id_seq'),
        ('scheduler', 'failover_schedule_ledger_id_seq'),
        ('worker_general', 'failover_schedule_ledger_id_seq'),
        ('service', 'local_break_glass_event_event_id_seq'),
        ('service', 'local_password_history_history_id_seq')
        ) AS g(role_suffix, sequence_name)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE public.%I TO %I', v_rec.sequence_name,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Functions the module paths call directly (all others stay at their existing, unchanged privileges).
    FOR v_rec IN
        SELECT g.role_suffix, g.function_signature
        FROM (VALUES
        ('service', 'audit_machine_session_event(text, text)'),
        ('service', 'audit_report_download(uuid)'),
        ('service', 'audit_support_bundle_download(uuid)'),
        ('service', 'ui2_failover_lease_settled(text)'),
        ('service', 'ui2_release_settled_failover_leases(text)'),
        ('service', 'ui2_release_failover_incident(text, text, text, text, text)'),
        ('service', 'ui2_config_sync_lease_settled(text)'),
        ('service', 'ui2_release_settled_config_sync_leases()'),
        ('failover', 'ui2_failover_lease_settled(text)'),
        ('failover', 'ui2_release_settled_failover_leases(text)'),
        ('failover', 'ui2_release_failover_incident(text, text, text, text, text)'),
        ('failover', 'ui2_config_sync_lease_settled(text)'),
        ('failover', 'ui2_release_settled_config_sync_leases()'),
        ('worker_general', 'ui2_failover_lease_settled(text)'),
        ('worker_general', 'ui2_release_settled_failover_leases(text)'),
        ('worker_general', 'ui2_release_failover_incident(text, text, text, text, text)'),
        ('worker_general', 'ui2_config_sync_lease_settled(text)'),
        ('worker_general', 'ui2_release_settled_config_sync_leases()'),
        ('service', 'ui2_release_orphan_quarantines()'),
        ('service', 'ui2_quarantine_owner_gone(text)'),
        ('policy', 'ui2_release_orphan_quarantines()'),
        ('policy', 'ui2_quarantine_owner_gone(text)'),
        ('packet_analysis', 'ui2_release_orphan_quarantines()'),
        ('packet_analysis', 'ui2_quarantine_owner_gone(text)'),
        ('backup', 'ui2_release_orphan_quarantines()'),
        ('backup', 'ui2_quarantine_owner_gone(text)'),
        ('inventory', 'ui2_release_orphan_quarantines()'),
        ('inventory', 'ui2_quarantine_owner_gone(text)'),
        ('diagnostics', 'ui2_release_orphan_quarantines()'),
        ('diagnostics', 'ui2_quarantine_owner_gone(text)'),
        ('failover', 'ui2_release_orphan_quarantines()'),
        ('failover', 'ui2_quarantine_owner_gone(text)'),
        ('configuration', 'ui2_release_orphan_quarantines()'),
        ('configuration', 'ui2_quarantine_owner_gone(text)'),
        ('compliance', 'ui2_release_orphan_quarantines()'),
        ('compliance', 'ui2_quarantine_owner_gone(text)'),
        ('scheduler', 'ui2_release_orphan_quarantines()'),
        ('scheduler', 'ui2_quarantine_owner_gone(text)'),
        ('worker_general', 'ui2_release_orphan_quarantines()'),
        ('worker_general', 'ui2_quarantine_owner_gone(text)'),
        ('service', 'ui2_record_software_version(text, text, text, text)'),
        ('backup', 'ui2_record_software_version(text, text, text, text)'),
        ('inventory', 'ui2_record_software_version(text, text, text, text)'),
        ('configuration', 'ui2_record_software_version(text, text, text, text)'),
        ('worker_general', 'ui2_record_software_version(text, text, text, text)'),
        -- V258: the script output download audit; V260: the failover actor-authority recheck (service writes, the others read).
        ('service', 'audit_script_output_download(text)'),
        ('service', 'ui2_failover_actor_standing(text, text, text)'),
        ('service', 'ui2_failover_same_person(text, text)'),
        ('scheduler', 'ui2_failover_actor_standing(text, text, text)'),
        ('scheduler', 'ui2_failover_same_person(text, text)'),
        ('failover', 'ui2_failover_actor_standing(text, text, text)'),
        ('failover', 'ui2_failover_same_person(text, text)'),
        ('worker_general', 'ui2_failover_actor_standing(text, text, text)'),
        ('worker_general', 'ui2_failover_same_person(text, text)')
        ) AS g(role_suffix, function_signature)
    LOOP
        CONTINUE WHEN NOT (v_rec.role_suffix = ANY (v_present));
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.function_signature,
            p_role_prefix || v_rec.role_suffix);
    END LOOP;

    -- Step 0 helper functions granted to every present module role.
    FOREACH v_suffix IN ARRAY v_present LOOP
        v_role := p_role_prefix || v_suffix;
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_current_role_module() TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_schema_version_check(text) TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_capability_owner_module(text) TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_next_task_lease_epoch() TO %I', v_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_job_owner_valid(text, bigint) TO %I', v_role);
    END LOOP;

    RETURN v_missing;
END
$fn$;

REVOKE ALL ON FUNCTION ui2_apply_module_role_grants(TEXT) FROM PUBLIC;

COMMENT ON FUNCTION ui2_apply_module_role_grants(TEXT) IS
    'Idempotently grants the per-module least-privilege matrix (design DATABASE_ROLES steps 0 & 1, plus the tables created by V256..V362, V363) to the NOLOGIN module '
    'roles that exist; never revokes; returns the number of module roles not found. Run by ui2_migrate only.';

SELECT ui2_apply_module_role_grants();

-- The script runner's claim statement reads event_trigger_settings (V291 granted it at its own migration time only, and only when the role existed).
DO $scriptrunner$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_script_runner') THEN
        GRANT SELECT ON TABLE public.event_trigger_settings TO ui2_script_runner;
    END IF;
END
$scriptrunner$;

-- C-3: V297's mapping plus the four support bundle capabilities in the diagnostics branch, and nothing else.
CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;
