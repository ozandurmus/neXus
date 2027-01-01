package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;

/**
 * Contract §7 test 6 / C1 §3.5 "Test-enforced" fourth case, as amended by
 * {@code UI2_0_B1_ADJUDICATION_2026_09_12.md} finding F9, proved against a
 * real PostgreSQL 16 server.
 *
 * <p><b>F9, deliberately not "all eight tables":</b> the assertion is "every
 * mutation-bearing table in {@code information_schema.tables} carries
 * {@code trg_audit_<table>}, EXCEPT the documented exclusion list" — never a
 * hardcoded count and never a hardcoded expected table list. A future
 * migration that adds a mutation-bearing table without wiring its trigger
 * must fail this test the moment it lands.</p>
 */
class AuditCoverageCompletenessTest {

    /**
     * C3 §3.5 deliberately excludes {@code authz_decisions} and
     * {@code actor_authz_state} from the audit trigger set (adjudication
     * F9); {@code audit_log} excludes itself (C1 §3.5).
     *
     * <p>{@code flyway_schema_history} is excluded for a different reason
     * entirely: it is not a product table at all but Flyway's own
     * bookkeeping, written by {@code ui2_migrate} before any audit context
     * can exist. Wiring {@code fn_audit_capture} to it would make every
     * migration fail closed with {@code audit_context_missing}.</p>
     *
     * <p>{@code audit_redaction_policy} is excluded for exactly that second
     * reason, declared by {@code UI2_0_B1_02A_AUDIT_REDACTION_CONTRACT.md}
     * §5.6: it is seeded by {@code V5} as {@code ui2_migrate}, and
     * {@code ui2_app} holds no write grant on it at all, so its
     * tamper-evidence is the grant and the §4 coverage test rather than a
     * trigger.</p>
     */
    static final Set<String> CONTRACT_EXCLUSIONS = Set.of(
            "audit_log", "authz_decisions", "actor_authz_state", "flyway_schema_history",
            "audit_redaction_policy");

    /**
     * Tables audited by a purpose-built trigger with its own narrow or
     * event-specific capture instead of {@code trg_audit_<table>}. Each named
     * trigger must exist on its table ({@link #everyNamedAuditTriggerExists()}).
     */
    static final Map<String, Set<String>> AUDITED_BY_NAMED_TRIGGER = Map.ofEntries(
            Map.entry("ldap_settings", Set.of("tr_audit_ldap_settings")),                         // V204
            Map.entry("saml_settings", Set.of("tr_audit_saml_settings")),                         // V241
            // V262: governance changes only; worker liveness/pool telemetry skipped (V128 trigger disabled)
            Map.entry("module_runtime_control", Set.of("module_runtime_control_audit_governance")),
            // V262: every INSERT/DELETE and every UPDATE except a lease-only heartbeat (V1 trg_audit_jobs disabled)
            Map.entry("jobs", Set.of("trg_audit_jobs_insert_delete", "trg_audit_jobs_update")),
            Map.entry("endpoint_admission", Set.of("endpoint_quarantine_release_audit")),             // V131
            Map.entry("runtime_task_lease", Set.of("task_quarantine_release_audit")),                 // V131
            Map.entry("failover_dispatch_intent", Set.of("failover_dispatch_audit")),                 // V138
            Map.entry("notification_settings", Set.of("trg_audit_notification_settings_config")),     // V100
            Map.entry("notification_routes", Set.of("trg_audit_notification_routes_config",          // V100
                    "trg_audit_notification_routes_row")),
            Map.entry("zone_matrix_revision", Set.of("tr_audit_zone_matrix_revision")),               // V216
            Map.entry("zone_matrix_access_log", Set.of("tr_audit_zone_matrix_access_log")),           // V216
            // V395 Policy Change Investigation (PCI-2): one append-only row per run, export and candidate read, sanitized metadata only
            Map.entry("policy_change_investigation_access_log", Set.of("tr_audit_policy_change_investigation_access_log")),
            // V406 Policy Insights S7 counter samples: statement-level, count-only audit (one audit_log row per policy and statement), never a rule key or a counter
            Map.entry("policy_counter_collection", Set.of("tr_audit_policy_counter_collection", "tr_audit_policy_counter_collection_delete")),
            Map.entry("policy_counter_sample", Set.of("tr_audit_policy_counter_sample", "tr_audit_policy_counter_sample_delete")),
            // V411 Policy Insights S4 insight counts: statement-level, count-only audit of the write-once headers (one audit_log row per policy and statement)
            Map.entry("policy_insight_count_collection", Set.of("tr_audit_policy_insight_count_collection")),
            // V507 Monthly risky rules: statement-level, count-only audit of the month headers (one audit_log row per policy and statement), never a rule name
            Map.entry("policy_risky_month", Set.of("tr_audit_policy_risky_month_insert", "tr_audit_policy_risky_month_update",
                    "tr_audit_policy_risky_month_delete")),
            // V283: operator reclassification of a template in a DRAFT catalog version (insert-only record)
            Map.entry("log_template_reclassification", Set.of("tr_audit_log_template_reclassification")),
            // event trigger claim column and settings: the kill-switch rows, changed only through the audited security_admin path
            Map.entry("event_trigger_settings", Set.of("tr_audit_event_trigger_settings")),
            // V330 direct syslog receiver: the stored listener setting and the enrolled sources, changed only through the audited security_admin path
            Map.entry("event_intake_listener_setting", Set.of("tr_audit_event_intake_listener_setting")),
            Map.entry("event_intake_source", Set.of("tr_audit_event_intake_source")),
            // V325: how many days the durable syslog events and idle scopes are kept, changed only through the audited security_admin path
            Map.entry("event_intake_retention_setting", Set.of("tr_audit_event_intake_retention_setting")),
            // V324 direct syslog receiver: the stored rate caps, tighten-only, changed only through the audited security_admin path
            Map.entry("event_intake_limit_setting", Set.of("tr_audit_event_intake_limit_setting")),
            // V327: how many days the hourly receiver counters are kept, changed only through the audited security_admin path
            Map.entry("event_intake_counter_setting", Set.of("tr_audit_event_intake_counter_setting")),
            // V420 firewall and policy labels: groups, labels and assignments, changed only by security_admin
            Map.entry("estate_label_group", Set.of("tr_audit_estate_label_group")),
            Map.entry("estate_label", Set.of("tr_audit_estate_label")),
            Map.entry("estate_label_assignment", Set.of("tr_audit_estate_label_assignment")),
            // V422 access path report: the connection row and saved queries on every change; a run when it starts, ends,
            // is cancelled or removed (a lease renewal is not a mutation)
            Map.entry("access_path_tufin_setting", Set.of("tr_audit_access_path_tufin_setting")),
            Map.entry("access_path_query", Set.of("tr_audit_access_path_query")),
            Map.entry("access_path_run", Set.of("tr_audit_access_path_run", "tr_audit_access_path_run_state")),
            // V440 path check: who compared which Tufin run; its pair rows are computed outcomes
            Map.entry("access_path_comparison", Set.of("tr_audit_access_path_comparison")),
            // V439 topology source read run: when it starts, changes state or is removed
            Map.entry("topology_source_read_run", Set.of("tr_audit_topology_source_read_run",
                    "tr_audit_topology_source_read_run_state")),
            // V438 Generic Devices: the insert-only manual connection checks an operator asked for
            Map.entry("generic_device_check_request", Set.of("tr_audit_generic_device_check_request")),
            // V435 backup job authorization: the insert-only facts that admitted a backup job (reason redacted)
            Map.entry("backup_job_authorization", Set.of("tr_audit_backup_job_authorization")),
            // V427 Tufin rule queries: a run when it is queued, ends, is cancelled or removed
            Map.entry("tufin_rule_query_run", Set.of("tr_audit_tufin_rule_query_run", "tr_audit_tufin_rule_query_run_state")),
            // V432: a saved rule query on every change
            Map.entry("tufin_rule_saved_query", Set.of("tr_audit_tufin_rule_saved_query")),
            // V458: who paused and resumed the reads of a manager
            Map.entry("manager_read_pause", Set.of("tr_audit_manager_read_pause")),
            // V425 IPAM network list: one count-only row per import or change statement; the label mapping row by row
            Map.entry("ipam_network", Set.of("tr_audit_ipam_network_insert", "tr_audit_ipam_network_update")),
            Map.entry("ipam_label_mapping", Set.of("tr_audit_ipam_label_mapping")),
            Map.entry("ipam_network_label", Set.of("tr_audit_ipam_network_label_insert", "tr_audit_ipam_network_label_update",
                    "tr_audit_ipam_network_label_delete")),
            // V436 data center network table: one count-only row per statement of a replace; the VRF mapping row by row
            Map.entry("ipam_dc_network", Set.of("tr_audit_ipam_dc_network_insert", "tr_audit_ipam_dc_network_update",
                    "tr_audit_ipam_dc_network_delete")),
            Map.entry("ipam_vrf_mapping", Set.of("tr_audit_ipam_vrf_mapping")),
            // V444 the mapping per VRF and tenant, with a second-site target: row by row
            Map.entry("ipam_vrf_tenant_mapping", Set.of("tr_audit_ipam_vrf_tenant_mapping")),
            // V471 the Splunk connection: every save and every connection event on the one row
            Map.entry("splunk_setting", Set.of("tr_audit_splunk_setting")),
            // V502 read-only API accounts, their keys and the product switch: every change, row by row
            Map.entry("api_access_setting", Set.of("tr_audit_api_access_setting")),
            Map.entry("api_account", Set.of("tr_audit_api_account")),
            Map.entry("api_account_key", Set.of("tr_audit_api_account_key")),
            // V504: the first use of a key from an address, which is how the audit log says which key was used from where
            Map.entry("api_account_key_address", Set.of("tr_audit_api_account_key_address")),
            // V477: a device read's INSERT is covered by its device_inventory_change rows (V13 triggers disabled);
            // every other INSERT and every UPDATE and DELETE is audited as before
            Map.entry("device_route", Set.of("trg_audit_device_route_insert", "trg_audit_device_route_change")),
            Map.entry("device_interface", Set.of("trg_audit_device_interface_insert", "trg_audit_device_interface_change")),
            Map.entry("device_interface_address",
                    Set.of("trg_audit_device_interface_address_insert", "trg_audit_device_interface_address_change")));

    /**
     * Tables that are not operator- or configuration-mutation-bearing, each
     * with the reason its owning migration (or design) records. Collected,
     * derived and cached rows are written by the product's own jobs, whose
     * {@code jobs} rows are the audited record.
     */
    static final Map<String, String> NOT_MUTATION_BEARING = Map.ofEntries(
            Map.entry("discovery_run", "V14: discovery result rows carry device identities; the jobs row is audited"),
            Map.entry("job_live_event", "V461: append-only live view lines a running job writes, never operator-written; the jobs row is audited"),
            Map.entry("policy_insight_count", "V411: write-once count rows of a policy_insight_count_collection header, written only in the "
                    + "same audited transaction as their header (tr_audit_policy_insight_count_collection) and removed only by its cascade; "
                    + "counts and closed words, never operator-written"),
            Map.entry("policy_risky_month_rule", "V507: rule rows of a policy_risky_month header, collected facts written and removed only in "
                    + "the same audited transaction as their header (tr_audit_policy_risky_month_*) or by its cascade; never operator-written"),
            Map.entry("switch_read_run", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_read_row", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_vrf", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_feature", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_vdc", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_hsrp_group", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_route_detail", "V442: collected answers of a switch read job, never operator-written; the jobs row is audited"),
            Map.entry("switch_config_version", "V445: references to stored configuration artefacts written by a read job, never operator-written; the jobs row is audited"),
            Map.entry("topology_source_read_request", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("topology_source_class_read", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_aci_object", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_aci_subnet", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_address", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_address_set", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_route", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_contract", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_contract_relation", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_contract_clause", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_filter_entry", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_graph_node", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_device_selection", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_redirect_policy", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_virtual_server", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_binding", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_backend_group", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_backend", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_lb_setting", "V439: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("ts_route_domain", "V451: collected answers of a topology source read, never operator-written; the run is audited"),
            Map.entry("discovery_candidate", "V14: discovery result rows carry device identities; the jobs row is audited"),
            Map.entry("access_path_pair", "V422: collected answers of an access path run, never operator-written; the run is audited"),
            Map.entry("access_path_rule", "V422: collected rule rows of an access path run, never operator-written; the run is audited"),
            Map.entry("access_path_comparison_pair", "V440: computed outcomes of a path check, never operator-written; the comparison is audited"),
            Map.entry("tufin_rule_query_firewall", "V427: collected answers of a Tufin rule query, never operator-written; the run is audited"),
            Map.entry("tufin_rule_query_row", "V427: collected rule rows of a Tufin rule query, never operator-written; the run is audited"),
            Map.entry("backup_artefact_content_listing", "V41: derived cache; backup_artefact is the audited record"),
            Map.entry("backup_artefact_entry", "V41: derived cache; backup_artefact is the audited record"),
            Map.entry("cp_device_archive", "V45: product bookkeeping of device-side files; the jobs row is audited"),
            Map.entry("device_platform_facts", "V46: collected facts, never operator-written; the jobs row is audited"),
            Map.entry("device_software_version_history", "V243: observed software versions, never operator-written; the inventory jobs row is audited"),
            Map.entry("asa_config_relation", "V250: derived running-vs-startup verdict and counts of an ASA backup, never operator-written; the backup jobs row is audited"),
            Map.entry("device_install_event", "V246: Check Point install-log dates, never operator-written; the inventory jobs row is audited"),
            Map.entry("device_lifecycle_read", "V200: outcome of a collected lifecycle read; the jobs row is audited"),
            Map.entry("device_license_item", "V200: collected license and contract facts, never operator-written; the jobs row is audited"),
            Map.entry("device_live_patch_item", "V200: collected Live Patch facts, never operator-written; the jobs row is audited"),
            Map.entry("advisory", "V205: public vendor advisories written by the advisory ingest endpoint, never entered by a person"),
            Map.entry("advisory_product_rule", "V205: normalised version rules of a public advisory, written by the ingest endpoint"),
            Map.entry("known_exploited_cve", "V205: public known-exploited catalog written by the ingest endpoint"),
            Map.entry("advisory_feed_run", "V205: record of one fetch run, written by the ingest endpoint; holds counts and code words only"),
            Map.entry("checkpoint_jumbo_statement", "V214: public Check Point Jumbo resolved-issues statements written by the advisory ingest endpoint"),
            Map.entry("checkpoint_jumbo_page_load", "V214: when each public Check Point resolved-issues page was last accepted, written by the advisory ingest endpoint"),
            Map.entry("zone_matrix_version", "V216: every draft change and publish appends a zone_matrix_revision row in the "
                    + "same transaction, captured by tr_audit_zone_matrix_revision (ZONE_MATRIX_CONTRACT 3.5); the "
                    + "version row itself holds the full content, which the audit log must never carry"),
            Map.entry("cutover_assessment_flow", "V217: evaluated flow tuples of one assessment, written only inside the audited "
                    + "cutover_assessment insert (trg_audit_cutover_assessment, ACI_SEGMENTATION_SUPPORT_DESIGN section 4) and removed "
                    + "by its cascade; fn_guard_cutover_assessment_flow refuses updates and any write outside the audited action; "
                    + "flow addresses are content the audit log must never carry"),
            Map.entry("zone_matrix_reference_confirmation", "V220: append-only confirmation record (UPDATE and DELETE refused by "
                    + "trigger), written in the same transaction as its REFERENCE_CONFIRM zone_matrix_revision row, which "
                    + "tr_audit_zone_matrix_revision captures (ZONE_MATRIX_CONTRACT 3.5, 8.1); the row is itself the evidence"),
            Map.entry("local_password_history", "V223: retired local password verifiers, tier-1 secrets that must never reach the audit "
                    + "log; the password change itself is audited on local_credentials (password_set_at)"),
            Map.entry("lifecycle_vendor_entry", "V219: public vendor lifecycle dates; FEED rows written by the ingest endpoint, "
                    + "OPERATOR_PAGE rows tied by upload_id to the audited lifecycle_catalog_upload row of the same transaction"),
            Map.entry("lifecycle_feed_run", "V219: record of one lifecycle fetch run, written by the ingest endpoint; holds "
                    + "counts and code words only"),
            Map.entry("ha_pair_identity", "V209: a failover pair's unit serials recorded and compared by the inventory job from its own reads; the jobs row is audited"),
            Map.entry("cluster_member_diff", "V52: server-side recomputed summary of collected texts"),
            Map.entry("pseudonym_registry", "V53: derived AIView pseudonym claims, keyed by HMAC"),
            Map.entry("compliance_evaluation", "V59: derived from the configuration run, recomputable"),
            Map.entry("device_policy_install", "V60: collected nightly read; the jobs row is audited"),
            Map.entry("system_log_spike_directory", "V167: Spike Detective directory listing state (baseline included) written only by the collection job; the jobs, system_log_run and system_log_file rows are audited"),
            Map.entry("device_identity_check", "V165: verdict of the worker's last pinned-identity comparison, no fingerprint; the jobs row is audited"),
            Map.entry("grid_member", "V72: collected per inventory run; the jobs row is audited"),
            Map.entry("infoblox_grid_summary", "V92: collected per inventory run; the jobs row is audited"),
            Map.entry("policy_snapshot", "V115: latest parsed collected policy; the jobs row is audited"),
            Map.entry("policy_collection_request", "V116: opaque request references; jobs is the audited admission path"),
            Map.entry("policy_collection_domain", "V116: collection attempt timestamps"),
            Map.entry("policy_rule_index_policy", "V460: search rows derived from policy_snapshot by its trigger, never operator-written; "
                    + "the jobs row is audited"),
            Map.entry("policy_rule_index", "V460: search rows derived from policy_snapshot by its trigger, never operator-written; "
                    + "the jobs row is audited"),
            Map.entry("rule_change_write_item", "V474: the label, objects and rules of a write job, written only in the same "
                    + "audited transaction as their rule_change_job and rule_change_write rows"),
            Map.entry("rule_change_rehearsal_fact", "V474: typed facts of a rehearsal (closed words and numbers), written once "
                    + "by the run; its approval and job state are audited"),
            Map.entry("rule_change_batch", "V466: batch states of an approved job; the approval and the job state are audited"),
            Map.entry("rule_change_rule", "V466: rule states of an approved job; the approval and the job state are audited"),
            Map.entry("rule_change_request", "V466: the change ledger itself: append-only, completed once, never removed (database trigger)"),
            Map.entry("rule_change_copy", "V466: encrypted rule copies, never updated; every read is audited in rule_change_copy_read"),
            Map.entry("rule_change_part", "V463: the policies of a rule change job, written only in the same audited transaction as "
                    + "their rule_change_job row (trg_audit_rule_change_job)"),
            Map.entry("rule_change_item", "V463: the checked lines of a rule change job, written only in the same audited transaction "
                    + "as their rule_change_job row (trg_audit_rule_change_job), whose digest covers them"),
            Map.entry("policy_rule_history", "V120: parsed rule revisions recorded by snapshot publishers"),
            Map.entry("policy_rule_history_baseline", "V120: parsed rule revisions recorded by snapshot publishers"),
            Map.entry("policy_capture_ledger", "V403: one row per history capture written by the snapshot trigger (outcome, times, counts); the jobs row is audited"),
            Map.entry("policy_rule_history_object", "V409: closed-key definitions, at the change, of the objects a changed cell referenced; written by the snapshot trigger and deleted with the history row; the jobs row is audited"),
            Map.entry("cp_policy_object_inventory", "V124: collected policy object inventory"),
            Map.entry("cp_policy_domain_run", "V125: per-run collected domain snapshots"),
            Map.entry("policy_revision", "V163: per-collection revision record written by the policy job; the jobs row is audited"),
            Map.entry("policy_change_evidence", "V163: redacted change evidence read by the policy job; the jobs row is audited"),
            Map.entry("policy_change_cursor", "V163: resume point of the config-log reader; the jobs row is audited"),
            Map.entry("policy_change_actor_link", "V208: join of a history row to Panorama config-log entries, written by the policy job; deleted with the history row; the jobs row is audited"),
            Map.entry("cp_policy_json_chunk", "V126: storage chunks of collected policy JSON"),
            Map.entry("pan_policy_object_inventory", "V288: manifest of the collected Palo Alto scope inventories; derived parsed policy data like cp_policy_object_inventory"),
            Map.entry("pan_policy_json_chunk", "V288: storage chunks of the Palo Alto scope inventories, as cp_policy_json_chunk"),
            Map.entry("pan_policy_snapshot_scope", "V288: links of a stored device-group snapshot to its inventory generations; written with the audited snapshot row"),
            Map.entry("policy_unit_checkpoint", "V128: collection resume checkpoints"),
            Map.entry("runtime_instance_heartbeat", "V131: process liveness telemetry"),
            Map.entry("notification_state", "V100: delivery cursors written by the notification router"),
            Map.entry("script_run_notification", "V266: append-only run-end delivery outcome written by the "
                    + "notification forwarder; UPDATE and DELETE refused by trigger"),
            Map.entry("root_identity", "V19: insert-once first-boot marker (ui2_app: SELECT/INSERT only); the "
                    + "root local identity's creation is audited on local_credentials"),
            Map.entry("failover_schedules", "V31/V135: every transition is appended, in the same transaction, to "
                    + "the hash-chained failover_schedule_ledger"),
            Map.entry("failover_schedule_ledger", "V31/V135: append-only hash-chained transition ledger, itself "
                    + "the audit record of failover_schedules"),
            Map.entry("failover_grant_consumption", "V31/V135: append-only single-use grant ledger"),
            Map.entry("topology_snapshot", "V186: derived header of an in-memory topology rebuild (counts and "
                    + "fingerprints); the rebuild's authorization is recorded in authz_decisions"),
            Map.entry("topology_conflict", "V186: derived conflicts of one rebuild, recomputed by the next one; pruned "
                    + "with their snapshot"),
            Map.entry("path_validation", "V188 (decea8d5): derived validation request written by the service; the "
                    + "request is recorded in authz_decisions and the job through the jobs audit trigger; no trigger by "
                    + "decision, so the transient plan is never re-captured into the audit log"),
            Map.entry("path_validation_hop", "V188 (decea8d5): derived per-hop outcome written by the worker; the jobs "
                    + "row is audited; no trigger by decision (transient plan, registered tier 2)"),
            Map.entry("cp_domain_server_placement", "V197 (abb07013): parsed from the already-gated show-domains read "
                    + "and replaced per source on every policy collection, never operator-written; the jobs row is "
                    + "audited"),
            Map.entry("static_route_preview", "V252: derived R0 static-route preview record (zero writes, mutation_possible "
                    + "constrained to false); the request is recorded in authz_decisions and the job through the jobs "
                    + "audit trigger; no trigger so route prefixes and next-hops are never captured into audit_log"),
            Map.entry("log_index_state", "V272: what the log-analysis job did with one stored chunk (status and counters, no line); "
                    + "derived by the service as a system job from the stored chunks and recomputable"),
            Map.entry("log_event_count", "V272: evidence rows of the log detection engine (marker id, closed-vocabulary key token, "
                    + "bucket, count, at most three pointers); derived by the service as a system job and recomputable; an audit row "
                    + "per evidence row would only copy the counts the table already holds"),
            Map.entry("log_event_count_daily", "V300: daily roll-up of evidence rows older than 30 days (counts per device, source, "
                    + "marker, key token and day; no pointer, no line), written by the retention pass in the service as a system job; "
                    + "recomputable in kind from the evidence the roll-up replaced and a copy of counts the evidence table already held"),
            Map.entry("log_retention_state", "V300: one counter row per table the log detection retention pass manages (last pass "
                    + "time, rows removed and rolled up, outcome); written by the pass as a system job, no operator input; the removal "
                    + "of audited action rows is itself recorded by trg_audit_log_finding_action with the system actor"),
            Map.entry("event_intake_counter_hour", "V322: hourly counters of the direct syslog receiver (frames per UTC hour, opaque "
                    + "source id and closed outcome word, plus a flush heartbeat), written by the flush pass in the service as a system "
                    + "job; it counts what the receiver saw and records no operator action, so an audit row per upsert would only copy "
                    + "counters; retained 90 days"),
            Map.entry("log_review_sample_item", "V331: the findings of one review sample with their stratum, rank and ordering key "
                    + "value; written once, in the same audited transaction as their log_review_sample row (trg_audit_log_review_sample "
                    + "records the draw), insert-only (guard trigger); points at findings by id, holds no log text"),
            Map.entry("policy_change_proposal_item", "V344: one rule decision of a proposal with its rule and objects hash pin; written in the "
                    + "same audited transaction as its policy_change_proposal header (trg_audit_policy_change_proposal records every "
                    + "transition), replaced only while the header is DRAFT and frozen by a guard trigger afterwards; holds no address"),
            Map.entry("policy_cleanup_run_step", "V413: the append-only step chain of a cleanup run; written in the same audited "
                    + "transaction as its policy_cleanup_run header (trg_audit_policy_cleanup_run records every write)"),
            Map.entry("policy_change_proposal_event", "V344: the append-only ledger of the lifecycle events of a proposal (closed event "
                    + "word, actor, digest, snapshot time); inserted in the same audited transaction as the header change it records, "
                    + "insert-only by a guard trigger, so an audit row per event would only copy the ledger"),
            Map.entry("log_coverage", "V272: coverage state per device, source and collection window, derived by the service as a "
                    + "system job from the run, gap and index rows and recomputable"),
            Map.entry("log_finding", "V272: derived layer-A findings written by the service as a system job; recomputable from "
                    + "the evidence rows; a review-state change is recorded by its audited log_finding_action row "
                    + "(trg_audit_log_finding_action); no log text"),
            Map.entry("log_template", "V273: templates of a catalog version (id, vocabulary-form text, class, counts), derived by "
                    + "the offline build from the masked pool and recomputable; the build and the freeze are recorded by the "
                    + "audited log_template_catalog row (trg_audit_log_template_catalog); frozen rows are immutable"),
            Map.entry("log_template_device_window", "V273: a device's usable training days per catalog version, derived by the "
                    + "offline build; the audited catalog row records the build"),
            Map.entry("log_template_device_stat", "V273: per-device template baselines (median, MAD, shares) of a catalog "
                    + "version, derived by the offline build; the audited catalog row records the build"),
            Map.entry("log_template_index_state", "V273: what the P2 job did with one stored chunk (status and counters, no line); "
                    + "derived by the service as a system job and recomputable"),
            Map.entry("log_template_count", "V273: P2 evidence rows (template id, bucket, count, at most three pointers); derived "
                    + "by the service as a system job and recomputable"),
            Map.entry("log_provisional_template", "V273: vocabulary form of provisional template ids, derived by the service as a "
                    + "system job; no log line"),
            Map.entry("zone_matrix_run", "V267: derived evaluation run written by the service as a system job with no user "
                    + "actor (ZONE_MATRIX_CONTRACT 5.1, 8.4); RUNNING to COMPLETE or FAILED once, then final "
                    + "(tr_zone_matrix_run_guard); holds ids, hashes and counts only"),
            Map.entry("zone_matrix_finding", "V267: derived findings of one run, inserted only while the run is RUNNING in the "
                    + "transaction that completes it (tr_zone_matrix_finding_insert_guard); no trigger so zone blocks and "
                    + "witness addresses are never captured into audit_log (ZONE_MATRIX_CONTRACT 8.2)"),
            Map.entry("generic_device_connection", "V438: runtime state of the hourly connection check, written only by the "
                    + "worker; closed words and times, no address or identity; a manual check is audited on "
                    + "generic_device_check_request"),
            Map.entry("snmp_poll_state", "V268: per-device SNMP poller runtime state (misses, backoff, last outcome and "
                    + "sysUpTime) written only by the worker; no identity or secret"),
            Map.entry("device_metric_sample", "V268: high-volume per-poll SNMP metric telemetry written only by the worker; "
                    + "no device name, address or raw answer"),
            Map.entry("device_metric_hourly", "V268: derived hourly p95 and maximum rollup of device_metric_sample written "
                    + "only by the worker; no identity or secret"),
            Map.entry("api_account_usage", "V504: one row per request on the read-only API port, a record itself; the frozen contract asks for no "
                    + "trigger (section 7). No role may update or delete a row; the first use of a key is audited in api_account_key_address"),
            Map.entry("policy_change_event", "V323: accepted direct-syslog events (closed words, opaque source id, keyed dedupe hash, "
                    + "receive time), written once per event by the receiver path as a system actor and removed after 90 days; no "
                    + "tier-1 or tier-2 text column exists (no address, label, host name or line), and an audit row per event would "
                    + "only copy what the table already holds"),
            Map.entry("policy_publish_session", "V479: one row per source and Check Point session uid (publish time, change count and two "
                    + "flags), written by the receiver path as a system actor; no operator input and no name or text column; removed with "
                    + "the event retention"),
            Map.entry("policy_publish_change", "V479: one change of a session (opaque uids, closed words, frame time, keyed hash), "
                    + "written by the receiver path as a system actor, insert and retention delete only; no tier-1 or tier-2 text column, "
                    + "and an audit row per frame would only copy what the table already holds"),
            Map.entry("policy_publish_trial", "V480: one result of the silent publish trial (opaque ids, closed words, counts, times "
                    + "and content digests), written by a service runner as a system actor; no operator input and no name column; "
                    + "removed with the event retention"),
            Map.entry("event_trigger_scope", "V323: per-source debounce scope (dirty flag, due times, last event id), moved only by the "
                    + "pure scope state machine under a row lock in the transaction that stores the event; derived evidence written as "
                    + "a system actor, no operator input and no text column; the enrolment and the kill switch it follows are audited "
                    + "on event_intake_source and event_trigger_settings"));

    static final Set<String> AUDIT_TRIGGER_EXCLUSIONS = union(CONTRACT_EXCLUSIONS,
            AUDITED_BY_NAMED_TRIGGER.keySet(), NOT_MUTATION_BEARING.keySet());

    private static Set<String> union(Set<String> first, Set<String> second, Set<String> third) {
        Set<String> all = new TreeSet<>(first);
        for (Set<String> more : List.of(second, third)) {
            for (String table : more) {
                if (!all.add(table)) {
                    throw new IllegalStateException("excluded twice: " + table);
                }
            }
        }
        return Set.copyOf(all);
    }

    private static Ui2PostgresFixture fixture;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("audit_coverage");
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    @Test
    void everyMutationBearingTableMinusTheExclusionListHasAnAuditTrigger() throws SQLException {
        try (Connection migrate = fixture.migrateConnection()) {
            Set<String> baseTables = baseTables(migrate);
            assertFalse(baseTables.isEmpty(), "no base table was enumerated -- a rule proved over zero "
                    + "tables proves nothing");

            Set<String> mustHaveTrigger = new TreeSet<>(baseTables);
            mustHaveTrigger.removeAll(AUDIT_TRIGGER_EXCLUSIONS);
            assertFalse(mustHaveTrigger.isEmpty(), "the exclusion list removed every table");

            Set<String> tablesWithAuditTrigger = tablesWithAuditTrigger(migrate);

            Set<String> missing = new TreeSet<>(mustHaveTrigger);
            missing.removeAll(tablesWithAuditTrigger);
            assertTrue(missing.isEmpty(),
                    "mutation-bearing table(s) with no trg_audit_<table>: " + missing
                            + " -- either wire the trigger, or amend this test's documented exclusion list "
                            + "from the owning contract");
        }
    }

    @Test
    void noExcludedTableCarriesAnAuditTriggerAfterAll() throws SQLException {
        // The exclusion list is a statement about the schema, so it must also
        // be checked in the other direction: an excluded table that silently
        // gained a trigger would mean the exclusion list is stale (and, for
        // flyway_schema_history, that migrations would fail closed).
        try (Connection migrate = fixture.migrateConnection()) {
            Set<String> withTrigger = tablesWithAuditTrigger(migrate);
            Set<String> unexpected = new TreeSet<>(AUDIT_TRIGGER_EXCLUSIONS);
            unexpected.retainAll(withTrigger);
            assertEquals(Set.of(), unexpected,
                    "a deliberately excluded table carries an audit trigger; the exclusion list is stale");
        }
    }

    @Test
    void everyNamedAuditTriggerExists() throws SQLException {
        // A table excluded because a purpose-built trigger audits it must
        // still carry that trigger -- otherwise the exclusion hides a gap.
        try (Connection migrate = fixture.migrateConnection()) {
            Set<String> missing = new TreeSet<>();
            for (Map.Entry<String, Set<String>> entry : AUDITED_BY_NAMED_TRIGGER.entrySet()) {
                for (String trigger : entry.getValue()) {
                    try (PreparedStatement statement = migrate.prepareStatement(
                            "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                                    + "WHERE c.relname = ? AND t.tgname = ? AND NOT t.tgisinternal AND t.tgenabled <> 'D'")) {
                        statement.setString(1, entry.getKey());
                        statement.setString(2, trigger);
                        try (ResultSet rows = statement.executeQuery()) {
                            rows.next();
                            if (rows.getLong(1) != 1) {
                                missing.add(entry.getKey() + "/" + trigger);
                            }
                        }
                    }
                }
            }
            assertEquals(Set.of(), missing, "an exclusion names an audit trigger that does not exist");
        }
    }

    @Test
    void everyExcludedTableStillExists() throws SQLException {
        // A stale exclusion (its table dropped or renamed) must be removed, not carried.
        try (Connection migrate = fixture.migrateConnection()) {
            Set<String> stale = new TreeSet<>(AUDIT_TRIGGER_EXCLUSIONS);
            stale.removeAll(baseTables(migrate));
            assertEquals(Set.of(), stale, "exclusion list names a table the schema no longer has");
        }
    }

    private static Set<String> baseTables(Connection connection) throws SQLException {
        Set<String> tables = new LinkedHashSet<>();
        try (Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery(
                        "SELECT table_name FROM information_schema.tables "
                                + "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' "
                                + "ORDER BY table_name")) {
            while (rows.next()) {
                tables.add(rows.getString(1));
            }
        }
        return tables;
    }

    /**
     * Every table carrying an enabled trigger named exactly {@code trg_audit_<table>} (a disabled one audits nothing).
     * The name is matched against the table it is attached to, so a trigger
     * wired to the wrong table cannot satisfy this test.
     */
    private static Set<String> tablesWithAuditTrigger(Connection connection) throws SQLException {
        Set<String> tables = new LinkedHashSet<>();
        try (Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery(
                        "SELECT DISTINCT c.relname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                                + "JOIN pg_namespace n ON n.oid = c.relnamespace "
                                + "WHERE n.nspname = 'public' AND NOT t.tgisinternal AND t.tgenabled <> 'D' "
                                + "AND t.tgname = 'trg_audit_' || c.relname")) {
            while (rows.next()) {
                tables.add(rows.getString(1));
            }
        }
        return tables;
    }
}
