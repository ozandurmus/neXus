package com.securityexpert.nexus.ui2.service.audit;

import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The committed presentation classification resource
 * {@code UI2_0_B1_08_AUDIT_LOGS_SCREEN_CONTRACT.md} §3.3 requires:
 * "one entry per audited table listing the columns that are auditable in
 * full." Together with {@code audit_redaction_policy} (read at request time
 * by {@link AuditRedactionPolicy}), this classifies every column of every
 * audited table exactly once. A column in neither is
 * {@link AuditFieldState#UNCLASSIFIED}.
 *
 * <p>This is a declarative, hand-maintained register — deliberately not
 * derived from the live schema — so that adding a column to an audited
 * table forces an explicit decision in the same change
 * ({@code AuditPresentationAllowlistMatchesLiveSchemaTest} proves it stays
 * equal to the live column set minus the policy's columns; contract §8 test
 * 13, AC-4).</p>
 *
 * <p>No DDL and no new grant exists for this resource (contract §3.3 item
 * 1) — it is application-side classification only.</p>
 */
public final class AuditPresentationAllowlist {

    /**
     * {@code table_name -> columns auditable in full}, for every table
     * carrying a {@code trg_audit_*} trigger. Every other column of those
     * tables is in {@code audit_redaction_policy} (V5, V17, V91, V97, V144,
     * V153). Identifiers, enums, timestamps, counters, booleans, content
     * digests, key ids and actor fingerprints are audited in full; operational
     * identity, locations, device-derived content and free text are redacted.
     */
    private static final Map<String, Set<String>> AUDITED_IN_FULL = Map.ofEntries(
            Map.entry("rule_change_job", Set.of(
                    "job_id", "action", "state", "revision", "chosen_candidate_id", "list_made_at", "ticked_classes",
                    "first_batch", "rules_per_commit", "after_batch", "commit_wait_minutes", "stop_after_failures", "start_at",
                    "digest", "line_count", "selected_rules", "part_count", "created_at", "created_by", "updated_at",
                    "updated_by", "checked_at", "cancelled_at", "cancelled_by", "manager_device_id", "source_job_id",
                    "state_reason", "cancel_requested", "settled_by", "rehearsal")),
            Map.entry("rule_change_write", Set.of(
                    "job_id", "level", "anchor_uid", "anchor_digest", "change_count", "request_lines", "created_at",
                    "created_by")),
            Map.entry("rule_change_daily_limit", Set.of(
                    "manager_device_id", "new_rules_per_day", "new_rules_per_job", "changed_by", "changed_at")),
            Map.entry("rule_change_approval", Set.of(
                    "approval_id", "job_id", "job_revision", "digest", "record_digest", "typed_count", "credential_reference_id", "business_hours_confirmed", "approved_by", "approved_at", "expires_at", "engine_job_id", "used_at", "revoked_at")),
            Map.entry("rule_change_decision", Set.of(
                    "decision_id", "job_id", "engine_job_id", "decision", "decided_by", "decided_at", "taken_at")),
            Map.entry("rule_change_copy_read", Set.of(
                    "read_id", "job_id", "batch_no", "rule_uid", "read_by", "read_at")),
            Map.entry("rule_change_export", Set.of(
                    "export_id", "job_id", "digest", "rule_count", "exported_at", "exported_by")),
            Map.entry("policy_edit_format_settings", Set.of(
                    "changed_at", "changed_by", "revision", "settings_id")),
            Map.entry("protected_site_settings", Set.of(
                    "changed_at", "changed_by", "revision", "settings_id")),
            Map.entry("rule_change_vendor_switch", Set.of(
                    "changed_at", "changed_by", "enabled", "vendor")),
            Map.entry("rule_change_target_permission", Set.of(
                    "allowed", "changed_at", "changed_by", "manager_device_id", "permission_id")),
            Map.entry("rule_change_account_permission", Set.of(
                    "allowed", "changed_at", "changed_by", "credential_reference_id", "manager_device_id")),
            Map.entry("rule_change_manager_certificate", Set.of(
                    "authorized_at", "authorized_by", "entry_id", "fingerprint_sha256", "first_seen_at",
                    "manager_device_id", "not_after", "status")),
            Map.entry("artefact_retention_ledger", Set.of(
                    "artefact_id", "event", "ledger_id", "occurred_at", "retention_tier")),
            Map.entry("backup_artefact", Set.of(
                    "artefact_class", "artefact_id", "backup_type", "ciphertext_bytes",
                    "ciphertext_sha256", "created_at", "deviation_state", "device_id", "expires_at",
                    "key_id", "plaintext_bytes", "plaintext_sha256", "retention_tier",
                    "software_version", "validation", "vendor")),
            Map.entry("backup_artefact_deletion_request", Set.of(
                    "artefact_id", "completed_at", "outcome", "requested_at",
                    "requested_by_actor_fingerprint")),
            Map.entry("backup_artefact_retrieval", Set.of(
                    "actor_fingerprint", "artefact_id", "retrieval_id", "retrieved_at")),
            Map.entry("backup_baseline", Set.of(
                    "artefact_id", "device_id", "set_at")),
            // V180: size anomalies (sizes and a ratio only); resolution_reason is operator free text, redacted.
            Map.entry("backup_deviation_record", Set.of(
                    "artefact_id", "detected_at", "details", "deviation_class", "deviation_id", "device_id",
                    "previous_artefact_id", "resolved_at", "resolved_by", "summary")),
            Map.entry("backup_endpoint_ineligibility", Set.of(
                    "device_id", "marked_at")),
            // V225: the per-store quota is a store name and a byte count; updated_by is the administrator's actor name.
            Map.entry("artefact_store_quota", Set.of("quota_bytes", "store_name", "updated_at", "updated_by")),
            // V227: one row per write refused by a byte quota: names and sizes only, never artefact content.
            Map.entry("artefact_store_refusal", Set.of("attempted_bytes", "device_id", "job_id", "quota_bytes", "refusal_id",
                    "refused_at", "scope", "store_name", "used_bytes", "writer")),
            Map.entry("backup_policy", Set.of(
                    "backup_retention_days", "configuration_retention_days", "created_at", "daily_backup_cron",
                    "last_scheduled_run_at", "major_alert_enabled", "policy_id", "schedule_enabled",
                    "snapshot_retention_depth", "updated_at", "weekly_snapshot_cron")),
            Map.entry("configuration_artefact", Set.of(
                    "artefact_ref", "ciphertext_bytes", "ciphertext_sha256", "compression",
                    "created_at", "device_id", "job_id", "key_id", "plaintext_bytes",
                    "plaintext_sha256", "vendor")),
            Map.entry("configuration_notification", Set.of(
                    "created_at", "device_id", "kind", "notification_id", "read_at", "run_id")),
            Map.entry("configuration_run_deviation_entry", Set.of(
                    "entry_id", "kind", "new_count", "old_count", "section", "source", "summary_id")),
            Map.entry("configuration_run_deviation_summary", Set.of(
                    "created_at", "run_id", "status", "summary_id")),
            Map.entry("cp_inventory_projection", Set.of(
                    "collected_at", "device_id", "endpoint_id", "ha_state", "job_id",
                    "product_version", "projection_id", "provenance_id")),
            Map.entry("credential_references", Set.of(
                    "created_at", "credential_reference_id", "purpose")),
            Map.entry("credentials", Set.of(
                    "allows_check_point", "allows_palo_alto", "created_at",
                    "created_by_actor_fingerprint", "credential_id", "envelope_key_id", "kind",
                    "secret_set_at", "snmp_auth_protocol", "snmp_priv_protocol",
                    "snmp_security_level")),
            Map.entry("device_configuration_index", Set.of(
                    "entry_count", "index_id", "run_id", "section", "source")),
            Map.entry("device_configuration_override", Set.of(
                    "category", "override_id", "run_id")),
            Map.entry("device_configuration_run", Set.of(
                    "canonical_hash", "change_state", "collected_at", "created_at", "device_id",
                    "is_primary", "job_id", "raw_bytes", "raw_hash", "read_kind", "run_id",
                    "vendor", "withheld_line_count")),
            // V184: evidence_grade is a closed enum; routing_context (a virtual-router name) is redacted.
            Map.entry("device_interface", Set.of(
                    "evidence_grade", "interface_id", "kind", "run_id", "state", "vlan_id")),
            Map.entry("device_interface_address", Set.of(
                    "address_id", "family", "interface_id", "role")),
            // V477: ids, the time, closed words, the source tables' unredacted values and counts.
            Map.entry("device_inventory_change", Set.of(
                    "change", "change_id", "device_id", "evidence_grade", "family", "interface_count",
                    "interface_kind", "ip_count", "is_active", "is_ecmp", "kind", "metric", "next_hop_kind",
                    "previous_evidence_grade", "previous_family", "previous_interface_kind", "previous_is_active",
                    "previous_is_ecmp", "previous_metric", "previous_next_hop_kind", "previous_protocol",
                    "previous_role", "previous_run_id", "previous_state", "previous_vlan_id", "protocol",
                    "recorded_at", "role", "route_count", "run_id", "state", "vlan_id")),
            Map.entry("device_inventory_ha", Set.of(
                    "cluster_mode", "ha_id", "role", "run_id", "source")),
            Map.entry("device_inventory_run", Set.of(
                    "collected_at", "context_count", "created_at", "device_id", "job_id", "not_collected", "run_id")),
            Map.entry("device_onboarding", Set.of(
                    "completed_at", "device_id", "skipped", "source", "started_at", "state", "step",
                    "step_job_id", "updated_at")),
            // V184: two booleans, a numeric metric and a closed next-hop kind enum.
            Map.entry("device_route", Set.of(
                    "is_active", "is_ecmp", "metric", "next_hop_kind", "protocol", "route_id", "run_id")),
            Map.entry("device_secret_reference", Set.of(
                    "credential_reference_id", "device_id", "purpose", "set_at",
                    "set_by_actor_fingerprint")),
            Map.entry("devices", Set.of(
                    "backup_target", "created_at", "credential_reference_id", "device_id",
                    "disabled", "enrollment_state", "https_certificate_strict",
                    "identity_mismatch_detected_at", "identity_mismatch_state", "is_test_target",
                    "observed_ha_role", "observed_model", "observed_software_version",
                    "peer_follow_outcome", "recorded_identity_recorded_at", "registration_source",
                    "role", "ssh_identity_unverified", "vendor_hint")),
            Map.entry("discovery_acknowledgement", Set.of(
                    "acknowledged_at", "acknowledged_by_actor_fingerprint", "discovery_match_key")),
            Map.entry("endpoints", Set.of(
                    "created_at", "device_id", "endpoint_id", "transport_kind")),
            Map.entry("failover_approval", Set.of(
                    "approval_id", "approved_at", "approved_by", "cluster_ref", "execution_nonce",
                    "initiated_by", "member_set_revision", "operation", "policy", "policy_version",
                    "request_revision", "revoked_at", "revoked_by", "target_member_ids", "unit_ref",
                    "vendor", "vs_id", "warning_confirmed_at", "window_from", "window_until", "parent_approval_id")),
            Map.entry("failover_check_result", Set.of(
                    "check_no", "derived", "member_ref", "observed_at", "phase", "result_id",
                    "run_id", "status", "vs_id")),
            Map.entry("failover_quarantine", Set.of(
                    "acknowledged_at", "acknowledged_by", "active", "cluster_ref", "execution_id",
                    "quarantined_at", "quarantined_member_ids", "reason", "second_approver_id")),
            Map.entry("failover_resume", Set.of(
                    "approval_ack_at", "approval_ack_by", "approval_nonce", "approved_at", "approved_by",
                    "approved_in_business_hours", "business_hours_ack_at", "business_hours_ack_by", "cluster_ref",
                    "expected_incident_id", "expires_at", "failed_check", "finished_at", "former_active_ref",
                    "initiated_by", "job_id", "member_set_revision", "mutation_possible", "outcome", "peer_ref",
                    "policy", "requested_at", "requested_in_business_hours", "resume_id", "run_id", "started_at",
                    "state", "step", "target_member_ids", "vendor")),
            Map.entry("failover_run", Set.of(
                    "approval_id", "cluster_ref", "failed_check", "finished_at", "job_id",
                    "mutation_possible", "outcome", "request_revision", "requested_by", "run_id",
                    "run_kind", "scheduled_for", "started_at", "state", "step", "target_member_ids",
                    "vendor", "vs_id", "sequence_id")),
            // failover_sequence (V256): opaque references, VSIDs, counts, codes and timestamps only; no free text.
            Map.entry("failover_sequence", Set.of(
                    "admission_role", "approval_id", "business_hours_ack", "cluster_ref", "current_run_id",
                    "failed_vs_id", "finished_at", "initiated_by", "next_index", "outcome", "requested_at",
                    "sequence_id", "state", "target_member_ids", "vendor", "vs_ids")),
            // failover_actor_authority (V260): opaque record/binding ids, actor fingerprints, closed words, timestamps.
            Map.entry("failover_actor_authority", Set.of(
                    "actor", "authority", "authority_id", "binding_id", "party", "record_id", "record_kind",
                    "recorded_at", "role_name")),
            // failover_vendor_execution_switch (V297): the vendor word, a boolean and a timestamp; the reason and the
            // writer's fingerprint are tier-2 redacted (audit_redaction_policy).
            Map.entry("failover_vendor_execution_switch", Set.of("enabled", "updated_at", "vendor")),
            // pan_config_sync (V178): opaque references, codes, booleans and timestamps only; no free text.
            Map.entry("pan_config_sync", Set.of(
                    "business_hours_ack_at", "cluster_ref", "device_status", "finished_at",
                    "followup_readiness_run_id", "followup_refusal", "initiated_by", "initiator_role", "job_id",
                    "member_set_revision", "mutation_possible", "outcome", "readiness_run_id", "requested_at",
                    "requested_in_business_hours", "source_member_ref", "started_at", "state", "sync_id",
                    "target_member_ref", "vendor")),
            Map.entry("gate_registry", Set.of(
                    "action_class", "canonical_command_key", "created_at", "gate_id",
                    "max_frequency", "platform_role_scope", "retry_rule", "safe_telemetry_fields",
                    "secret_output_risk", "session_reuse_rule", "shell_context", "sign_off_state",
                    "source_document_pointer", "timeout_s", "transport_kind",
                    "unsupported_behavior_ref", "vendor")),
            Map.entry("https_endpoint_cert_trust", Set.of(
                    "authorized_at", "first_seen_at", "management_port", "not_after", "one_of_several", "status",
                    "trust_entry_id")),
            Map.entry("job_reconciliation", Set.of(
                    "job_id", "reconciled_outcome", "recorded_at", "recorded_by")),
            Map.entry("job_step_attempt", Set.of(
                    "action_class", "attempt_id", "attempt_number", "created_at", "error_class",
                    "fingerprint_sha256", "job_id", "lease_epoch", "matched_expectation",
                    "mutation_boundary_crossed", "outcome", "output_bytes", "output_lines",
                    "sent_at", "step_index", "step_kind")),
            Map.entry("job_steps", Set.of(
                    "job_id", "job_step_id", "step_index")),
            Map.entry("jobs", Set.of(
                    "action_class", "admission_deferrals", "admission_not_before", "admitted_window_end",
                    "business_hours_ack_at", "business_hours_ack_by",
                    "cancel_requested", "capability_id", "diagnostic_exit_status",
                    "diagnostic_gate_id", "diagnostic_gate_revision", "diagnostic_line_count",
                    "diagnostic_port", "diagnostic_shape_id", "diagnostic_status_token",
                    "diagnostic_viewed_at", "diagnostic_viewed_by", "finished_at",
                    "idempotency_key", "job_id", "job_type", "last_heartbeat_at", "lease_epoch",
                    "lease_expires_at", "lease_owner_generation", "lease_worker_id", "outcome",
                    "precheck_results", "reconciliation_ref", "resume_eligible_until", "ssh_identity_unverified", "state",
                    "submitted_at", "submitted_by_actor_fingerprint", "submitted_in_business_hours",
                    "target_device_id", "target_kind", "target_ref", "terminal_reason",
                    "trigger_event_id", "trigger_event_source_id", "trigger_vendor", "trigger_window_exemption",
                    "window_bypass_role")),
            Map.entry("lifecycle_catalog", Set.of(
                    "catalog_id", "end_of_engineering", "end_of_sale", "end_of_support",
                    "imported_at", "kind", "product", "source", "vendor")),
            Map.entry("lifecycle_catalog_upload", Set.of(
                    "content_sha256", "entries_needing_review", "entries_parsed", "page_form",
                    "rows_skipped", "upload_id", "uploaded_at", "vendor")),
            Map.entry("local_credentials", Set.of(
                    "algorithm_id", "created_at", "created_by_actor_fingerprint", "enabled",
                    "failed_attempt_count", "local_identity_id", "locked_until", "memory_cost_kib",
                    "must_change_password", "parallelism", "password_set_at", "time_cost",
                    "updated_at")),
            Map.entry("management_endpoint_pan_cert_trust", Set.of(
                    "authorized_at", "management_port", "observed_at", "status", "superseded_by",
                    "trust_entry_id", "vendor")),
            Map.entry("management_endpoint_ssh_trust", Set.of(
                    "authorized_at", "key_algorithm", "management_port", "observed_at", "status",
                    "superseded_by", "trust_entry_id", "vendor")),
            Map.entry("notification_routes", Set.of(
                    "enabled", "last_sent_at", "type", "updated_at", "updated_by",
                    "watermark_audit", "watermark_time")),
            Map.entry("notification_settings", Set.of(
                    "audit_watermark", "forward_audit_to_syslog", "job_failure_watermark", "mail_mode",
                    "notification_identity", "notify_job_failure", "settings_id", "smtp_enabled", "smtp_port",
                    "smtp_starttls", "syslog_enabled", "syslog_facility", "syslog_port",
                    "syslog_protocol", "updated_at", "updated_by")),
            // V154: title, display_name, sha256 and storage_key are tier-2 redacted.
            Map.entry("packet_analysis_capture", Set.of(
                    "capture_format", "capture_id", "case_id", "size_bytes", "uploaded_at",
                    "uploaded_by")),
            Map.entry("packet_analysis_case", Set.of(
                    "case_id", "created_at", "created_by", "expires_at", "payload_zeroing", "state",
                    "total_bytes")),
            // V158: display_name, sha256, storage_key and anchor_local are tier-2 redacted.
            Map.entry("packet_analysis_host_telemetry", Set.of(
                    "aligned_at", "aligned_by", "case_id", "detected_format", "offset_seconds", "recognition_note",
                    "size_bytes", "telemetry_id", "time_zone", "uploaded_at", "uploaded_by")),
            Map.entry("packet_analysis_ledger", Set.of(
                    "actor_fingerprint", "bytes", "capture_id", "case_id", "event", "job_id",
                    "ledger_id", "occurred_at")),
            Map.entry("packet_analysis_run", Set.of(
                    "case_id", "engine_version", "failure_reason", "finished_at", "job_id",
                    "masked_summary", "requested_at", "requested_by", "started_at", "state")),
            // V229: opaque identifiers and the read time only; vsys and zone_names are redacted.
            Map.entry("pan_vsys_zone_set", Set.of(
                    "device_id", "read_at", "set_id")),
            Map.entry("panorama_assignment", Set.of(
                    "assignment_id", "computed_at")),
            Map.entry("policy_offline_analysis", Set.of(
                    "analysis_id", "created_at", "policy_id", "uploader")),
            // V185: opaque identifiers only; context (a virtual-system reference) is redacted.
            Map.entry("policy_target_binding", Set.of(
                    "binding_id", "device_id", "install_on_ref", "policy_id")),
            Map.entry("provenance_records", Set.of(
                    "capability_version", "capture_artifact_id", "collected_at",
                    "fingerprint_sha256", "parser_version", "provenance_id", "run_id",
                    "sanitized_fragment", "source_location", "step_id")),
            Map.entry("rbac_permissions", Set.of(
                    "action", "id")),
            Map.entry("rbac_role_permissions", Set.of(
                    "permission_id", "role_id")),
            Map.entry("rbac_roles", Set.of(
                    "id", "is_system", "name", "token_string")),
            // V190 Reports R1: template, format, projection, parameters (date range, framework), per-plane evidence
            // times and coverage counts, the artefact id and the actor fingerprint -- no identity value, audited in full.
            Map.entry("report_run", Set.of(
                    "artefact_id", "data_as_of_json", "error_code", "expires_at", "finished_at", "format",
                    "parameters_json", "plaintext_bytes", "projection_mode", "requested_at", "requested_by", "run_id",
                    "state", "template_id")),
            // V230 support bundles: ids, enums, counts, timestamps and references audited in full; reason, case_ref,
            // deleted_reason, work_dir_path and outcome_detail are redacted.
            Map.entry("support_bundle_request", Set.of(
                    "deleted_at", "deleted_by", "device_id", "download_count", "downloaded_at", "downloaded_by", "expires_at", "expiry_warned_at", "finished_at", "id", "job_id", "outcome", "platform_role", "precheck_json", "requested_at", "requested_by", "run_at", "run_mode", "started_at", "state", "vendor", "work_dir_cleaned", "cleanup_job_id", "cleanup_outcome", "cleanup_requested_at", "cleanup_requested_by", "cleanup_state",
                    // V274: the linked request id, a boolean and two closed vocabularies (CHECK constraints); no free text.
                    "previous_request_id", "auto_retry", "hold_reasons", "retry_outcome")),
            // V240 vendor upload: ids, enums, counters, timestamps and the digest audited in full; reason, case_ref, remote_user,
            // destination_host, remote_name, remote_status, error_detail and host_key_fingerprint are redacted. No credential column exists.
            Map.entry("support_bundle_upload_host_key", Set.of(
                    "first_seen_at", "id", "key_type", "last_seen_at", "port")),
            Map.entry("support_bundle_upload", Set.of(
                    "attempts", "bytes_sent", "bytes_total", "destination_kind", "destination_port", "error_code", "finished_at", "heartbeat_at", "host_key_changed", "id", "item_ids", "owner", "request_id", "requested_at", "requested_by", "sha256", "started_at", "state")),
            Map.entry("support_bundle_item", Set.of(
                    "archive_entry_name", "artefact_id", "domain_ref", "finished_at", "gate_ids_used", "id", "kind", "ordinal", "outcome_code", "redaction_ruleset", "request_id", "sha256", "size_bytes", "started_at", "state", "vs_id")),
            // V217 cutover assessment: identities, revisions, enums, timestamps and references audited in full;
            // segment name, blocks, peer_blocks and the assessment summary are redacted.
            Map.entry("cutover_segment", Set.of(
                    "created_at", "created_by", "revision", "segment_id", "updated_at", "updated_by")),
            Map.entry("cutover_assessment", Set.of(
                    "actor", "assessment_id", "created_at", "engine_version", "old_collected_at", "old_policy_id",
                    "readiness", "segment_id", "segment_revision", "status", "target_collected_at",
                    "target_device_id", "target_policy_id", "target_source", "topology_snapshot_id")),
            Map.entry("role_bindings", Set.of(
                    "binding_id", "binding_kind", "created_at", "created_by_actor_fingerprint",
                    "directory_profile_id", "group_reference_key_id", "revoked_at",
                    "revoked_by_actor_fingerprint", "role_token")),
            // V156: wrapped_data_key, lookup_key and sealed_original are tier-1 redacted.
            Map.entry("sanitize_job", Set.of(
                    "counts", "created_at", "created_by", "failure_reason", "file_type", "finished_at",
                    "input_bytes", "job_id", "key_id", "output_bytes", "output_state", "state",
                    "vault_entries", "vault_expires_at", "vault_pruned_at")),
            Map.entry("sanitize_ledger", Set.of(
                    "actor_fingerprint", "entries", "event", "job_id", "ledger_id", "occurred_at",
                    "revert_id")),
            Map.entry("sanitize_revert_job", Set.of(
                    "counts", "created_at", "created_by", "failure_reason", "file_type", "finished_at",
                    "input_bytes", "output_bytes", "output_state", "revert_id", "scope", "source_job_id",
                    "state")),
            Map.entry("sanitize_vault_entry", Set.of(
                    "entry_id", "entry_kind", "job_id")),
            Map.entry("secrets_metadata", Set.of(
                    "backend_kind", "component", "created_at", "purpose", "rotated_at",
                    "rotation_policy_ref", "secret_id")),
            Map.entry("sessions", Set.of(
                    "absolute_expires_at", "actor_fingerprint", "created_at", "end_reason",
                    "ended_by_actor_fingerprint", "idle_deadline_at", "last_seen_at", "machine",
                    "session_id", "state", "superseded_by_session_id")),
            Map.entry("ssh_host_key_observation", Set.of(
                    "connection_allowed", "device_id", "endpoint_id", "first_seen", "key_algorithm",
                    "last_job_id", "last_seen", "management_port", "observation_id", "seen_count",
                    "status", "strict_refusal")),
            Map.entry("ssh_trust_settings", Set.of(
                    "mode", "settings_id")),
            // V160 (system-log phase B): identifiers, enums, counters, timestamps and content digests. Name and
            // log-byte digests, wrapped keys, artefact locations and device-derived detail are in audit_redaction_policy.
            // V207: identifiers, counters, timestamps and the 12-hex digest of a credential reference (never the reference).
            Map.entry("credential_failure_alert", Set.of(
                    "alert_id", "changed_at", "closed_at", "closed_reason", "credential_ref_digest", "failed_device_count",
                    "failed_device_ids", "failed_job_count", "first_failure_at", "last_failure_at", "last_job_id",
                    "run_device_ids", "scheduled_day", "vendor")),
            Map.entry("device_crash_alert", Set.of(
                    "alert_id", "created_at", "device_id", "file_count", "job_id", "newest_mtime", "notified_at")),
            Map.entry("device_crash_entry", Set.of(
                    "baseline", "device_id", "directory", "entry_id", "first_seen_at", "first_seen_job",
                    "last_seen_job", "mtime", "removed_at", "size")),
            Map.entry("system_log_chunk", Set.of(
                    "bytes", "chunk_id", "ciphertext_bytes", "collected_at", "device_id", "end_offset",
                    "first_line_time", "flags", "inode", "job_id", "last_line_time", "line_time_basis", "lines",
                    "log_day", "prune_reason", "pruned_at", "redaction_count",
                    "redaction_rule_set", "source_key", "start_offset")),
            Map.entry("system_log_cursor", Set.of(
                    "cursor_key", "device_epoch_at_read", "device_id", "fast_rotating", "inode", "offset_bytes",
                    "pan_boundary_seqnos", "pan_last_receive_time", "retention_horizon_seconds", "source_key",
                    "updated_at", "updated_job_id")),
            Map.entry("system_log_file", Set.of(
                    "ciphertext_bytes", "collected_at", "device_id", "expires_at", "file_id", "flags", "job_id",
                    "kind", "mtime", "name_time", "pruned_at", "size", "status")),
            Map.entry("system_log_gap", Set.of(
                    "created_at", "device_id", "extent_unknown", "gap_id", "job_id", "kind", "known_lost_bytes",
                    "pending_bytes", "source_key", "window_end_epoch", "window_start_epoch")),
            Map.entry("system_log_run", Set.of(
                    "bytes_read", "bytes_stored", "created_at", "device_id", "duration_ms", "job_id", "outcome",
                    "reads_issued", "run_id", "source_key")),
            // V203: the per-family scheduled-job switches; the free-text reason is tier-2 redacted (audit_redaction_policy).
            Map.entry("scheduled_job_family", Set.of("changed_at", "changed_by", "enabled", "family_key")),
            // The password-policy switches and bounds hold no secret; the retired-verifier table is not audited.
            Map.entry("local_password_policy_settings", Set.of(
                    "enabled", "history_count", "max_age_days", "min_length", "require_digit", "require_lower",
                    "require_symbol", "require_upper", "settings_id", "updated_at", "updated_by")),
            // V236: the local-account scope switch and the break-glass event log hold only closed vocabularies, opaque
            // actor fingerprints and timestamps.
            Map.entry("local_auth_mode_settings", Set.of("mode", "settings_id", "updated_at", "updated_by")),
            Map.entry("local_break_glass_event", Set.of(
                    "actor_fingerprint", "alert", "event_id", "kind", "occurred_at", "outcome")),
            // V268: SNMP polling settings and overrides hold switches, bounds, closed vocabularies, opaque device ids and
            // opaque credential reference ids -- never a secret or an address.
            Map.entry("snmp_polling_settings", Set.of(
                    "default_credential_reference_id", "enabled", "hourly_retention_days", "interval_s",
                    "raw_retention_days", "scope_mode", "settings_id", "updated_at", "updated_by")),
            Map.entry("snmp_polling_override", Set.of(
                    "credential_reference_id", "device_id", "in_scope", "override_key", "scope_kind", "updated_at",
                    "updated_by", "vendor")),
            // V341: the three Device health thresholds are plain bounded integers. V392: so is min_free_percent (the
            // free-space guard of the artefact volume, 5 to 50).
            Map.entry("system_log_settings", Set.of(
                    "device_cap_bytes", "hcp_retention_days", "health_cpu_days_critical", "health_cpu_p95_threshold_percent",
                    "health_restarts_per_hour_attention", "include_management_servers", "ledger_retention_days",
                    "min_free_percent", "raw_retention_days", "settings_id", "spike_data_cap_bytes", "spike_data_enabled",
                    "spike_data_retention_days", "updated_at", "updated_by")),
            // V272 (log detection engine P1): the switch row holds a boolean, a shadow-period end and the writer's opaque
            // fingerprint; an acknowledgement event holds ids and a closed action word (note and actor are tier-2 redacted).
            // V273 (P2): p2_enabled is the second switch (a boolean). The catalog row is a version id, a DRAFT/FROZEN word,
            // a digest, a count and two closed-key JSON objects written by the service (versions, parameters, ids,
            // counts; no log text); its created_by and frozen_by are tier-2 redacted.
            // V340: the fleet finding device threshold and the three alert budget targets are four whole numbers.
            // V356: the two retention ages are whole numbers of days.
            // V373: the fleet finding first-seen spread is one whole number of days (1 to 7).
            // V383: the unparsed share limit is one whole number of basis points of lines (100 to 5000).
            // V384: the two scenario card thresholds are whole numbers of lines (2 to 1000 per slot per day, 1 to 100 per hour).
            // V387: the incident grouping gap is one whole number of minutes (1 to 240).
            // V390: the expected window after a software upgrade or policy install is one whole number of minutes (1 to 240).
            Map.entry("log_detection_settings", Set.of("budget_fleet_day", "budget_median_device_week", "budget_p95_device_week",
                    "card_ce_threshold", "card_io_error_threshold", "enabled", "expected_window_minutes", "fleet_finding_min_devices", "fleet_finding_spread_days", "incident_gap_minutes", "notify_critical", "p2_enabled", "retention_event_count_days",
                    "retention_keep_days", "settings_id", "shadow_until", "unparsed_share_bp", "updated_at", "updated_by")),
            // V354: the Changes screen's stale-read window, one integer and the writer's opaque fingerprint on a single row.
            Map.entry("change_feed_settings", Set.of("settings_id", "stale_after_hours", "default_range_hours", "max_range_days",
                    "failure_lookback_days", "updated_at", "updated_by")),
            // V338 (Script Execution settings): the single settings row holds a whole number of retention days, a timestamp and
            // the writer's opaque actor fingerprint. V369 adds two whole numbers of seconds: the scheduler catch-up window and
            // the timeout a new script starts with.
            Map.entry("script_execution_settings", Set.of("catch_up_window_seconds", "default_timeout_seconds",
                    "output_retention_days", "settings_id", "updated_at", "updated_by")),
            // V339: the zone matrix settings row: the staleness hours (a count, or null = interim), a timestamp and the actor.
            Map.entry("zone_matrix_settings", Set.of("settings_id", "staleness_hours", "resolved_window_days", "updated_at", "updated_by")),
            // V342/V357/V365: the ledger settings row: two limit counts, two retention day counts, the three evidence thresholds
            // (a tolerance in basis points, a range cap, a minimum number of days), a timestamp and the actor.
            Map.entry("rou_ledger_settings", Set.of("max_bytes", "max_rows", "min_value_set_days", "removal_retention_days",
                    "settings_id", "unattributable_tolerance_bp", "updated_at", "updated_by", "value_set_max_entries",
                    "value_set_retention_days")),
            // V313: the cutover runtime settings row (flow retention days and its switch); numbers and a switch, no identity.
            Map.entry("cutover_settings", Set.of("flow_retention_days", "retention_enabled", "settings_id", "updated_at",
                    "updated_by")),
            // The Backups major-change window row: the window in days (a count), a timestamp and the actor.
            Map.entry("backup_deviation_settings", Set.of("settings_id", "updated_at", "updated_by", "window_days")),
            // Reports: the one settings row (retention days of newly generated report files); a number, a time and the actor fingerprint.
            Map.entry("report_settings", Set.of("retention_days", "settings_id", "updated_at", "updated_by")),
            // V380: the silent-source notice setting singleton: the number of days and a timestamp in full; the reason and the actor are tier-2 redacted.
            // V386: the relay heartbeat window and the reconnect grace are two whole numbers of minutes (not secret).
            // V389: the DEGRADED lookback is one whole number of days (not secret).
            Map.entry("event_trigger_silence_setting", Set.of("degraded_lookback_days", "heartbeat_window_minutes", "reconnect_grace_minutes", "silence_days", "singleton", "updated_at")),
            // V360 / V364 / V381 / V409 / V413 (policy schedule settings): the singleton row holds the horizon, the unused and the snapshot old thresholds in days, the snapshot stale threshold in hours, the history object cap (a count), the cleanup waiting period and disabled-rule threshold in days with its on/off flag, a timestamp and the writer's opaque fingerprint.
            Map.entry("policy_schedule_settings", Set.of("cleanup_wait_days", "disabled_cleanup_days", "disabled_cleanup_enabled", "expiring_horizon_days", "history_object_cap", "settings_id", "snapshot_old_days", "snapshot_stale_hours", "unused_days", "updated_at", "updated_by")),
            // V413: a cleanup run header: UUIDs and the opaque policy, source and container ids, closed flow/vendor/state words, day counts,
            // times and the snapshot digest; the actors and the operator's close reason are tier-2 redacted.
            Map.entry("policy_cleanup_run", Set.of("closed_at", "container_id", "correlation_id", "counters_collected_at", "created_at",
                    "flow", "policy_id", "product_module", "run_id", "snapshot_collected_at", "snapshot_complete", "snapshot_sha256",
                    "source_id", "state", "threshold_days", "updated_at", "vendor", "wait_days")),
            // V367 (event trigger timing): the singleton row holds eight whole numbers (minutes after local midnight, seconds, counts), a
            // timestamp and the writer's opaque fingerprint; reason and actor are tier-2 redacted.
            Map.entry("event_trigger_timing_setting", Set.of("blackout_end_minute", "blackout_start_minute", "fleet_hourly_cap",
                    "guard_start_minute", "max_debounce_wait_seconds", "quiet_debounce_seconds", "setting_id", "unit_cooldown_seconds",
                    "unit_hourly_cap", "updated_at")),
            // V377: a scheduled policy collection held while its source was busy: opaque source id, closed mode word, two timestamps.
            Map.entry("policy_scheduled_run_hold", Set.of("held_at", "merged_at", "mode", "source_id")),
            Map.entry("overview_attention_settings", Set.of("backup_stale_days", "license_soon_days", "change_window_days", "settings_id",
                    "updated_at", "updated_by")),
            Map.entry("log_template_catalog", Set.of("catalog_version", "created_at", "diff", "digest", "frozen_at", "manifest",
                    "previous_version", "state", "template_count")),
            Map.entry("log_finding_action", Set.of("action", "action_id", "created_at", "finding_id")),
            // V281: a decision on a proposed Check Point fix rule: the identifying values of the proposal (opaque advisory id,
            // closed product key, train, take, SHA-256 of a public vendor line), the closed decision word and the timestamp;
            // note and actor are tier-2 redacted.
            Map.entry("advisory_fix_rule_decision", Set.of("advisory_id", "decided_at", "decision", "decision_id", "decision_seq",
                    "line_sha256", "product_key", "take", "train")),
            // V282: a suppression's rule key, opaque device ids and dates; reason, revoke_reason and the actors are tier-2 redacted.
            Map.entry("log_finding_suppression", Set.of("created_at", "device_ids", "expires_at", "revoked_at", "rule_key", "rule_kind",
                    "suppression_id")),
            // V344: a proposal's ids, closed vendor/state/equivalence words, snapshot pin, digest and times; the actors, the title, the note, the
            // ticket reference and the rejection reason are tier-2 redacted.
            Map.entry("policy_change_proposal", Set.of("across_sections", "approved_at", "container_id", "correlation_id", "created_at",
                    "observation_state", "package_equivalence", "policy_id", "product_module", "proposal_digest", "proposal_id",
                    "rejected_at", "snapshot_collected_at", "snapshot_complete", "snapshot_sha256", "source_id", "state",
                    "submitted_at", "supersedes_proposal_id", "vendor", "vendor_revision_ref", "withdrawn_at")),
            // V331: a review sample's period, seed, counts, closed ordering key and the system-written shortfall sentence; the drawing
            // administrator is tier-2 redacted. A label is the sample and finding ids, one of four words and its time; the labeller is
            // tier-2 redacted.
            Map.entry("log_review_sample", Set.of("created_at", "item_count", "ordering_rule", "period_from", "period_to", "pool_size",
                    "sample_id", "seed", "shortfall_note")),
            Map.entry("log_review_label", Set.of("finding_id", "label", "label_id", "labelled_at", "sample_id")),
            // V286: the ledger registry's ids, scope, day, opaque device ids, closed words and counts; the query label, digest and
            // uploader are tier-2 redacted. The audit rows themselves carry only the opaque upload id.
            Map.entry("rou_ledger_upload", Set.of("attributed_count", "collapse_prefix", "created_at", "day", "gateway_set",
                    "invalid_by_reason", "ledger_time_zone", "not_in_snapshot_count", "row_count", "scope", "status",
                    "unattributable_count", "upload_id", "variant")),
            // V286: the alias id, scope, enrolled device id and date; the gateway log value and the confirming actor are tier-2 redacted.
            Map.entry("rou_ledger_gateway_alias", Set.of("alias_id", "confirmed_at", "device_id", "scope")),
            // V286: the five data tables are audited on DELETE only (one row per statement and scope: the scope or upload id and a
            // row count under the key "rows"); the rule key, object id and the two cryptographic columns are redacted by policy.
            Map.entry("rou_ledger_daily", Set.of("dimension", "first_seen", "flow_count", "last_seen", "object_id", "rule_key", "upload_id")),
            Map.entry("rou_ledger_cumulative", Set.of("days_seen", "dimension", "first_seen", "flow_count", "last_seen", "member_since", "object_id", "removed_on", "rule_key", "scope", "state")),
            Map.entry("rou_ledger_coverage", Set.of("coverage_word", "day", "missing_gateways", "rule_key", "scope", "snapshot_basis")),
            Map.entry("rou_ledger_rule", Set.of("added_on", "identity_fallback", "removed_on", "rule_key", "scope")),
            Map.entry("rou_ledger_value_set", Set.of("cell", "created_at", "entry_count", "key_id", "rule_key", "scope", "too_diverse", "upload_id")),
            // V287: an administrator account as a stored configuration states it: opaque ids, the source token, closed
            // vocabularies (auth source, three-valued flags) and the collection time; the account name, the role or profile
            // name and the detail text are tier-2 redacted.
            Map.entry("device_admin_account", Set.of("account_id", "auth_source", "collected_at", "device_id", "password_set",
                    "public_key", "source", "two_factor", "vendor")),
            // V151: summaries are counts, field names, formats and enum-like values only -- nothing to redact.
            Map.entry("system_log_measurement", Set.of(
                    "device_id", "job_id", "measured_at", "measurement_id", "source", "summary",
                    "vendor")),
            // V186 (path analysis A3): ids, closed vocabularies, actor fingerprints and timestamps; the two ends'
            // contexts and interface names, the assumed subnet and the free-text note are redacted.
            Map.entry("topology_link_override", Set.of(
                    "a_device_id", "action", "b_device_id", "created_at", "created_by", "link_kind", "orphaned_at",
                    "override_id", "reason_code", "revoked_at", "revoked_by")),
            // V251 / V258 (Script Execution slices 1 & 2): script metadata, append-only version metadata and run ledger;
            // script.egress, script.credential_refs, script_version.credential_refs, script_version.secret_findings,
            // script_run.egress_declared, script_run.output_tail, script_run.credential_refs_used (tier 2) and
            // script_version.wrapped_data_key, script_run.output_wrapped_data_key (tier 1) are in audit_redaction_policy
            // and therefore absent here. No plaintext body column exists. V393 adds script.schedule_actor_fingerprint (a gate
            // actor fingerprint, like created_by_actor_fingerprint).
            Map.entry("script", Set.of(
                    "created_at", "created_by_actor_fingerprint", "current_version",
                    "egress_device_targets", "enabled", "kind", "last_scheduled_slot", "name", "notify", "run_as", "schedule",
                    "schedule_actor_fingerprint", "script_id", "timeout_s", "updated_at")),
            Map.entry("script_run", Set.of(
                    "dispatch_epoch", "duration_ms", "egress_device_targets", "exit_code", "failure_reason",
                    "finished_at", "job_id", "outcome", "output_artefact_ref", "output_key_id", "output_sha256",
                    "output_size_bytes", "requested_at", "requested_by", "run_as", "scheduled_slot", "script_id",
                    "session_id", "started_at", "state", "stderr_bytes", "stderr_truncated", "stdout_bytes",
                    "stdout_truncated", "trigger_kind", "version")),
            Map.entry("script_version", Set.of(
                    "artefact_ref", "created_at", "created_by", "egress_device_targets",
                    "key_id", "script_id", "sha256", "size_bytes", "version")));

    private AuditPresentationAllowlist() {
    }

    /** Whether {@code table.column} is auditable in full by this register. */
    public static boolean isPresentInFull(String tableName, String columnName) {
        Set<String> columns = AUDITED_IN_FULL.get(tableName);
        return columns != null && columns.contains(columnName);
    }

    /** The full-render column set of one table, in a stable (sorted) order. */
    public static Set<String> columnsOf(String tableName) {
        Set<String> columns = AUDITED_IN_FULL.get(tableName);
        return columns == null ? Set.of() : new TreeSet<>(columns);
    }

    public static Set<String> auditedTables() {
        return new TreeSet<>(AUDITED_IN_FULL.keySet());
    }
}
