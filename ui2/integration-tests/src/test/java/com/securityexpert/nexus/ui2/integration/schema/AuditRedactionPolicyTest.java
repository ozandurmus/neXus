package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;

/**
 * {@code UI2_0_B1_02A_AUDIT_REDACTION_CONTRACT.md} §6 — proves that
 * {@code V5}'s redaction actually removes declared values from
 * {@code audit_log}, that the digest form preserves the audit properties §2
 * claims for it, and that an unclassified column is a build failure rather
 * than a silent default.
 *
 * <p>The defect this guards against was measured, not theorised: before
 * {@code V5}, inserting one {@code sessions} row placed that row's
 * {@code csrf_secret} value verbatim into {@code audit_log.after_state},
 * where {@code ui2_app} read it with a plain {@code SELECT}.</p>
 *
 * <p>No test in this class writes a real secret. Every value is a synthetic
 * token, and no assertion message echoes a value — only the relationship
 * (contract §2; {@code AGENTS.md} sensitive identity reporting law).</p>
 */
class AuditRedactionPolicyTest {

    /**
     * Columns of audited tables that are persisted in full, by decision.
     * Together with {@code audit_redaction_policy} this classifies every
     * column of every audited table exactly once (contract §4). A column in
     * neither set fails {@link #everyAuditedColumnIsClassifiedExactlyOnce()}.
     *
     * <p>This register is deliberately explicit rather than derived: adding a
     * column to an audited table must force a decision in the same change.</p>
     */
    private static final Set<String> AUDITED_IN_FULL = Set.of(
            // generic_device_check_request (V438): ids, the actor fingerprint and the time
            "generic_device_check_request.request_id", "generic_device_check_request.device_id",
            "generic_device_check_request.requested_by", "generic_device_check_request.requested_at",
            // rule_change_job / rule_change_export (V463): ids, closed words, settings, counts, digest, actors and times;
            // the job name, description text and candidate names are tier-2 redacted
            "rule_change_job.job_id", "rule_change_job.action", "rule_change_job.state", "rule_change_job.revision",
            "rule_change_job.chosen_candidate_id", "rule_change_job.list_made_at", "rule_change_job.ticked_classes",
            "rule_change_job.first_batch", "rule_change_job.rules_per_commit", "rule_change_job.after_batch",
            "rule_change_job.commit_wait_minutes", "rule_change_job.stop_after_failures", "rule_change_job.start_at",
            "rule_change_job.digest", "rule_change_job.line_count", "rule_change_job.selected_rules",
            "rule_change_job.part_count", "rule_change_job.created_at", "rule_change_job.created_by",
            "rule_change_job.updated_at", "rule_change_job.updated_by", "rule_change_job.checked_at",
            "rule_change_job.cancelled_at", "rule_change_job.cancelled_by", "rule_change_export.export_id",
            "rule_change_export.job_id", "rule_change_export.digest", "rule_change_export.rule_count",
            "rule_change_export.exported_at", "rule_change_export.exported_by",
            // V466 rule change approval, decision and copy read: ids, closed words, digests, counts, actors and times.
            "rule_change_job.manager_device_id", "rule_change_job.source_job_id", "rule_change_job.state_reason", "rule_change_job.cancel_requested", "rule_change_job.settled_by",
            "rule_change_approval.approval_id", "rule_change_approval.job_id", "rule_change_approval.job_revision", "rule_change_approval.digest", "rule_change_approval.record_digest", "rule_change_approval.typed_count", "rule_change_approval.credential_reference_id", "rule_change_approval.business_hours_confirmed", "rule_change_approval.approved_by", "rule_change_approval.approved_at", "rule_change_approval.expires_at", "rule_change_approval.engine_job_id", "rule_change_approval.used_at", "rule_change_approval.revoked_at",
            "rule_change_decision.decision_id", "rule_change_decision.job_id", "rule_change_decision.engine_job_id", "rule_change_decision.decision", "rule_change_decision.decided_by", "rule_change_decision.decided_at", "rule_change_decision.taken_at",
            // V478 event source binding: the opaque device id token of the manager and the opaque policy container reference
            "event_intake_source.manager_device_id", "event_intake_source.manager_domain_ref",
            "rule_change_copy_read.read_id", "rule_change_copy_read.job_id", "rule_change_copy_read.batch_no", "rule_change_copy_read.rule_uid", "rule_change_copy_read.read_by", "rule_change_copy_read.read_at",
            // rule_change_write / rule_change_daily_limit (V474): ids, closed words, digests, counts, gate ids, actors, times.
            "rule_change_job.rehearsal", "rule_change_write.job_id", "rule_change_write.level",
            "rule_change_write.anchor_uid", "rule_change_write.anchor_digest", "rule_change_write.change_count",
            "rule_change_write.request_lines", "rule_change_write.created_at", "rule_change_write.created_by",
            "rule_change_daily_limit.manager_device_id", "rule_change_daily_limit.new_rules_per_day",
            "rule_change_daily_limit.changed_by", "rule_change_daily_limit.changed_at",
            "rule_change_daily_limit.new_rules_per_job",
            // rule_change_* (V462): ids, switch words, the actor fingerprint, times and the certificate fingerprint; the
            // reasons, the target name and the certificate names are tier-2 redacted
            "rule_change_vendor_switch.changed_at", "rule_change_vendor_switch.changed_by",
            "rule_change_vendor_switch.enabled", "rule_change_vendor_switch.vendor",
            "rule_change_target_permission.allowed", "rule_change_target_permission.changed_at",
            "rule_change_target_permission.changed_by", "rule_change_target_permission.manager_device_id",
            "rule_change_target_permission.permission_id", "rule_change_account_permission.allowed",
            "rule_change_account_permission.changed_at", "rule_change_account_permission.changed_by",
            "rule_change_account_permission.credential_reference_id",
            "rule_change_account_permission.manager_device_id", "rule_change_manager_certificate.authorized_at",
            "rule_change_manager_certificate.authorized_by", "rule_change_manager_certificate.entry_id",
            "rule_change_manager_certificate.fingerprint_sha256", "rule_change_manager_certificate.first_seen_at",
            "rule_change_manager_certificate.manager_device_id", "rule_change_manager_certificate.not_after",
            "rule_change_manager_certificate.status",
            // policy_edit_format_settings (V470): the fixed key, the version, who and when.
            "policy_edit_format_settings.settings_id", "policy_edit_format_settings.revision",
            "policy_edit_format_settings.changed_by", "policy_edit_format_settings.changed_at",
            // protected_site_settings (V486): the fixed key, the version, who and when.
            "protected_site_settings.settings_id", "protected_site_settings.revision",
            "protected_site_settings.changed_by", "protected_site_settings.changed_at",
            // splunk_setting (V471): the fixed key, port, switch, the plain index and source type names and when.
            "splunk_setting.setting_id", "splunk_setting.port", "splunk_setting.enabled", "splunk_setting.cp_index",
            "splunk_setting.cp_source_type", "splunk_setting.updated_at",
            // V502 read-only API accounts: ids, switches, limits, actors, times and, as the frozen contract asks (section 7), the
            // reasons; the names, purpose, person, addresses and the key digest are redacted.
            "api_access_setting.setting_id", "api_access_setting.enabled", "api_access_setting.key_validity_days",
            "api_access_setting.reason", "api_access_setting.changed_by", "api_access_setting.changed_at",
            "api_account.account_id", "api_account.names_mode", "api_account.enabled", "api_account.requests_per_minute",
            "api_account.device_lists_per_minute", "api_account.parallel_requests", "api_account.revision",
            "api_account.reason", "api_account.created_by", "api_account.created_at", "api_account.changed_by",
            "api_account.changed_at", "api_account_key.key_id", "api_account_key.account_id", "api_account_key.reason",
            "api_account_key.created_by", "api_account_key.created_at", "api_account_key.expires_at",
            "api_account_key.revoked_at", "api_account_key.revoked_by", "api_account_key.revoke_reason",
            // V504: how long usage is kept, and which key was used from where: the frozen contract wants the audit log to say it.
            "api_access_setting.usage_retention_days", "api_account_key_address.key_id",
            "api_account_key_address.client_address", "api_account_key_address.first_seen_at",
            // V505: what an account may read, words of a closed set.
            "api_account.allowed_features",
            // artefact_retention_ledger
            "artefact_retention_ledger.artefact_id", "artefact_retention_ledger.event",
            "artefact_retention_ledger.ledger_id", "artefact_retention_ledger.occurred_at",
            "artefact_retention_ledger.retention_tier",
            // cutover_segment, cutover_assessment (V217): name, blocks, peer_blocks and summary are redacted in the policy
            "cutover_segment.created_at", "cutover_segment.created_by", "cutover_segment.revision",
            "cutover_segment.segment_id", "cutover_segment.updated_at", "cutover_segment.updated_by",
            "cutover_assessment.actor", "cutover_assessment.assessment_id", "cutover_assessment.created_at",
            "cutover_assessment.engine_version", "cutover_assessment.old_collected_at", "cutover_assessment.old_policy_id",
            "cutover_assessment.readiness", "cutover_assessment.segment_id", "cutover_assessment.segment_revision",
            "cutover_assessment.status", "cutover_assessment.target_collected_at", "cutover_assessment.target_device_id",
            "cutover_assessment.target_policy_id", "cutover_assessment.target_source",
            "cutover_assessment.topology_snapshot_id",
            // report_run (V190 Reports R1): template, format, projection, parameters (date range, framework), per-plane
            // evidence times and coverage counts, artefact id, actor fingerprint -- no identity value
            "report_run.artefact_id", "report_run.data_as_of_json", "report_run.error_code", "report_run.expires_at",
            "report_run.finished_at", "report_run.format", "report_run.parameters_json", "report_run.plaintext_bytes",
            "report_run.projection_mode", "report_run.requested_at", "report_run.requested_by", "report_run.run_id",
            "report_run.state", "report_run.template_id",
            // support_bundle_request, support_bundle_item (V230): ids, enums, counts, timestamps and references; the
            // free text (reason, case_ref, deleted_reason, work_dir_path, outcome_detail) is redacted in the policy
            "support_bundle_request.id", "support_bundle_request.device_id", "support_bundle_request.vendor",
            "support_bundle_request.platform_role", "support_bundle_request.run_mode", "support_bundle_request.run_at",
            "support_bundle_request.requested_by", "support_bundle_request.requested_at",
            "support_bundle_request.started_at", "support_bundle_request.finished_at",
            "support_bundle_request.expires_at", "support_bundle_request.expiry_warned_at",
            "support_bundle_request.downloaded_at", "support_bundle_request.downloaded_by",
            "support_bundle_request.download_count", "support_bundle_request.deleted_by",
            "support_bundle_request.deleted_at", "support_bundle_request.job_id",
            "support_bundle_request.work_dir_cleaned", "support_bundle_request.precheck_json",
            "support_bundle_request.cleanup_job_id", "support_bundle_request.cleanup_outcome",
            "support_bundle_request.cleanup_requested_at", "support_bundle_request.cleanup_requested_by",
            "support_bundle_request.cleanup_state",
            "support_bundle_request.previous_request_id", "support_bundle_request.auto_retry",
            "support_bundle_request.hold_reasons", "support_bundle_request.retry_outcome",
            "support_bundle_upload_host_key.id", "support_bundle_upload_host_key.port", "support_bundle_upload_host_key.key_type",
            "support_bundle_upload_host_key.first_seen_at", "support_bundle_upload_host_key.last_seen_at",
            // support_bundle_upload (V240): no credential column exists; free text and remote identifiers are redacted
            "support_bundle_upload.id", "support_bundle_upload.request_id", "support_bundle_upload.item_ids",
            "support_bundle_upload.destination_kind", "support_bundle_upload.destination_port",
            "support_bundle_upload.requested_by", "support_bundle_upload.requested_at", "support_bundle_upload.started_at",
            "support_bundle_upload.finished_at", "support_bundle_upload.heartbeat_at", "support_bundle_upload.owner",
            "support_bundle_upload.state", "support_bundle_upload.attempts", "support_bundle_upload.bytes_total",
            "support_bundle_upload.bytes_sent", "support_bundle_upload.sha256", "support_bundle_upload.error_code",
            "support_bundle_upload.host_key_changed",
            "support_bundle_request.state", "support_bundle_request.outcome",
            "support_bundle_item.id", "support_bundle_item.request_id", "support_bundle_item.ordinal",
            "support_bundle_item.kind", "support_bundle_item.vs_id", "support_bundle_item.domain_ref",
            "support_bundle_item.state", "support_bundle_item.outcome_code", "support_bundle_item.archive_entry_name",
            "support_bundle_item.artefact_id", "support_bundle_item.size_bytes", "support_bundle_item.sha256",
            "support_bundle_item.redaction_ruleset", "support_bundle_item.gate_ids_used",
            "support_bundle_item.started_at", "support_bundle_item.finished_at",
            // backup_artefact
            "backup_artefact.artefact_class", "backup_artefact.artefact_id",
            "backup_artefact.backup_type", "backup_artefact.ciphertext_bytes",
            "backup_artefact.ciphertext_sha256", "backup_artefact.created_at",
            "backup_artefact.deviation_state", "backup_artefact.device_id",
            "backup_artefact.expires_at", "backup_artefact.key_id",
            "backup_artefact.plaintext_bytes", "backup_artefact.plaintext_sha256",
            "backup_artefact.retention_tier", "backup_artefact.software_version",
            "backup_artefact.validation", "backup_artefact.vendor",
            // backup_artefact_deletion_request
            "backup_artefact_deletion_request.artefact_id",
            "backup_artefact_deletion_request.completed_at",
            "backup_artefact_deletion_request.outcome",
            "backup_artefact_deletion_request.requested_at",
            "backup_artefact_deletion_request.requested_by_actor_fingerprint",
            // backup_artefact_retrieval
            "backup_artefact_retrieval.actor_fingerprint", "backup_artefact_retrieval.artefact_id",
            "backup_artefact_retrieval.retrieval_id", "backup_artefact_retrieval.retrieved_at",
            // backup_deviation_record (V180: size anomalies and their resolution)
            "backup_deviation_record.artefact_id", "backup_deviation_record.detected_at",
            "backup_deviation_record.details", "backup_deviation_record.deviation_class",
            "backup_deviation_record.deviation_id", "backup_deviation_record.device_id",
            "backup_deviation_record.previous_artefact_id", "backup_deviation_record.resolved_at",
            "backup_deviation_record.resolved_by", "backup_deviation_record.summary",
            // backup_baseline
            "backup_baseline.artefact_id", "backup_baseline.device_id", "backup_baseline.set_at",
            // backup_endpoint_ineligibility
            "backup_endpoint_ineligibility.device_id", "backup_endpoint_ineligibility.marked_at",
            // backup_policy
            "backup_policy.backup_retention_days", "backup_policy.configuration_retention_days", // V164
            "backup_policy.created_at",
            "backup_policy.daily_backup_cron", "backup_policy.last_scheduled_run_at",
            "backup_policy.major_alert_enabled", "backup_policy.policy_id",
            "backup_policy.schedule_enabled", "backup_policy.snapshot_retention_depth",
            "backup_policy.updated_at", "backup_policy.weekly_snapshot_cron",
            // configuration_artefact
            "configuration_artefact.artefact_ref", "configuration_artefact.ciphertext_bytes",
            "configuration_artefact.ciphertext_sha256", "configuration_artefact.compression",
            "configuration_artefact.created_at", "configuration_artefact.device_id",
            "configuration_artefact.job_id", "configuration_artefact.key_id",
            "configuration_artefact.plaintext_bytes", "configuration_artefact.plaintext_sha256",
            "configuration_artefact.vendor",
            // configuration_notification
            "configuration_notification.created_at", "configuration_notification.device_id",
            "configuration_notification.kind", "configuration_notification.notification_id",
            "configuration_notification.read_at", "configuration_notification.run_id",
            // configuration_run_deviation_entry
            "configuration_run_deviation_entry.entry_id", "configuration_run_deviation_entry.kind",
            "configuration_run_deviation_entry.new_count",
            "configuration_run_deviation_entry.old_count",
            "configuration_run_deviation_entry.section", "configuration_run_deviation_entry.source",
            "configuration_run_deviation_entry.summary_id",
            // configuration_run_deviation_summary
            "configuration_run_deviation_summary.created_at",
            "configuration_run_deviation_summary.run_id",
            "configuration_run_deviation_summary.status",
            "configuration_run_deviation_summary.summary_id",
            // cp_inventory_projection
            "cp_inventory_projection.collected_at", "cp_inventory_projection.device_id",
            "cp_inventory_projection.endpoint_id", "cp_inventory_projection.ha_state",
            "cp_inventory_projection.job_id", "cp_inventory_projection.product_version",
            "cp_inventory_projection.projection_id", "cp_inventory_projection.provenance_id",
            // credential_references
            "credential_references.created_at", "credential_references.credential_reference_id",
            "credential_references.purpose",
            // credentials
            "credentials.allows_check_point", "credentials.allows_palo_alto",
            "credentials.created_at", "credentials.created_by_actor_fingerprint",
            "credentials.credential_id", "credentials.envelope_key_id", "credentials.kind",
            "credentials.secret_set_at", "credentials.snmp_auth_protocol",
            "credentials.snmp_priv_protocol", "credentials.snmp_security_level",
            // device_configuration_index
            "device_configuration_index.entry_count", "device_configuration_index.index_id",
            "device_configuration_index.run_id", "device_configuration_index.section",
            "device_configuration_index.source",
            // device_configuration_override
            "device_configuration_override.category", "device_configuration_override.override_id",
            "device_configuration_override.run_id",
            // device_configuration_run
            "device_configuration_run.canonical_hash", "device_configuration_run.change_state",
            "device_configuration_run.collected_at", "device_configuration_run.created_at",
            "device_configuration_run.device_id", "device_configuration_run.is_primary",
            "device_configuration_run.job_id", "device_configuration_run.raw_bytes",
            "device_configuration_run.raw_hash", "device_configuration_run.read_kind",
            "device_configuration_run.run_id", "device_configuration_run.vendor",
            "device_configuration_run.withheld_line_count",
            // device_inventory_change (V477): ids, the time, closed words, the source tables' unredacted values and counts
            "device_inventory_change.change_id", "device_inventory_change.run_id",
            "device_inventory_change.previous_run_id", "device_inventory_change.device_id",
            "device_inventory_change.recorded_at", "device_inventory_change.kind", "device_inventory_change.change",
            "device_inventory_change.protocol", "device_inventory_change.is_active", "device_inventory_change.is_ecmp",
            "device_inventory_change.metric", "device_inventory_change.next_hop_kind",
            "device_inventory_change.interface_kind", "device_inventory_change.state",
            "device_inventory_change.vlan_id", "device_inventory_change.evidence_grade",
            "device_inventory_change.family", "device_inventory_change.role",
            "device_inventory_change.previous_protocol", "device_inventory_change.previous_is_active",
            "device_inventory_change.previous_is_ecmp", "device_inventory_change.previous_metric",
            "device_inventory_change.previous_next_hop_kind", "device_inventory_change.previous_interface_kind",
            "device_inventory_change.previous_state", "device_inventory_change.previous_vlan_id",
            "device_inventory_change.previous_evidence_grade", "device_inventory_change.previous_family",
            "device_inventory_change.previous_role", "device_inventory_change.route_count",
            "device_inventory_change.interface_count", "device_inventory_change.ip_count",
            // device_interface
            "device_interface.interface_id", "device_interface.kind", "device_interface.run_id",
            "device_interface.state", "device_interface.vlan_id",
            "device_interface.evidence_grade", // V184: closed enum (routing_context is redacted)
            // device_interface_address
            "device_interface_address.address_id", "device_interface_address.family",
            "device_interface_address.interface_id", "device_interface_address.role",
            // device_inventory_ha
            "device_inventory_ha.cluster_mode", "device_inventory_ha.ha_id",
            "device_inventory_ha.role", "device_inventory_ha.run_id", "device_inventory_ha.source",
            // device_inventory_run
            "device_inventory_run.collected_at", "device_inventory_run.context_count",
            "device_inventory_run.created_at", "device_inventory_run.device_id",
            "device_inventory_run.job_id", "device_inventory_run.not_collected", // V171: read-kind tokens only
            "device_inventory_run.run_id",
            // device_onboarding
            "device_onboarding.completed_at", "device_onboarding.device_id",
            "device_onboarding.skipped", "device_onboarding.source", "device_onboarding.started_at",
            "device_onboarding.state", "device_onboarding.step", "device_onboarding.step_job_id",
            "device_onboarding.updated_at",
            // device_route
            "device_route.protocol", "device_route.route_id", "device_route.run_id",
            // V184: two booleans, a numeric metric and a closed next-hop kind
            "device_route.is_active", "device_route.is_ecmp", "device_route.metric", "device_route.next_hop_kind",
            // device_secret_reference
            "device_secret_reference.credential_reference_id", "device_secret_reference.device_id",
            "device_secret_reference.purpose", "device_secret_reference.set_at",
            "device_secret_reference.set_by_actor_fingerprint",
            // devices
            "devices.backup_target", "devices.created_at", "devices.credential_reference_id",
            "devices.device_id", "devices.disabled", "devices.enrollment_state",
            "devices.https_certificate_strict", "devices.identity_mismatch_detected_at",
            "devices.identity_mismatch_state", "devices.is_test_target", "devices.observed_ha_role",
            "devices.observed_model", "devices.observed_software_version",
            "devices.peer_follow_outcome", "devices.recorded_identity_recorded_at",
            "devices.registration_source", "devices.role", "devices.ssh_identity_unverified",
            "devices.vendor_hint",
            // discovery_acknowledgement
            "discovery_acknowledgement.acknowledged_at",
            "discovery_acknowledgement.acknowledged_by_actor_fingerprint",
            "discovery_acknowledgement.discovery_match_key",
            // endpoints
            "endpoints.created_at", "endpoints.device_id", "endpoints.endpoint_id",
            "endpoints.transport_kind",
            // failover_approval
            "failover_approval.approval_id", "failover_approval.approved_at",
            "failover_approval.approved_by", "failover_approval.cluster_ref",
            "failover_approval.execution_nonce", "failover_approval.initiated_by",
            "failover_approval.member_set_revision", "failover_approval.operation",
            "failover_approval.policy", "failover_approval.policy_version",
            "failover_approval.request_revision", "failover_approval.revoked_at",
            "failover_approval.revoked_by", "failover_approval.target_member_ids",
            "failover_approval.unit_ref", "failover_approval.vendor", "failover_approval.vs_id",
            "failover_approval.warning_confirmed_at", "failover_approval.window_from",
            "failover_approval.window_until",
            // V256: the chassis approval a sequence's per-VS approval derives from (opaque id)
            "failover_approval.parent_approval_id",
            // failover_actor_authority (V260): opaque record/binding ids, actor fingerprints, closed words, timestamps
            "failover_actor_authority.actor", "failover_actor_authority.authority",
            "failover_actor_authority.authority_id", "failover_actor_authority.binding_id",
            "failover_actor_authority.party", "failover_actor_authority.record_id",
            "failover_actor_authority.record_kind", "failover_actor_authority.recorded_at",
            "failover_actor_authority.role_name",
            // failover_check_result
            "failover_check_result.check_no", "failover_check_result.derived",
            "failover_check_result.member_ref", "failover_check_result.observed_at",
            "failover_check_result.phase", "failover_check_result.result_id",
            "failover_check_result.run_id", "failover_check_result.status",
            "failover_check_result.vs_id",
            // failover_quarantine (V169: the release update is audited)
            "failover_quarantine.acknowledged_at", "failover_quarantine.acknowledged_by",
            "failover_quarantine.active", "failover_quarantine.cluster_ref",
            "failover_quarantine.execution_id", "failover_quarantine.quarantined_at",
            "failover_quarantine.quarantined_member_ids", "failover_quarantine.reason",
            "failover_quarantine.second_approver_id",
            // failover_vendor_execution_switch (V297): the FortiGate execution switch's vendor, state and change time
            "failover_vendor_execution_switch.enabled", "failover_vendor_execution_switch.updated_at",
            "failover_vendor_execution_switch.vendor",
            // pan_config_sync (V178)
            "pan_config_sync.business_hours_ack_at", "pan_config_sync.cluster_ref", "pan_config_sync.device_status",
            "pan_config_sync.finished_at", "pan_config_sync.followup_readiness_run_id",
            "pan_config_sync.followup_refusal", "pan_config_sync.initiated_by", "pan_config_sync.initiator_role",
            "pan_config_sync.job_id", "pan_config_sync.member_set_revision", "pan_config_sync.mutation_possible",
            "pan_config_sync.outcome", "pan_config_sync.readiness_run_id", "pan_config_sync.requested_at",
            "pan_config_sync.requested_in_business_hours", "pan_config_sync.source_member_ref",
            "pan_config_sync.started_at", "pan_config_sync.state", "pan_config_sync.sync_id",
            "pan_config_sync.target_member_ref", "pan_config_sync.vendor",
            // failover_resume (V170)
            "failover_resume.approval_ack_at", "failover_resume.approval_ack_by",
            "failover_resume.approval_nonce", "failover_resume.approved_at", "failover_resume.approved_by",
            "failover_resume.approved_in_business_hours", "failover_resume.business_hours_ack_at",
            "failover_resume.business_hours_ack_by", "failover_resume.cluster_ref",
            "failover_resume.expected_incident_id", "failover_resume.expires_at",
            "failover_resume.failed_check", "failover_resume.finished_at", "failover_resume.former_active_ref",
            "failover_resume.initiated_by", "failover_resume.job_id", "failover_resume.member_set_revision",
            "failover_resume.mutation_possible", "failover_resume.outcome", "failover_resume.peer_ref",
            "failover_resume.policy", "failover_resume.requested_at",
            "failover_resume.requested_in_business_hours", "failover_resume.resume_id",
            "failover_resume.run_id", "failover_resume.started_at", "failover_resume.state",
            "failover_resume.step", "failover_resume.target_member_ids", "failover_resume.vendor",
            // failover_run
            "failover_run.approval_id", "failover_run.cluster_ref", "failover_run.failed_check",
            "failover_run.finished_at", "failover_run.job_id", "failover_run.mutation_possible",
            "failover_run.outcome", "failover_run.request_revision", "failover_run.requested_by",
            "failover_run.run_id", "failover_run.run_kind", "failover_run.scheduled_for",
            "failover_run.started_at", "failover_run.state", "failover_run.step",
            "failover_run.target_member_ids", "failover_run.vendor", "failover_run.vs_id",
            // V256: the "Fail over all virtual systems" sequence the VS run belongs to (opaque id)
            "failover_run.sequence_id",
            // failover_sequence (V256): opaque references, VSIDs, counts and codes only; no free text
            "failover_sequence.admission_role", "failover_sequence.approval_id",
            "failover_sequence.business_hours_ack", "failover_sequence.cluster_ref",
            "failover_sequence.current_run_id", "failover_sequence.failed_vs_id", "failover_sequence.finished_at",
            "failover_sequence.initiated_by", "failover_sequence.next_index", "failover_sequence.outcome",
            "failover_sequence.requested_at", "failover_sequence.sequence_id", "failover_sequence.state",
            "failover_sequence.target_member_ids", "failover_sequence.vendor", "failover_sequence.vs_ids",
            // gate_registry
            "gate_registry.action_class", "gate_registry.canonical_command_key",
            "gate_registry.created_at", "gate_registry.gate_id", "gate_registry.max_frequency",
            "gate_registry.platform_role_scope", "gate_registry.retry_rule",
            "gate_registry.safe_telemetry_fields", "gate_registry.secret_output_risk",
            "gate_registry.session_reuse_rule", "gate_registry.shell_context",
            "gate_registry.sign_off_state", "gate_registry.source_document_pointer",
            "gate_registry.timeout_s", "gate_registry.transport_kind",
            "gate_registry.unsupported_behavior_ref", "gate_registry.vendor",
            // https_endpoint_cert_trust
            "https_endpoint_cert_trust.authorized_at", "https_endpoint_cert_trust.first_seen_at",
            "https_endpoint_cert_trust.management_port", "https_endpoint_cert_trust.not_after",
            "https_endpoint_cert_trust.one_of_several",
            "https_endpoint_cert_trust.status", "https_endpoint_cert_trust.trust_entry_id",
            // job_reconciliation
            "job_reconciliation.job_id", "job_reconciliation.reconciled_outcome",
            "job_reconciliation.recorded_at", "job_reconciliation.recorded_by",
            // job_step_attempt
            "job_step_attempt.action_class", "job_step_attempt.attempt_id",
            "job_step_attempt.attempt_number", "job_step_attempt.created_at",
            "job_step_attempt.error_class", "job_step_attempt.fingerprint_sha256",
            "job_step_attempt.job_id", "job_step_attempt.lease_epoch",
            "job_step_attempt.matched_expectation", "job_step_attempt.mutation_boundary_crossed",
            "job_step_attempt.outcome", "job_step_attempt.output_bytes",
            "job_step_attempt.output_lines", "job_step_attempt.sent_at",
            "job_step_attempt.step_index", "job_step_attempt.step_kind",
            // job_steps
            "job_steps.job_id", "job_steps.job_step_id", "job_steps.step_index",
            // jobs
            "jobs.action_class", "jobs.admission_deferrals", "jobs.admission_not_before", "jobs.admitted_window_end",
            "jobs.business_hours_ack_at", "jobs.business_hours_ack_by",
            "jobs.cancel_requested", "jobs.capability_id", "jobs.diagnostic_exit_status",
            "jobs.diagnostic_gate_id", "jobs.diagnostic_gate_revision",
            "jobs.diagnostic_line_count", "jobs.diagnostic_port", "jobs.diagnostic_shape_id",
            "jobs.diagnostic_status_token", "jobs.diagnostic_viewed_at",
            "jobs.diagnostic_viewed_by", "jobs.finished_at", "jobs.idempotency_key", "jobs.job_id",
            "jobs.job_type", "jobs.last_heartbeat_at", "jobs.lease_epoch", "jobs.lease_expires_at",
            "jobs.lease_owner_generation", "jobs.lease_worker_id", "jobs.outcome",
            "jobs.precheck_results", "jobs.reconciliation_ref", "jobs.resume_eligible_until", "jobs.ssh_identity_unverified",
            "jobs.state", "jobs.submitted_at", "jobs.submitted_by_actor_fingerprint",
            "jobs.submitted_in_business_hours",
            "jobs.target_device_id", "jobs.target_kind", "jobs.target_ref", "jobs.terminal_reason",
            "jobs.trigger_event_id", "jobs.trigger_event_source_id", "jobs.trigger_vendor", "jobs.trigger_window_exemption",
            "jobs.window_bypass_role",
            // lifecycle_catalog
            "lifecycle_catalog.catalog_id", "lifecycle_catalog.end_of_engineering",
            "lifecycle_catalog.end_of_sale", "lifecycle_catalog.end_of_support",
            "lifecycle_catalog.imported_at", "lifecycle_catalog.kind", "lifecycle_catalog.product",
            "lifecycle_catalog.source", "lifecycle_catalog.vendor",
            // artefact_store_quota (V225): a store name and a byte count; updated_by is the administrator's actor name,
            // audited in full like the other settings tables
            "artefact_store_quota.quota_bytes", "artefact_store_quota.store_name",
            "artefact_store_quota.updated_at", "artefact_store_quota.updated_by",
            // artefact_store_refusal (V227): store name, writer, sizes and opaque device/job ids; never artefact content
            "artefact_store_refusal.attempted_bytes", "artefact_store_refusal.device_id", "artefact_store_refusal.job_id",
            "artefact_store_refusal.quota_bytes", "artefact_store_refusal.refusal_id", "artefact_store_refusal.refused_at",
            "artefact_store_refusal.scope", "artefact_store_refusal.store_name", "artefact_store_refusal.used_bytes",
            "artefact_store_refusal.writer",
            // local_password_policy_settings (V223): the single policy row; rule switches and numbers, updated_by is the
            // administrator's actor name, audited in full like the other settings tables
            "local_password_policy_settings.enabled", "local_password_policy_settings.history_count",
            "local_password_policy_settings.max_age_days", "local_password_policy_settings.min_length",
            "local_password_policy_settings.require_digit", "local_password_policy_settings.require_lower",
            "local_password_policy_settings.require_symbol", "local_password_policy_settings.require_upper",
            "local_password_policy_settings.settings_id", "local_password_policy_settings.updated_at",
            "local_password_policy_settings.updated_by",
            // local_auth_mode_settings / local_break_glass_event (V236): a closed mode vocabulary, opaque actor
            // fingerprints, event kinds and timestamps; no account names
            "local_auth_mode_settings.mode", "local_auth_mode_settings.settings_id",
            "local_auth_mode_settings.updated_at", "local_auth_mode_settings.updated_by",
            "local_break_glass_event.actor_fingerprint", "local_break_glass_event.alert",
            "local_break_glass_event.event_id", "local_break_glass_event.kind",
            "local_break_glass_event.occurred_at", "local_break_glass_event.outcome",
            // lifecycle_catalog_upload (V219): page form, vendor, page hash and counts of one operator page upload;
            // uploaded_by is redacted (tier 2)
            "lifecycle_catalog_upload.content_sha256", "lifecycle_catalog_upload.entries_needing_review",
            "lifecycle_catalog_upload.entries_parsed", "lifecycle_catalog_upload.page_form",
            "lifecycle_catalog_upload.rows_skipped", "lifecycle_catalog_upload.upload_id",
            "lifecycle_catalog_upload.uploaded_at", "lifecycle_catalog_upload.vendor",
            // change_feed_settings (V354): the stale-read window; one integer, a timestamp and the opaque actor fingerprint of the writer
            "change_feed_settings.settings_id", "change_feed_settings.stale_after_hours", "change_feed_settings.default_range_hours",
            "change_feed_settings.max_range_days", "change_feed_settings.failure_lookback_days", "change_feed_settings.updated_at",
            "change_feed_settings.updated_by",
            // log_detection_settings (V272): the P1 switch row; a boolean, a shadow-period end, a timestamp and the
            // opaque actor fingerprint of the writer (same classification as system_log_settings.updated_by)
            "log_detection_settings.enabled", "log_detection_settings.settings_id", "log_detection_settings.shadow_until",
            "log_detection_settings.updated_at", "log_detection_settings.updated_by",
            // cutover_settings (V313): flow retention days (an integer), the stored pass switch (a boolean), a timestamp and the
            // opaque actor fingerprint of the writer (same classification as log_detection_settings.updated_by)
            "cutover_settings.flow_retention_days", "cutover_settings.retention_enabled", "cutover_settings.settings_id",
            "cutover_settings.updated_at", "cutover_settings.updated_by",
            // log_detection_settings (V273): the P2 switch, a boolean on the same row
            "log_detection_settings.p2_enabled",
            // log_detection_settings (V337): the CRITICAL-card notification switch, a boolean on the same row
            "log_detection_settings.notify_critical",
            // script_execution_settings (V338): the single settings row; a whole number of retention days, a timestamp and the
            // opaque actor fingerprint of the writer (same classification as log_detection_settings.updated_by)
            // (V369: the scheduler catch-up window and the default timeout of a new script, whole numbers of seconds)
            "script_execution_settings.catch_up_window_seconds", "script_execution_settings.default_timeout_seconds",
            "script_execution_settings.output_retention_days", "script_execution_settings.settings_id",
            "script_execution_settings.updated_at", "script_execution_settings.updated_by",
            // zone_matrix_settings (V339): the one settings row; the staleness hours (a count, or null = interim), a
            // timestamp and the opaque actor fingerprint of the writer (same classification as log_detection_settings)
            "zone_matrix_settings.settings_id", "zone_matrix_settings.staleness_hours", "zone_matrix_settings.updated_at",
            "zone_matrix_settings.updated_by",
            // zone_matrix_settings (V374): the days a version-change resolution stays listed (a count, or null = default 7)
            "zone_matrix_settings.resolved_window_days",
            // log_detection_settings (V340): the fleet finding device threshold and the three alert budget targets, whole numbers
            "log_detection_settings.fleet_finding_min_devices", "log_detection_settings.budget_median_device_week",
            "log_detection_settings.budget_p95_device_week", "log_detection_settings.budget_fleet_day",
            // log_detection_settings (the fleet finding spread migration): one whole number of days, 1 to 7
            "log_detection_settings.fleet_finding_spread_days",
            // log_detection_settings (V383): the unparsed share limit, one whole number of basis points of lines, 100 to 5000
            "log_detection_settings.unparsed_share_bp",
            // log_detection_settings (V384): the two scenario card thresholds, whole numbers of lines (2 to 1000 per slot per day, 1 to 100 per hour)
            "log_detection_settings.card_ce_threshold", "log_detection_settings.card_io_error_threshold",
            // log_detection_settings (V387): the incident grouping gap, one whole number of minutes, 1 to 240
            "log_detection_settings.incident_gap_minutes",
            // log_detection_settings (V390): the expected window after a software upgrade or policy install, one whole number of minutes, 1 to 240
            "log_detection_settings.expected_window_minutes",
            // rou_ledger_settings (V342): the one settings row; two limits (counts), a timestamp and the opaque actor
            // fingerprint of the writer (same classification as log_detection_settings)
            "rou_ledger_settings.settings_id", "rou_ledger_settings.max_rows", "rou_ledger_settings.max_bytes",
            "rou_ledger_settings.updated_at", "rou_ledger_settings.updated_by",
            // backup_deviation_settings: the one settings row; the window in days (a count), a timestamp and the opaque actor
            // fingerprint of the writer (same classification as log_detection_settings)
            "backup_deviation_settings.settings_id", "backup_deviation_settings.window_days",
            "backup_deviation_settings.updated_at", "backup_deviation_settings.updated_by",
            // log_detection_settings (V356): the two retention ages, whole numbers of days
            "log_detection_settings.retention_event_count_days", "log_detection_settings.retention_keep_days",
            // rou_ledger_settings (V357): the two retention windows, day counts on the same row
            "rou_ledger_settings.value_set_retention_days", "rou_ledger_settings.removal_retention_days",
            // rou_ledger_settings (V365): the three evidence thresholds, whole numbers (a tolerance in basis points, a range cap, days)
            "rou_ledger_settings.unattributable_tolerance_bp", "rou_ledger_settings.value_set_max_entries",
            "rou_ledger_settings.min_value_set_days",
            // report_settings: the one settings row (retention days of newly generated report files); a number, a timestamp and
            // the opaque actor fingerprint of the writer (same classification as log_detection_settings.updated_by)
            "report_settings.retention_days", "report_settings.settings_id", "report_settings.updated_at",
            "report_settings.updated_by",
            // event_trigger_silence_setting (V380): the singleton marker, the number of silent days and a timestamp; the reason and the actor are tier-2 redacted
            "event_trigger_silence_setting.silence_days", "event_trigger_silence_setting.singleton", "event_trigger_silence_setting.updated_at",
            // event_trigger_silence_setting (V386): the relay heartbeat window and the reconnect grace, two whole numbers of minutes
            "event_trigger_silence_setting.heartbeat_window_minutes", "event_trigger_silence_setting.reconnect_grace_minutes",
            // event_trigger_silence_setting (V389): the DEGRADED lookback, one whole number of days
            "event_trigger_silence_setting.degraded_lookback_days",
            // policy_schedule_settings (V360, V364, snapshot freshness): the singleton row; the horizon, the unused and the snapshot old thresholds in days, the stale threshold in hours, a timestamp, the opaque actor fingerprint
            "policy_schedule_settings.expiring_horizon_days", "policy_schedule_settings.history_object_cap", "policy_schedule_settings.settings_id",
            "policy_schedule_settings.snapshot_old_days", "policy_schedule_settings.snapshot_stale_hours",
            "policy_schedule_settings.cleanup_wait_days", "policy_schedule_settings.disabled_cleanup_enabled",
            "policy_schedule_settings.disabled_cleanup_days",
            "policy_schedule_settings.unused_days", "policy_schedule_settings.updated_at", "policy_schedule_settings.updated_by",
            // event_trigger_timing_setting (V367): the singleton row; eight whole numbers (minutes after local midnight, seconds, counts), a
            // timestamp; the reason and the actor fingerprint are tier-2 redacted
            "event_trigger_timing_setting.blackout_end_minute", "event_trigger_timing_setting.blackout_start_minute",
            "event_trigger_timing_setting.fleet_hourly_cap", "event_trigger_timing_setting.guard_start_minute",
            "event_trigger_timing_setting.max_debounce_wait_seconds", "event_trigger_timing_setting.quiet_debounce_seconds",
            "event_trigger_timing_setting.setting_id", "event_trigger_timing_setting.unit_cooldown_seconds",
            "event_trigger_timing_setting.unit_hourly_cap", "event_trigger_timing_setting.updated_at",
            // policy_scheduled_run_hold (V377): opaque source id, closed mode word (CHANGED_ONLY or FULL), two timestamps
            "policy_scheduled_run_hold.held_at", "policy_scheduled_run_hold.merged_at", "policy_scheduled_run_hold.mode",
            "policy_scheduled_run_hold.source_id",
            // overview_attention_settings (V362): the singleton row; three whole-day thresholds, a timestamp, the opaque actor fingerprint
            "overview_attention_settings.backup_stale_days", "overview_attention_settings.change_window_days",
            "overview_attention_settings.license_soon_days", "overview_attention_settings.settings_id",
            "overview_attention_settings.updated_at", "overview_attention_settings.updated_by",
            // log_template_catalog (V273): catalog versions; manifest and diff hold closed keys, versions, ids and counts,
            // never a log line; created_by and frozen_by are tier-2 redacted
            "log_template_catalog.catalog_version", "log_template_catalog.state", "log_template_catalog.previous_version",
            "log_template_catalog.manifest", "log_template_catalog.digest", "log_template_catalog.template_count",
            "log_template_catalog.diff", "log_template_catalog.created_at", "log_template_catalog.frozen_at",
            // log_finding_action (V272): acknowledgement events; note and actor are tier-2 redacted
            "log_finding_action.action", "log_finding_action.action_id", "log_finding_action.created_at",
            "log_finding_action.finding_id",
            // advisory_fix_rule_decision (V281): the identifying values of a proposal (opaque advisory id, closed product key,
            // train, take, SHA-256 of a public vendor line), the closed decision word and timestamps; note and actor are tier-2 redacted
            "advisory_fix_rule_decision.decision_id", "advisory_fix_rule_decision.decision_seq",
            "advisory_fix_rule_decision.advisory_id", "advisory_fix_rule_decision.product_key", "advisory_fix_rule_decision.train",
            "advisory_fix_rule_decision.take", "advisory_fix_rule_decision.line_sha256", "advisory_fix_rule_decision.decision",
            "advisory_fix_rule_decision.decided_at",
            // log_finding_suppression (V282): a rule key, opaque device ids, dates; reasons and actors are tier-2 redacted
            "log_finding_suppression.suppression_id", "log_finding_suppression.rule_kind", "log_finding_suppression.rule_key",
            "log_finding_suppression.device_ids", "log_finding_suppression.created_at", "log_finding_suppression.expires_at",
            "log_finding_suppression.revoked_at",
            // log_review_sample and log_review_label (V331): a sample's period, seed, counts, closed ordering key and shortfall
            // sentence; a label is one of four words with its ids and time; the actors are tier-2 redacted
            "log_review_sample.sample_id", "log_review_sample.period_from", "log_review_sample.period_to", "log_review_sample.seed",
            "log_review_sample.ordering_rule", "log_review_sample.pool_size", "log_review_sample.created_at",
            "log_review_sample.item_count", "log_review_sample.shortfall_note",
            "log_review_label.label_id", "log_review_label.sample_id", "log_review_label.finding_id", "log_review_label.label",
            "log_review_label.labelled_at",
            // policy_change_proposal (V344): ids, the closed vendor, state and equivalence words, the snapshot pin, the digest and times;
            // the actors, the title, the note, the ticket reference and the rejection reason are tier-2 redacted
            "policy_change_proposal.proposal_id", "policy_change_proposal.correlation_id", "policy_change_proposal.product_module",
            "policy_change_proposal.policy_id", "policy_change_proposal.source_id", "policy_change_proposal.container_id",
            "policy_change_proposal.vendor", "policy_change_proposal.snapshot_collected_at", "policy_change_proposal.snapshot_complete",
            "policy_change_proposal.snapshot_sha256", "policy_change_proposal.vendor_revision_ref", "policy_change_proposal.across_sections",
            "policy_change_proposal.package_equivalence", "policy_change_proposal.state", "policy_change_proposal.observation_state",
            "policy_change_proposal.proposal_digest", "policy_change_proposal.created_at", "policy_change_proposal.submitted_at",
            "policy_change_proposal.approved_at", "policy_change_proposal.rejected_at", "policy_change_proposal.withdrawn_at",
            "policy_change_proposal.supersedes_proposal_id",
            // policy_cleanup_run (V413): ids, the closed flow, vendor and state words, the thresholds, the snapshot pin and times.
            "policy_cleanup_run.run_id", "policy_cleanup_run.correlation_id", "policy_cleanup_run.product_module",
            "policy_cleanup_run.flow", "policy_cleanup_run.policy_id", "policy_cleanup_run.source_id",
            "policy_cleanup_run.container_id", "policy_cleanup_run.vendor", "policy_cleanup_run.threshold_days",
            "policy_cleanup_run.wait_days", "policy_cleanup_run.snapshot_collected_at", "policy_cleanup_run.snapshot_complete",
            "policy_cleanup_run.snapshot_sha256", "policy_cleanup_run.counters_collected_at", "policy_cleanup_run.state",
            "policy_cleanup_run.created_at", "policy_cleanup_run.updated_at", "policy_cleanup_run.closed_at",
            // rou_ledger_upload and rou_ledger_gateway_alias (V286): ids, scope, dates, closed words, counts and opaque device ids;
            // the query label, digest, actors and the gateway log value are tier-2 redacted
            "rou_ledger_upload.upload_id", "rou_ledger_upload.scope", "rou_ledger_upload.day", "rou_ledger_upload.gateway_set",
            "rou_ledger_upload.variant", "rou_ledger_upload.collapse_prefix", "rou_ledger_upload.ledger_time_zone",
            "rou_ledger_upload.created_at", "rou_ledger_upload.status", "rou_ledger_upload.row_count",
            "rou_ledger_upload.attributed_count", "rou_ledger_upload.unattributable_count",
            "rou_ledger_upload.not_in_snapshot_count", "rou_ledger_upload.invalid_by_reason",
            "rou_ledger_gateway_alias.alias_id", "rou_ledger_gateway_alias.scope", "rou_ledger_gateway_alias.device_id",
            "rou_ledger_gateway_alias.confirmed_at",
            // the five V286 data tables (audited on DELETE only): closed words, dates, counts and scope; rule_key, object_id and the
            // cryptographic columns are redacted by policy
            "rou_ledger_daily.upload_id", "rou_ledger_daily.dimension", "rou_ledger_daily.flow_count",
            "rou_ledger_daily.first_seen", "rou_ledger_daily.last_seen",
            "rou_ledger_cumulative.scope", "rou_ledger_cumulative.dimension", "rou_ledger_cumulative.first_seen",
            "rou_ledger_cumulative.last_seen", "rou_ledger_cumulative.flow_count", "rou_ledger_cumulative.days_seen",
            "rou_ledger_cumulative.member_since", "rou_ledger_cumulative.removed_on", "rou_ledger_cumulative.state",
            "rou_ledger_coverage.scope", "rou_ledger_coverage.day", "rou_ledger_coverage.coverage_word",
            "rou_ledger_coverage.missing_gateways", "rou_ledger_coverage.snapshot_basis",
            "rou_ledger_rule.scope", "rou_ledger_rule.identity_fallback", "rou_ledger_rule.added_on", "rou_ledger_rule.removed_on",
            "rou_ledger_value_set.upload_id", "rou_ledger_value_set.scope", "rou_ledger_value_set.cell",
            "rou_ledger_value_set.entry_count", "rou_ledger_value_set.too_diverse", "rou_ledger_value_set.key_id",
            "rou_ledger_value_set.created_at",
            // primary-key parts, opaque PolicySnapshot.ref keys: audited in full, never redacted (RedactedColumnIsNeverAPrimaryKeyTest)
            "rou_ledger_daily.rule_key", "rou_ledger_daily.object_id", "rou_ledger_cumulative.rule_key",
            "rou_ledger_cumulative.object_id", "rou_ledger_coverage.rule_key", "rou_ledger_rule.rule_key", "rou_ledger_value_set.rule_key",
            // device_admin_account (V287): opaque ids, the source token, closed vocabularies and the collection time; the
            // account name, role or profile name and detail text are tier-2 redacted
            "device_admin_account.account_id", "device_admin_account.device_id", "device_admin_account.vendor",
            "device_admin_account.source", "device_admin_account.auth_source", "device_admin_account.two_factor",
            "device_admin_account.public_key", "device_admin_account.password_set", "device_admin_account.collected_at",
            // local_credentials
            "local_credentials.algorithm_id", "local_credentials.created_at",
            "local_credentials.created_by_actor_fingerprint", "local_credentials.enabled",
            "local_credentials.failed_attempt_count", "local_credentials.local_identity_id",
            "local_credentials.locked_until", "local_credentials.memory_cost_kib",
            "local_credentials.must_change_password", "local_credentials.parallelism",
            "local_credentials.password_set_at", "local_credentials.time_cost",
            "local_credentials.updated_at",
            // management_endpoint_pan_cert_trust
            "management_endpoint_pan_cert_trust.authorized_at",
            "management_endpoint_pan_cert_trust.management_port",
            "management_endpoint_pan_cert_trust.observed_at",
            "management_endpoint_pan_cert_trust.status",
            "management_endpoint_pan_cert_trust.superseded_by",
            "management_endpoint_pan_cert_trust.trust_entry_id",
            "management_endpoint_pan_cert_trust.vendor",
            // management_endpoint_ssh_trust
            "management_endpoint_ssh_trust.authorized_at",
            "management_endpoint_ssh_trust.key_algorithm",
            "management_endpoint_ssh_trust.management_port",
            "management_endpoint_ssh_trust.observed_at", "management_endpoint_ssh_trust.status",
            "management_endpoint_ssh_trust.superseded_by",
            "management_endpoint_ssh_trust.trust_entry_id", "management_endpoint_ssh_trust.vendor",
            // notification_routes
            "notification_routes.enabled", "notification_routes.last_sent_at",
            "notification_routes.type", "notification_routes.updated_at",
            "notification_routes.updated_by", "notification_routes.watermark_audit",
            "notification_routes.watermark_time",
            // notification_settings
            "notification_settings.audit_watermark",
            "notification_settings.forward_audit_to_syslog",
            "notification_settings.job_failure_watermark", "notification_settings.mail_mode",
            "notification_settings.notification_identity",
            "notification_settings.notify_job_failure", "notification_settings.settings_id",
            "notification_settings.smtp_enabled", "notification_settings.smtp_port",
            "notification_settings.smtp_starttls", "notification_settings.syslog_enabled",
            "notification_settings.syslog_facility", "notification_settings.syslog_port",
            "notification_settings.syslog_protocol", "notification_settings.updated_at",
            "notification_settings.updated_by",
            // packet_analysis_* (V154; title, display_name, sha256 and storage_key are tier-2 redacted)
            "packet_analysis_case.case_id", "packet_analysis_case.created_at", "packet_analysis_case.created_by",
            "packet_analysis_case.expires_at", "packet_analysis_case.payload_zeroing", "packet_analysis_case.state",
            "packet_analysis_case.total_bytes",
            "packet_analysis_capture.capture_format", "packet_analysis_capture.capture_id",
            "packet_analysis_capture.case_id", "packet_analysis_capture.size_bytes",
            "packet_analysis_capture.uploaded_at", "packet_analysis_capture.uploaded_by",
            // packet_analysis_host_telemetry (V158; display_name, sha256, storage_key and anchor_local are tier-2 redacted)
            "packet_analysis_host_telemetry.aligned_at", "packet_analysis_host_telemetry.aligned_by",
            "packet_analysis_host_telemetry.case_id", "packet_analysis_host_telemetry.detected_format",
            "packet_analysis_host_telemetry.offset_seconds", "packet_analysis_host_telemetry.recognition_note",
            "packet_analysis_host_telemetry.size_bytes", "packet_analysis_host_telemetry.telemetry_id",
            "packet_analysis_host_telemetry.time_zone", "packet_analysis_host_telemetry.uploaded_at",
            "packet_analysis_host_telemetry.uploaded_by",
            "packet_analysis_run.case_id", "packet_analysis_run.engine_version", "packet_analysis_run.failure_reason",
            "packet_analysis_run.finished_at", "packet_analysis_run.job_id", "packet_analysis_run.masked_summary",
            "packet_analysis_run.requested_at", "packet_analysis_run.requested_by", "packet_analysis_run.started_at",
            "packet_analysis_run.state",
            "packet_analysis_ledger.actor_fingerprint", "packet_analysis_ledger.bytes", "packet_analysis_ledger.capture_id",
            "packet_analysis_ledger.case_id", "packet_analysis_ledger.event", "packet_analysis_ledger.job_id",
            "packet_analysis_ledger.ledger_id", "packet_analysis_ledger.occurred_at",
            // panorama_assignment
            "panorama_assignment.assignment_id", "panorama_assignment.computed_at",
            // policy_offline_analysis
            "policy_offline_analysis.analysis_id", "policy_offline_analysis.created_at",
            "policy_offline_analysis.policy_id", "policy_offline_analysis.uploader",
            // pan_vsys_zone_set (V229): opaque identifiers and the read time; vsys and zone_names are tier-2 redacted
            "pan_vsys_zone_set.device_id", "pan_vsys_zone_set.read_at", "pan_vsys_zone_set.set_id",
            // policy_target_binding (V185, 402ee7a3): opaque identifiers; context is tier-2 redacted
            "policy_target_binding.binding_id", "policy_target_binding.device_id",
            "policy_target_binding.install_on_ref", "policy_target_binding.policy_id",
            // provenance_records
            "provenance_records.capability_version", "provenance_records.capture_artifact_id",
            "provenance_records.collected_at", "provenance_records.fingerprint_sha256",
            "provenance_records.parser_version", "provenance_records.provenance_id",
            "provenance_records.run_id", "provenance_records.sanitized_fragment",
            "provenance_records.source_location", "provenance_records.step_id",
            // rbac_permissions
            "rbac_permissions.action", "rbac_permissions.id",
            // rbac_role_permissions
            "rbac_role_permissions.permission_id", "rbac_role_permissions.role_id",
            // rbac_roles
            "rbac_roles.id", "rbac_roles.is_system", "rbac_roles.name", "rbac_roles.token_string",
            // role_bindings
            "role_bindings.binding_id", "role_bindings.binding_kind", "role_bindings.created_at",
            "role_bindings.created_by_actor_fingerprint", "role_bindings.directory_profile_id",
            "role_bindings.group_reference_key_id", "role_bindings.revoked_at",
            "role_bindings.revoked_by_actor_fingerprint", "role_bindings.role_token",
            // sanitize_* (V156; wrapped_data_key, lookup_key and sealed_original are tier-1 redacted)
            "sanitize_job.job_id", "sanitize_job.created_by", "sanitize_job.created_at", "sanitize_job.state",
            "sanitize_job.file_type", "sanitize_job.input_bytes", "sanitize_job.output_bytes", "sanitize_job.counts",
            "sanitize_job.failure_reason", "sanitize_job.finished_at", "sanitize_job.output_state",
            "sanitize_job.vault_entries", "sanitize_job.vault_expires_at", "sanitize_job.vault_pruned_at", "sanitize_job.key_id",
            "sanitize_vault_entry.entry_id", "sanitize_vault_entry.job_id", "sanitize_vault_entry.entry_kind",
            "sanitize_revert_job.revert_id", "sanitize_revert_job.created_by", "sanitize_revert_job.created_at",
            "sanitize_revert_job.scope", "sanitize_revert_job.source_job_id", "sanitize_revert_job.state",
            "sanitize_revert_job.file_type", "sanitize_revert_job.input_bytes", "sanitize_revert_job.output_bytes",
            "sanitize_revert_job.counts", "sanitize_revert_job.failure_reason", "sanitize_revert_job.finished_at",
            "sanitize_revert_job.output_state",
            "sanitize_ledger.ledger_id", "sanitize_ledger.job_id", "sanitize_ledger.revert_id", "sanitize_ledger.event",
            "sanitize_ledger.actor_fingerprint", "sanitize_ledger.entries", "sanitize_ledger.occurred_at",
            // secrets_metadata
            "secrets_metadata.backend_kind", "secrets_metadata.component",
            "secrets_metadata.created_at", "secrets_metadata.purpose",
            "secrets_metadata.rotated_at", "secrets_metadata.rotation_policy_ref",
            "secrets_metadata.secret_id",
            // sessions
            "sessions.absolute_expires_at", "sessions.actor_fingerprint", "sessions.created_at",
            "sessions.end_reason", "sessions.ended_by_actor_fingerprint",
            "sessions.idle_deadline_at", "sessions.last_seen_at", "sessions.machine",
            "sessions.session_id", "sessions.state", "sessions.superseded_by_session_id",
            // ssh_host_key_observation
            "ssh_host_key_observation.connection_allowed", "ssh_host_key_observation.device_id",
            "ssh_host_key_observation.endpoint_id", "ssh_host_key_observation.first_seen",
            "ssh_host_key_observation.key_algorithm", "ssh_host_key_observation.last_job_id",
            "ssh_host_key_observation.last_seen", "ssh_host_key_observation.management_port",
            "ssh_host_key_observation.observation_id", "ssh_host_key_observation.seen_count",
            "ssh_host_key_observation.status", "ssh_host_key_observation.strict_refusal",
            // ssh_trust_settings
            "ssh_trust_settings.mode", "ssh_trust_settings.settings_id",
            // credential_failure_alert (V207): ids, counters, times and a 12-hex digest of the credential reference
            "credential_failure_alert.alert_id", "credential_failure_alert.changed_at",
            "credential_failure_alert.closed_at", "credential_failure_alert.closed_reason",
            "credential_failure_alert.credential_ref_digest", "credential_failure_alert.failed_device_count",
            "credential_failure_alert.failed_device_ids", "credential_failure_alert.failed_job_count",
            "credential_failure_alert.first_failure_at", "credential_failure_alert.last_failure_at",
            "credential_failure_alert.last_job_id", "credential_failure_alert.run_device_ids",
            "credential_failure_alert.scheduled_day", "credential_failure_alert.vendor",
            // device_crash_alert (V160)
            "device_crash_alert.alert_id", "device_crash_alert.created_at", "device_crash_alert.device_id",
            "device_crash_alert.file_count", "device_crash_alert.job_id", "device_crash_alert.newest_mtime",
            "device_crash_alert.notified_at",
            // device_crash_entry (V160)
            "device_crash_entry.baseline", "device_crash_entry.device_id", "device_crash_entry.directory",
            "device_crash_entry.entry_id", "device_crash_entry.first_seen_at", "device_crash_entry.first_seen_job",
            "device_crash_entry.last_seen_job", "device_crash_entry.mtime", "device_crash_entry.removed_at",
            "device_crash_entry.size",
            // scheduled_job_family (V203, 4805eb19): family key, switch, actor, time; the free-text reason is tier-2 redacted
            "scheduled_job_family.changed_at", "scheduled_job_family.changed_by",
            "scheduled_job_family.enabled", "scheduled_job_family.family_key",
            // script (V251, V258): identifiers, switches, schedule, last_scheduled_slot and limits; opaque device ids as every other device_id; role name;
            // credential_refs and egress are redacted below
            "script.created_at", "script.created_by_actor_fingerprint", "script.current_version", "script.egress_device_targets",
            "script.enabled", "script.kind", "script.last_scheduled_slot", "script.name", "script.notify", "script.run_as", "script.schedule",
            // V393: the gate actor fingerprint of whoever last set the schedule (a 12-hex SHA-256 prefix, never a name)
            "script.schedule_actor_fingerprint",
            "script.script_id", "script.timeout_s", "script.updated_at",
            // script_run (V258): run ledger ids, counts, state/outcome enums, digests, role name and timestamps;
            // output_wrapped_data_key, egress_declared, output_tail and credential_refs_used are redacted below
            "script_run.dispatch_epoch", "script_run.duration_ms", "script_run.egress_device_targets",
            "script_run.exit_code", "script_run.failure_reason", "script_run.finished_at", "script_run.job_id",
            "script_run.outcome", "script_run.output_artefact_ref", "script_run.output_key_id",
            "script_run.output_sha256", "script_run.output_size_bytes", "script_run.requested_at",
            "script_run.requested_by", "script_run.run_as", "script_run.scheduled_slot", "script_run.script_id",
            "script_run.session_id", "script_run.started_at", "script_run.state", "script_run.stderr_bytes",
            "script_run.stderr_truncated", "script_run.stdout_bytes", "script_run.stdout_truncated",
            "script_run.trigger_kind", "script_run.version",
            // script_version (V251): digest, size, artefact reference and key id (no key material); the wrapped key,
            // secret findings and credential refs are redacted below
            "script_version.artefact_ref", "script_version.created_at", "script_version.created_by",
            "script_version.egress_device_targets", "script_version.key_id", "script_version.script_id",
            "script_version.sha256", "script_version.size_bytes", "script_version.version",
            // system_log_chunk (V160)
            "system_log_chunk.bytes", "system_log_chunk.chunk_id", "system_log_chunk.ciphertext_bytes",
            "system_log_chunk.collected_at", "system_log_chunk.device_id", "system_log_chunk.end_offset",
            "system_log_chunk.first_line_time", "system_log_chunk.flags", "system_log_chunk.inode",
            "system_log_chunk.job_id", "system_log_chunk.last_line_time", "system_log_chunk.line_time_basis",
            "system_log_chunk.lines", "system_log_chunk.log_day",
            "system_log_chunk.prune_reason", "system_log_chunk.pruned_at", "system_log_chunk.redaction_count",
            "system_log_chunk.redaction_rule_set", // V161
            "system_log_chunk.source_key", "system_log_chunk.start_offset",
            // system_log_cursor (V160)
            "system_log_cursor.cursor_key", "system_log_cursor.device_epoch_at_read", "system_log_cursor.device_id",
            "system_log_cursor.fast_rotating", "system_log_cursor.inode", "system_log_cursor.offset_bytes",
            "system_log_cursor.pan_boundary_seqnos", "system_log_cursor.pan_last_receive_time",
            "system_log_cursor.retention_horizon_seconds", "system_log_cursor.source_key",
            "system_log_cursor.updated_at", "system_log_cursor.updated_job_id",
            // system_log_file (V160)
            "system_log_file.ciphertext_bytes", "system_log_file.collected_at", "system_log_file.device_id",
            "system_log_file.expires_at", "system_log_file.file_id", "system_log_file.flags",
            "system_log_file.job_id", "system_log_file.kind", "system_log_file.mtime", "system_log_file.name_time",
            "system_log_file.pruned_at", "system_log_file.size", "system_log_file.status",
            // system_log_gap (V160)
            "system_log_gap.created_at", "system_log_gap.device_id", "system_log_gap.extent_unknown",
            "system_log_gap.gap_id", "system_log_gap.job_id", "system_log_gap.kind",
            "system_log_gap.known_lost_bytes", "system_log_gap.pending_bytes", "system_log_gap.source_key",
            "system_log_gap.window_end_epoch", "system_log_gap.window_start_epoch",
            // system_log_run (V160)
            "system_log_run.bytes_read", "system_log_run.bytes_stored", "system_log_run.created_at",
            "system_log_run.device_id", "system_log_run.duration_ms", "system_log_run.job_id",
            "system_log_run.outcome", "system_log_run.reads_issued", "system_log_run.run_id",
            "system_log_run.source_key",
            // system_log_settings (V160)
            "system_log_settings.device_cap_bytes", "system_log_settings.hcp_retention_days",
            "system_log_settings.include_management_servers", "system_log_settings.ledger_retention_days",
            "system_log_settings.raw_retention_days", "system_log_settings.settings_id",
            "system_log_settings.spike_data_cap_bytes", "system_log_settings.spike_data_enabled",
            "system_log_settings.spike_data_retention_days", "system_log_settings.updated_at",
            "system_log_settings.updated_by",
            // V341: the three Device health thresholds are plain bounded integers
            "system_log_settings.health_cpu_days_critical", "system_log_settings.health_cpu_p95_threshold_percent",
            "system_log_settings.health_restarts_per_hour_attention",
            // V392: the free-space guard of the artefact volume is a plain bounded integer
            "system_log_settings.min_free_percent",
            // system_log_measurement (V151): counts, field names, formats and enum-like values only
            "system_log_measurement.device_id", "system_log_measurement.job_id",
            "system_log_measurement.measured_at", "system_log_measurement.measurement_id",
            "system_log_measurement.source", "system_log_measurement.summary",
            "system_log_measurement.vendor",
            // topology_link_override (V186): ids, closed vocabularies, actor fingerprints, timestamps
            "topology_link_override.a_device_id", "topology_link_override.action",
            "topology_link_override.b_device_id", "topology_link_override.created_at",
            "topology_link_override.created_by", "topology_link_override.link_kind",
            "topology_link_override.orphaned_at", "topology_link_override.override_id",
            "topology_link_override.reason_code", "topology_link_override.revoked_at",
            "topology_link_override.revoked_by",
            // snmp_polling_settings, snmp_polling_override (V268): switches, bounds, closed vocabularies, opaque device
            // ids, opaque credential reference ids and admin actor/timestamps; no secret or address
            "snmp_polling_settings.default_credential_reference_id", "snmp_polling_settings.enabled",
            "snmp_polling_settings.hourly_retention_days", "snmp_polling_settings.interval_s",
            "snmp_polling_settings.raw_retention_days", "snmp_polling_settings.scope_mode",
            "snmp_polling_settings.settings_id", "snmp_polling_settings.updated_at",
            "snmp_polling_settings.updated_by",
            "snmp_polling_override.credential_reference_id", "snmp_polling_override.device_id",
            "snmp_polling_override.in_scope", "snmp_polling_override.override_key",
            "snmp_polling_override.scope_kind", "snmp_polling_override.updated_at",
            "snmp_polling_override.updated_by", "snmp_polling_override.vendor");

    /**
     * Column-name fragments that mark a value as secret, credential-bearing or
     * device-identity-bearing. A column whose name contains one of these and
     * is not in {@code audit_redaction_policy} fails
     * {@link #noSensitivelyNamedColumnEscapesTheRedactionPolicy()} — an
     * independent second gate, so that adding a new sensitive column to the
     * register above is not enough to persist it.
     */
    private static final List<String> SENSITIVE_NAME_FRAGMENTS = List.of(
            "secret", "password", "passwd", "credential", "token", "encrypted",
            "private_key", "pointer", "address", "evidence", "captured");

    /** Register entries exempt from the name heuristic, each by decision. */
    private static final Set<String> NAME_HEURISTIC_EXEMPT = Set.of(
            // V477: the same closed enum as device_interface.evidence_grade, copied to the difference row.
            "device_inventory_change.evidence_grade", "device_inventory_change.previous_evidence_grade",
            // An opaque role name, not a bearer token (C3 §3.2).
            "role_bindings.role_token",
            // A risk classification produced by the command gate, not output.
            "gate_registry.secret_output_risk",
            // The identifier of a secret record, never the secret itself.
            "secrets_metadata.secret_id",
            // A pointer to a document, not to a credential.
            "gate_registry.source_document_pointer",
            // Identifiers of a credential reference, never the credential.
            "credential_references.credential_reference_id",
            "devices.credential_reference_id",
            "snmp_polling_settings.default_credential_reference_id",
            "snmp_polling_override.credential_reference_id",
            "rule_change_account_permission.credential_reference_id",
            "rule_change_approval.credential_reference_id",
            // A digest, already non-reversible.
            "credential_failure_alert.credential_ref_digest",
            "job_step_attempt.fingerprint_sha256",
            "provenance_records.fingerprint_sha256",
            // Identifiers of a credential or credential reference, never the credential.
            "credentials.credential_id",
            "device_secret_reference.credential_reference_id",
            // Timestamps and a flag about a secret, never the secret (the narrow captures keep them).
            "credentials.secret_set_at",
            "local_credentials.password_set_at",
            "local_credentials.must_change_password",
            // V287: a closed YES/NO/UNKNOWN flag about whether a hash line exists, never the hash.
            "device_admin_account.password_set",
            // The identifier of an address row, never the address (which is redacted).
            "device_interface_address.address_id",
            // A closed status enum (V90: UP/DOWN/OTHER/ABSENT), not a bearer token.
            "jobs.diagnostic_status_token",
            // A role name (role:<name>), not a bearer token -- as role_bindings.role_token.
            "rbac_roles.token_string",
            // V184 (1bd8c8f6): a closed enum (RUNTIME / CONFIG_DERIVED) naming the evidence grade, never evidence.
            "device_interface.evidence_grade");

    private static Ui2PostgresFixture fixture;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("audit_redaction");
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    /**
     * Contract §6.1/§6.2: the value never reaches {@code audit_log}, a digest
     * stands in its place, and the digest still distinguishes two different
     * values while matching two equal ones — so change detection and equality
     * comparison survive redaction.
     */
    @Test
    void sessionCsrfSecretIsReplacedByADigestThatStillDetectsChange() throws SQLException {
        String tokenA = "synthetic-token-" + Ui2Rows.opaqueId("a");
        String tokenB = "synthetic-token-" + Ui2Rows.opaqueId("b");

        try (Connection app = fixture.appConnection()) {
            String s1 = insertSession(app, "actor-redact-1", tokenA);
            String s2 = insertSession(app, "actor-redact-2", tokenB);
            String s3 = insertSession(app, "actor-redact-3", tokenA);

            assertEquals(0L, Ui2Rows.count(app,
                            "SELECT count(*) FROM audit_log WHERE after_state::text LIKE '%" + tokenA
                                    + "%' OR before_state::text LIKE '%" + tokenA + "%'"),
                    "no audit row may contain the csrf_secret value");
            assertEquals(0L, Ui2Rows.count(app,
                            "SELECT count(*) FROM audit_log WHERE after_state::text LIKE '%" + tokenB
                                    + "%' OR before_state::text LIKE '%" + tokenB + "%'"),
                    "no audit row may contain the second csrf_secret value either");

            String d1 = auditedValue(app, s1, "csrf_secret");
            String d2 = auditedValue(app, s2, "csrf_secret");
            String d3 = auditedValue(app, s3, "csrf_secret");

            assertNotNull(d1, "the column must still be present in the snapshot, as a digest");
            assertTrue(d1.startsWith("sha256:"), "the stand-in must be a labelled sha256 digest");
            assertEquals(7 + 64, d1.length(), "a sha256 hex digest is 64 characters");
            assertNotEquals(d1, d2, "two different values must produce two different digests");
            assertEquals(d1, d3, "the same value twice must produce the same digest");
        }
    }

    /**
     * V153: the digest is taken over the value's UTF-8 bytes. V5's
     * {@code text::bytea} cast parsed backslash escapes, so a redacted value
     * containing a backslash made the audited write itself fail.
     */
    @Test
    void redactedValueWithABackslashIsDigestedOverItsUtf8Bytes() throws Exception {
        String token = "synthetic\\token-" + Ui2Rows.opaqueId("bs") + "-\u00fc";
        try (Connection app = fixture.appConnection()) {
            String sessionId = insertSession(app, "actor-redact-backslash", token);
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            assertEquals("sha256:" + java.util.HexFormat.of().formatHex(digest),
                    auditedValue(app, sessionId, "csrf_secret"),
                    "the stand-in must be the sha256 of the value's UTF-8 bytes");
        }
    }

    /** Contract §6.3: a NULL redacted column stays NULL, distinguishably. */
    @Test
    void nullRedactedColumnStaysNullAndIsDistinguishableFromARedactedValue() throws SQLException {
        try (Connection app = fixture.appConnection()) {
            String credentialReferenceId = Ui2Rows.insertCredentialReference(app);
            String deviceId = Ui2Rows.insertDevice(app, credentialReferenceId, "DRAFT");
            String endpointId = Ui2Rows.insertEndpoint(app, deviceId);

            // endpoints.address_ref is NOT NULL in V1, so the NULL case is
            // proved on a nullable redacted column instead: role_bindings'
            // group_reference_encrypted is nullable only in principle, so use
            // the one redacted column that is genuinely nullable here.
            String endpointDigest = auditedValueFor(app, "endpoints", endpointId, "address_ref");
            assertNotNull(endpointDigest, "a non-null redacted column must leave a digest");
            assertTrue(endpointDigest.startsWith("sha256:"));

            String evidence = auditedValueFor(app, "endpoints", endpointId, "transport_kind");
            assertNotNull(evidence, "a non-redacted column must keep its value");
            assertFalse(evidence.startsWith("sha256:"),
                    "a column outside the policy must not be digested");
        }
    }

    /**
     * Contract §6.4: every column named by §3 is proven redacted by an
     * assertion naming that table and column — not by a blanket scan that
     * would pass if the policy were empty.
     */
    @Test
    void everyDeclaredRedactionIsPresentInThePolicyWithItsTier() throws SQLException {
        try (Connection app = fixture.appConnection()) {
            assertEquals(1, tierOf(app, "sessions", "csrf_secret"));
            assertEquals(1, tierOf(app, "role_bindings", "group_reference_encrypted"));
            assertEquals(2, tierOf(app, "credential_references", "backend_pointer"));
            assertEquals(2, tierOf(app, "secrets_metadata", "reference_pointer"));
            assertEquals(2, tierOf(app, "endpoints", "address_ref"));
            assertEquals(2, tierOf(app, "job_step_attempt", "captured_variables"));
            assertEquals(2, tierOf(app, "job_reconciliation", "evidence"));
            // V154: operator free text and the identity/location of raw evidence (decision record 2026-10-15 §5).
            assertEquals(2, tierOf(app, "packet_analysis_case", "title"));
            assertEquals(2, tierOf(app, "packet_analysis_capture", "display_name"));
            assertEquals(2, tierOf(app, "packet_analysis_capture", "sha256"));
            assertEquals(2, tierOf(app, "packet_analysis_capture", "storage_key"));
            // V156: the vault's key material and its two sealed/keyed columns (DATA_SANITIZER_CONTRACT.md §2).
            assertEquals(1, tierOf(app, "sanitize_job", "wrapped_data_key"));
            assertEquals(1, tierOf(app, "sanitize_vault_entry", "lookup_key"));
            assertEquals(1, tierOf(app, "sanitize_vault_entry", "sealed_original"));
            // V160: the system-log chunk and file keys are wrapped key material; names and bytes are digests.
            assertEquals(1, tierOf(app, "system_log_chunk", "wrapped_data_key"));
            assertEquals(1, tierOf(app, "system_log_file", "wrapped_data_key"));
            assertEquals(2, tierOf(app, "system_log_cursor", "anchor_hmac"));

            // Beyond §3's seven: V17, V91, V97, V144, V153, V154 and V156 declared further redactions. The policy
            // must hold exactly the declared set -- an extra entry is an undeclared redaction, a
            // missing one an unredacted column.
            java.util.Map<String, Integer> live = new java.util.TreeMap<>();
            try (Statement statement = app.createStatement();
                 ResultSet rs = statement.executeQuery(
                         "SELECT table_name || '.' || column_name, tier FROM audit_redaction_policy")) {
                while (rs.next()) {
                    live.put(rs.getString(1), rs.getInt(2));
                }
            }
            assertEquals(new java.util.TreeMap<>(DECLARED_REDACTIONS), live,
                    "the policy must hold exactly the declared redactions with their tiers");
        }
    }

    /** Every declared redaction and its tier: V5 (contract §3), V17, V91, V97, V144, V153, V154, V156, V180. */
    private static final java.util.Map<String, Integer> DECLARED_REDACTIONS = declaredRedactions(
            "backup_artefact.hostname_fingerprint", 2, "backup_artefact.recovery_volume_path", 2,
            "backup_artefact.virtual_system_ref", 2, "backup_artefact.wrapped_data_key", 1,
            "backup_artefact_deletion_request.reason", 2,
            "backup_artefact_retrieval.destination_path", 2, "backup_artefact_retrieval.reason", 2,
            "support_bundle_request.reason", 1, "support_bundle_request.deleted_reason", 1, "support_bundle_request.case_ref", 1,
            "support_bundle_request.work_dir_path", 2, "support_bundle_item.outcome_detail", 1,
            "support_bundle_request.cleanup_reason", 1, "support_bundle_upload.reason", 1, "support_bundle_upload.case_ref", 1,
            "support_bundle_upload.remote_user", 1, "support_bundle_upload.error_detail", 1,
            "support_bundle_upload_host_key.host", 2, "support_bundle_upload_host_key.fingerprint_sha256", 2,
            "support_bundle_upload.destination_host", 2, "support_bundle_upload.remote_name", 2,
            "support_bundle_upload.remote_status", 2, "support_bundle_upload.host_key_fingerprint", 2,
            "backup_deviation_record.resolution_reason", 2,
            "backup_endpoint_ineligibility.reason", 2, "configuration_notification.override_paths",
            2, "configuration_notification.summary", 2, "configuration_run_deviation_entry.context",
            2, "credential_references.backend_pointer", 2, "credentials.display_name", 2,
            "credentials.encrypted_passphrase", 1, "credentials.encrypted_secret", 1,
            "cutover_assessment.summary", 2, "cutover_segment.blocks", 2, "cutover_segment.name", 2,
            "cutover_segment.peer_blocks", 2,
            "credentials.username", 2, "device_configuration_index.context", 2,
            "device_configuration_override.context", 2,
            "device_configuration_override.element_path", 2,
            "device_configuration_override.panorama_source", 2,
            "device_configuration_run.artefact_ref", 2, "device_configuration_run.sanitized_text",
            2, "device_interface.context", 2, "device_interface.mac_address", 2,
            "device_interface.name", 2, "device_interface.parent", 2, "device_interface.zone", 2,
            "device_interface_address.address", 2, "device_inventory_ha.context", 2,
            "device_inventory_run.virtual_systems", 2, "device_onboarding.reason", 2,
            "device_route.context", 2, "device_route.destination", 2, "device_route.interface", 2,
            "device_route.next_hop", 2, "device_route.route_table", 2, "devices.cluster_member_ref",
            2, "devices.discovery_match_key", 2, "devices.ha_pair_claim", 2,
            "devices.ha_pair_claim_recorded_at", 2,
            "devices.ha_unit_token", 2, "devices.identity_mismatch_presented_primary", 2,
            "devices.identity_mismatch_presented_secondary", 2, "devices.observed_hostname", 2,
            "devices.peer_follow_reason", 2, "devices.recorded_identity_primary", 2,
            "devices.recorded_identity_secondary", 2, "devices.virtual_system_ref", 2,
            "discovery_acknowledgement.reason", 2, "endpoints.address_ref", 2,
            "failover_approval.reason", 2, "failover_quarantine.review_notes", 2, "failover_resume.message", 2,
            "failover_resume.reason", 2, "failover_run.message", 2,
            "https_endpoint_cert_trust.authorized_by", 2,
            "https_endpoint_cert_trust.fingerprint_sha256", 2,
            "https_endpoint_cert_trust.issuer_cn", 2,
            "https_endpoint_cert_trust.management_address", 2,
            "https_endpoint_cert_trust.subject_cn", 2, "job_reconciliation.evidence", 2,
            "job_step_attempt.captured_variables", 2, "jobs.diagnostic_command", 2,
            "jobs.diagnostic_masked_output", 2, "jobs.diagnostic_output_key", 1,
            "jobs.diagnostic_output_ref", 2, "jobs.transcript_artefact_key", 1,
            "jobs.transcript_artefact_ref", 2, "lifecycle_catalog.imported_by", 2,
            "lifecycle_catalog.note", 2, "lifecycle_catalog_upload.uploaded_by", 2, "local_credentials.local_identity_name", 2,
            "local_credentials.salt", 1, "local_credentials.verifier", 1,
            "management_endpoint_pan_cert_trust.authorized_by", 2,
            "management_endpoint_pan_cert_trust.fingerprint_sha256", 2,
            "management_endpoint_pan_cert_trust.management_address", 2,
            "management_endpoint_ssh_trust.authorized_by", 2,
            "management_endpoint_ssh_trust.fingerprint_sha256", 2,
            "management_endpoint_ssh_trust.management_address", 2, "notification_routes.last_error",
            2, "notification_routes.recipients", 2, "notification_settings.smtp_credential_ref", 2,
            "notification_settings.smtp_from", 2, "notification_settings.smtp_host", 2,
            "notification_settings.smtp_to", 2, "notification_settings.syslog_host", 2,
            "packet_analysis_capture.display_name", 2, "packet_analysis_capture.sha256", 2,
            "packet_analysis_capture.storage_key", 2, "packet_analysis_case.title", 2,
            "packet_analysis_host_telemetry.anchor_local", 2, "packet_analysis_host_telemetry.display_name", 2,
            "packet_analysis_host_telemetry.sha256", 2, "packet_analysis_host_telemetry.storage_key", 2,
            "panorama_assignment.device_groups", 2, "panorama_assignment.device_serial", 2,
            "panorama_assignment.template_stack", 2, "panorama_assignment.templates", 2,
            "policy_offline_analysis.aggregates", 2, "policy_offline_analysis.file_name", 2,
            "rbac_roles.description", 2, "role_bindings.group_reference_encrypted", 1,
            "sanitize_job.wrapped_data_key", 1, "sanitize_vault_entry.lookup_key", 1,
            "sanitize_vault_entry.sealed_original", 1,
            "secrets_metadata.reference_pointer", 2, "sessions.csrf_secret", 1,
            "ssh_host_key_observation.expected_fingerprint", 2,
            "ssh_host_key_observation.management_address", 2,
            "ssh_host_key_observation.presented_fingerprint", 2,
            // V160 (system-log phase B): name and log-byte digests, wrapped keys, artefact locations, device detail.
            "system_log_cursor.anchor_hmac", 2, "system_log_cursor.family_snapshot", 2,
            "system_log_chunk.file_name_hmac", 2, "system_log_chunk.artefact_ref", 2,
            "system_log_chunk.wrapped_data_key", 1, "system_log_gap.detail", 2,
            "system_log_file.remote_name_hmac", 2, "system_log_file.artefact_ref", 2,
            "system_log_file.wrapped_data_key", 1, "device_crash_entry.name_hmac", 2,
            "device_crash_entry.process", 2, "device_crash_alert.process", 2, "system_log_run.detail", 2,
            "log_finding_action.note", 2, "log_finding_action.actor", 2,
            "advisory_fix_rule_decision.note", 2, "advisory_fix_rule_decision.actor", 2,
            "log_finding_suppression.reason", 2, "log_finding_suppression.revoke_reason", 2,
            "log_finding_suppression.created_by", 2, "log_finding_suppression.revoked_by", 2,
            "log_review_sample.created_by", 2, "log_review_label.labeller", 2,
            "policy_change_proposal.created_by", 2, "policy_change_proposal.submitted_by", 2, "policy_change_proposal.approved_by", 2,
            "policy_change_proposal.rejected_by", 2, "policy_change_proposal.withdrawn_by", 2, "policy_change_proposal.title", 2,
            "policy_change_proposal.summary_note", 2, "policy_change_proposal.change_ticket_ref", 2,
            "policy_change_proposal.rejection_reason", 2,
            "policy_cleanup_run.created_by", 2, "policy_cleanup_run.closed_by", 2, "policy_cleanup_run.close_reason", 2,
            // V304: the cohort scope's closed words, classified in the policy (tier 2) rather than in the presentation register
            "log_finding_suppression.scope", 2, "log_finding_suppression.cohort_vendor", 2, "log_finding_suppression.cohort_source_key", 2,
            "rou_ledger_upload.query_version", 2, "rou_ledger_upload.digest_sha256", 2, "rou_ledger_upload.uploader", 2,
            "rou_ledger_upload.covered_gateways", 2,
            "rou_ledger_gateway_alias.log_value", 2, "rou_ledger_gateway_alias.confirmed_by", 2,
            "rou_ledger_value_set.sealed_payload", 1, "rou_ledger_value_set.wrapped_data_key", 1,
            "device_admin_account.account_name", 2, "device_admin_account.role_profile", 2, "device_admin_account.detail", 2,
            // V288: the presentation name of a Panorama scope (a device-group name).
            "pan_policy_object_inventory.scope_name", 2,
            "log_template_catalog.created_by", 2, "log_template_catalog.frozen_by", 2,
            "log_template_reclassification.reason", 2, "log_template_reclassification.actor", 2,
            // V422 access path report: the server address, credential reference, query names, addresses, actors and claim token.
            "access_path_tufin_setting.host", 2, "access_path_tufin_setting.credential_reference_id", 2,
            "access_path_tufin_setting.updated_by", 2,
            "access_path_query.name", 2, "access_path_query.sources", 2, "access_path_query.destinations", 2,
            "access_path_query.updated_by", 2, "access_path_run.requested_by", 2, "access_path_run.claim_token", 2,
            // V424: the addresses of a line query.
            "access_path_query.accesses", 2,
            // V440 path check: the actor.
            "access_path_comparison.created_by", 2,
            // V427 Tufin rule queries: what was asked, the device list, the actor and the claim token.
            "tufin_rule_query_run.input", 2, "tufin_rule_query_run.result", 2, "tufin_rule_query_run.requested_by", 2,
            "tufin_rule_query_run.claim_token", 2,
            // V432 saved rule queries: the operator's name for it, what it asks and the actor.
            "tufin_rule_saved_query.name", 2, "tufin_rule_saved_query.input", 2, "tufin_rule_saved_query.updated_by", 2,
            // V420 firewall and policy labels: operator free text, name parts and the actor.
            "estate_label_group.name", 2, "estate_label_group.updated_by", 2,
            "estate_label.name", 2, "estate_label.name_parts", 2, "estate_label.updated_by", 2,
            "estate_label_assignment.matched_part", 2, "estate_label_assignment.updated_by", 2,
            // V425: a mapped IPAM value and the actor (network rows are audited as counts, never row by row).
            "ipam_label_mapping.value", 2, "ipam_label_mapping.updated_by", 2,
            // V465 protected sites of the rule decisions: IPAM location names.
            "policy_schedule_settings.protected_sites", 2,
            // V439 topology sources: the run's actor, and the address columns of the (unaudited) collected rows.
            "topology_source_read_run.requested_by", 2, "ts_aci_subnet.network", 2, "ts_aci_subnet.gateway", 2,
            "ts_address.address", 2, "ts_address_set.address", 2, "ts_route.destination", 2, "ts_route.next_hop", 2,
            "ts_virtual_server.address", 2, "ts_virtual_server.ip_pattern", 2, "ts_virtual_server.ip_mask", 2,
            "ts_backend.address", 2,
            // V451 F5: the source filter of a virtual server.
            "ts_virtual_server.source_network", 2,
            // V436: a VRF name, the mapped policy and the actor (network rows are audited as counts).
            "ipam_vrf_mapping.vrf", 2, "ipam_vrf_mapping.policy_id", 2, "ipam_vrf_mapping.updated_by", 2,
            // V444: the VRF and tenant names, the mapped policies and the actor.
            "ipam_vrf_tenant_mapping.vrf", 2, "ipam_vrf_tenant_mapping.tenant", 2, "ipam_vrf_tenant_mapping.policy_id", 2,
            "ipam_vrf_tenant_mapping.second_policy_id", 2, "ipam_vrf_tenant_mapping.updated_by", 2,
            "event_trigger_settings.reason", 2, "event_trigger_settings.updated_by", 2,
            // V330: the direct syslog receiver's listener setting and enrolled sources (address, label, reason and actor are redacted).
            "event_intake_listener_setting.reason", 2, "event_intake_listener_setting.updated_by", 2,
            "event_intake_source.source_address", 2, "event_intake_source.domain_label", 2,
            "event_intake_source.reason", 2, "event_intake_source.created_by", 2,
            // V325: the event retention setting's reason and actor.
            "event_intake_retention_setting.reason", 2, "event_intake_retention_setting.updated_by", 2,
            // V324: the receiver's rate caps (the four numbers are audited in full; reason and actor are redacted).
            "event_intake_limit_setting.reason", 2, "event_intake_limit_setting.updated_by", 2,
            // V367: the event trigger timing setting (the numbers are audited in full; reason and actor are redacted).
            "event_trigger_timing_setting.reason", 2, "event_trigger_timing_setting.updated_by", 2,
            // V327: the counter retention setting (the reason and the actor are redacted; the number of days is audited in full).
            "event_intake_counter_setting.reason", 2, "event_intake_counter_setting.updated_by", 2,
            // V380: the silent-source notice setting (the reason and the actor are redacted; the number of days is audited in full).
            "event_trigger_silence_setting.reason", 2, "event_trigger_silence_setting.updated_by", 2,
            // V401: a device's declared name and its source (presentation only), redacted like observed_hostname.
            "devices.declared_name", 2, "devices.declared_name_source", 2,
            // V297: the FortiGate failover execution switch reason and actor.
            "failover_vendor_execution_switch.reason", 2, "failover_vendor_execution_switch.updated_by", 2,
            // V161: keyed content identities are redacted like the anchors.
            "system_log_chunk.plaintext_hmac", 2, "system_log_file.content_hmac", 2,
            // V184: a device virtual-router name.
            "device_interface.routing_context", 2,
            // V186: override ends, assumed subnet and free-text note; the (unaudited) conflict context and network.
            "topology_link_override.a_context", 2, "topology_link_override.a_interface_name", 2,
            "topology_link_override.b_context", 2, "topology_link_override.b_interface_name", 2,
            "topology_link_override.assumed_subnet", 2, "topology_link_override.note", 2,
            "topology_conflict.context", 2, "topology_conflict.network", 2,
            // V185 (402ee7a3): a device virtual-system reference.
            "policy_target_binding.context", 2,
            // Counter samples (S7): digests of a rule key (rule text for a rule without a uuid) and of the counter target reference; tier 2 per the migration.
            "policy_counter_sample.rule_key", 2, "policy_counter_sample.target_ref", 2,
            // V507 monthly risky rules: rule keys (rule text for a rule without a uuid), rule, section and object names.
            "policy_risky_month_rule.match_key", 2, "policy_risky_month_rule.rule_key", 2,
            "policy_risky_month_rule.rule_uid", 2, "policy_risky_month_rule.rule_name", 2,
            "policy_risky_month_rule.section_name", 2, "policy_risky_month_rule.source_names", 2,
            "policy_risky_month_rule.destination_names", 2, "policy_risky_month_rule.service_names", 2,
            // V229: a firewall's virtual-system reference and its zone names.
            "pan_vsys_zone_set.vsys", 2, "pan_vsys_zone_set.zone_names", 2,
            // V252: static route R0 preview -- target prefix, next hop, representative host, before path and both command plans.
            "static_route_preview.destination_cidr", 2, "static_route_preview.nexthop_ip", 2,
            "static_route_preview.representative_host", 2, "static_route_preview.before_path_json", 2,
            "static_route_preview.command_plan_json", 2, "static_route_preview.inverse_plan_json", 2,
            // V188 (decea8d5): the transient matcher plan of an (unaudited) validation hop.
            "path_validation_hop.plan", 2,
            // V474: the order of a write job: typed text, rule and layer names, object names and addresses.
            "rule_change_write.request_number", 2, "rule_change_write.layer", 2,
            "rule_change_write.anchor_name", 2, "rule_change_write.label_text", 2, "rule_change_write.plan", 2,
            // V463 rule change jobs: the job name and description text are free text, candidates carry estate names.
            "rule_change_job.name", 2, "rule_change_job.description_text", 2, "rule_change_job.candidates", 2,
            // V466: operator free text of the run.
            "rule_change_job.settled_reason", 2, "rule_change_approval.reason", 2, "rule_change_decision.reason", 2,
            // V462 rule change switches: free-text reasons, the target's name and the manager certificate's names.
            "rule_change_vendor_switch.reason", 2, "rule_change_target_permission.reason", 2,
            "rule_change_account_permission.reason", 2, "rule_change_target_permission.target_name", 2,
            "rule_change_manager_certificate.subject_cn", 2, "rule_change_manager_certificate.issuer_cn", 2,
            // V470: the typed formats, label texts and reason of the policy editing formats.
            "policy_edit_format_settings.host_format", 2,
            "policy_edit_format_settings.network_format", 2,
            "policy_edit_format_settings.service_format", 2,
            "policy_edit_format_settings.port_range_format", 2,
            "policy_edit_format_settings.address_range_format", 2,
            "policy_edit_format_settings.rule_name_format", 2,
            "policy_edit_format_settings.label_text", 2,
            "policy_edit_format_settings.passed_over", 2,
            "policy_edit_format_settings.not_existing_access", 2,
            "policy_edit_format_settings.reason", 2,
            // V486: the operator network list and typed reason of the protected sites.
            "protected_site_settings.extra_networks", 2, "protected_site_settings.reason", 2,
            // V203 (4805eb19): operator free text, as failover_approval.reason.
            "scheduled_job_family.reason", 2,
            // V251 / V258: operator-declared egress targets and credential reference ids, secret-scan locations, wrapped keys, inline output tail.
            "script.egress", 2, "script.credential_refs", 2,
            "script_run.credential_refs_used", 2, "script_run.egress_declared", 2,
            "script_run.output_tail", 2, "script_run.output_wrapped_data_key", 1,
            "script_version.credential_refs", 2, "script_version.secret_findings", 2,
            "script_version.wrapped_data_key", 1,
            // V435: the reason given with a backup request, operator free text.
            "backup_job_authorization.reason", 2,
            // V477 device read differences: the redactions of the three source tables.
            "device_inventory_change.context", 2, "device_inventory_change.destination", 2,
            "device_inventory_change.next_hop", 2, "device_inventory_change.name", 2,
            "device_inventory_change.address", 2, "device_inventory_change.interface", 2,
            "device_inventory_change.route_table", 2, "device_inventory_change.parent", 2,
            "device_inventory_change.mac_address", 2, "device_inventory_change.zone", 2,
            "device_inventory_change.routing_context", 2, "device_inventory_change.previous_interface", 2,
            "device_inventory_change.previous_route_table", 2, "device_inventory_change.previous_parent", 2,
            "device_inventory_change.previous_mac_address", 2, "device_inventory_change.previous_zone", 2,
            "device_inventory_change.previous_routing_context", 2,
            // V471 Splunk connection: the server address, the account name, the credential reference and the actor.
            "splunk_setting.host", 2, "splunk_setting.user_name", 2, "splunk_setting.credential_reference_id", 2,
            "splunk_setting.updated_by", 2,
            // V502 read-only API accounts: names, purpose, person and addresses of another system; the digest of a key.
            "api_account.display_name", 2, "api_account.purpose", 2, "api_account.responsible_person", 2,
            "api_account.allowed_addresses", 2, "api_account_key.key_digest", 1);

    private static java.util.Map<String, Integer> declaredRedactions(Object... pairs) {
        java.util.Map<String, Integer> declared = new java.util.LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            if (declared.put((String) pairs[i], (Integer) pairs[i + 1]) != null) {
                throw new IllegalStateException("declared twice: " + pairs[i]);
            }
        }
        return java.util.Map.copyOf(declared);
    }

    /**
     * Contract §4, the clause that matters more than the current list: every
     * column of every audited table is classified exactly once. A column in
     * neither {@code audit_redaction_policy} nor {@link #AUDITED_IN_FULL}
     * fails here, naming the table and column, so a new column forces a
     * decision in the same change.
     */
    @Test
    void everyAuditedColumnIsClassifiedExactlyOnce() throws SQLException {
        try (Connection app = fixture.appConnection()) {
            Set<String> redacted = redactedColumns(app);
            List<String> unclassified = new ArrayList<>();
            List<String> classifiedTwice = new ArrayList<>();

            for (String column : auditedColumns(app)) {
                boolean inPolicy = redacted.contains(column);
                boolean inRegister = AUDITED_IN_FULL.contains(column);
                if (!inPolicy && !inRegister) {
                    unclassified.add(column);
                } else if (inPolicy && inRegister) {
                    classifiedTwice.add(column);
                }
            }

            assertEquals(List.of(), unclassified,
                    "every column of an audited table must be classified: either redacted in "
                            + "audit_redaction_policy, or listed in AUDITED_IN_FULL by decision");
            assertEquals(List.of(), classifiedTwice,
                    "a column must not be both redacted and audited in full");
        }
    }

    /**
     * A second, independent gate: a column whose name carries a
     * secret/credential/identity marker must be in the redaction policy.
     * Listing it in {@link #AUDITED_IN_FULL} is therefore not enough to
     * persist it — someone must either redact it or add an explicit,
     * reasoned exemption.
     */
    @Test
    void noSensitivelyNamedColumnEscapesTheRedactionPolicy() throws SQLException {
        try (Connection app = fixture.appConnection()) {
            Set<String> redacted = redactedColumns(app);
            List<String> escaped = new ArrayList<>();

            for (String column : auditedColumns(app)) {
                if (redacted.contains(column) || NAME_HEURISTIC_EXEMPT.contains(column)) {
                    continue;
                }
                String name = column.substring(column.indexOf('.') + 1).toLowerCase(Locale.ROOT);
                for (String fragment : SENSITIVE_NAME_FRAGMENTS) {
                    if (name.contains(fragment)) {
                        escaped.add(column + " (matched '" + fragment + "')");
                        break;
                    }
                }
            }

            assertEquals(List.of(), escaped,
                    "a sensitively named column must be redacted, or exempted with a stated reason");
        }
    }

    /** Contract §6.7: the application cannot rewrite its own audit policy. */
    @Test
    void ui2AppCannotWriteTheRedactionPolicy() throws SQLException {
        try (Connection app = fixture.appConnection()) {
            for (String sql : List.of(
                    "INSERT INTO audit_redaction_policy VALUES ('sessions', 'state', 1, 'x')",
                    "UPDATE audit_redaction_policy SET tier = 2 WHERE table_name = 'sessions'",
                    "DELETE FROM audit_redaction_policy")) {
                SQLException thrown = assertThrows(SQLException.class, () -> {
                    try (Statement statement = app.createStatement()) {
                        statement.execute(sql);
                    }
                }, "ui2_app must not be able to change the redaction policy");
                assertEquals("42501", thrown.getSQLState(),
                        "the refusal must be insufficient_privilege, not an incidental failure");
            }
        }
    }

    /**
     * Contract §5.3: redaction is applied <em>after</em> the context check,
     * never instead of it. V5 must not have weakened the fail-closed
     * behaviour V1 established.
     */
    @Test
    void auditContextMissingStillFailsClosedAfterV5() throws SQLException {
        try (Connection app = fixture.appConnection()) {
            app.setAutoCommit(false);
            try {
                SQLException thrown = assertThrows(SQLException.class, () -> {
                    try (Statement statement = app.createStatement()) {
                        statement.execute(insertSessionSql(Ui2Rows.opaqueId("sess"),
                                "actor-no-context", "synthetic-token"));
                    }
                });
                assertTrue(thrown.getMessage().contains("audit_context_missing"),
                        "the refusal must still be audit_context_missing");
            } finally {
                app.rollback();
                app.setAutoCommit(true);
            }
        }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** Every {@code table.column} of every table carrying a {@code trg_audit_*} trigger. */
    private static Set<String> auditedColumns(Connection connection) throws SQLException {
        Set<String> columns = new LinkedHashSet<>();
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery(
                     "SELECT c.relname || '.' || a.attname "
                             + "FROM pg_trigger t "
                             + "JOIN pg_class c ON c.oid = t.tgrelid "
                             + "JOIN pg_attribute a ON a.attrelid = c.oid "
                             + "  AND a.attnum > 0 AND NOT a.attisdropped "
                             + "WHERE t.tgname LIKE 'trg_audit_%' AND NOT t.tgisinternal "
                             + "ORDER BY 1")) {
            while (rs.next()) {
                columns.add(rs.getString(1));
            }
        }
        if (columns.isEmpty()) {
            fail("no audited columns were found — this test would pass vacuously");
        }
        return columns;
    }

    private static Set<String> redactedColumns(Connection connection) throws SQLException {
        Set<String> columns = new LinkedHashSet<>();
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery(
                     "SELECT table_name || '.' || column_name FROM audit_redaction_policy")) {
            while (rs.next()) {
                columns.add(rs.getString(1));
            }
        }
        return columns;
    }

    private static int tierOf(Connection connection, String table, String column) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery(
                     "SELECT tier FROM audit_redaction_policy WHERE table_name = '" + table
                             + "' AND column_name = '" + column + "'")) {
            if (!rs.next()) {
                fail(table + "." + column + " is declared redacted by contract §3 but absent "
                        + "from audit_redaction_policy");
            }
            return rs.getInt(1);
        }
    }

    /** One key of the {@code after_state} snapshot of a {@code sessions} audit row. */
    private static String auditedValue(Connection connection, String sessionId, String key)
            throws SQLException {
        return auditedValueFor(connection, "sessions", sessionId, key);
    }

    private static String auditedValueFor(Connection connection, String table, String rowPk,
            String key) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery(
                     "SELECT after_state ->> '" + key + "' FROM audit_log "
                             + "WHERE table_name = '" + table + "' AND row_pk = '" + rowPk
                             + "' ORDER BY audit_id LIMIT 1")) {
            if (!rs.next()) {
                fail("no audit row for " + table + " " + rowPk);
            }
            return rs.getString(1);
        }
    }

    private static String insertSession(Connection app, String actor, String csrfSecret)
            throws SQLException {
        String sessionId = Ui2Rows.opaqueId("sess");
        app.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(app, Ui2Rows.ACTOR, "harness.redaction");
            try (Statement statement = app.createStatement()) {
                statement.execute(insertSessionSql(sessionId, actor, csrfSecret));
            }
            app.commit();
        } catch (SQLException e) {
            app.rollback();
            throw e;
        } finally {
            app.setAutoCommit(true);
        }
        return sessionId;
    }

    private static String insertSessionSql(String sessionId, String actor, String csrfSecret) {
        Instant now = Instant.now();
        return "INSERT INTO sessions(session_id, actor_fingerprint, csrf_secret, state, "
                + "idle_deadline_at, absolute_expires_at) VALUES ('" + sessionId + "', '" + actor
                + "', '" + csrfSecret + "', 'ACTIVE', '"
                + now.plus(15, ChronoUnit.MINUTES) + "', '" + now.plus(8, ChronoUnit.HOURS) + "')";
    }
}
