package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.policy.JooqEstateNameRepository;

/**
 * aiview free-text masking keeps a person's login name out of reasons, messages and check texts when Overwatch stored
 * that person as a principal ({@code JooqEstateNameRepository.FLAT}, PO 2026-11-30). This test keeps that behaviour
 * true as the schema grows: every TEXT column of the live schema that looks like a principal (a name ending in
 * {@code _by}, {@code uploader}, {@code remote_user}, {@code owner}, {@code requester_id} and the like) is either read
 * by the repository or listed in {@link #EXCLUDED_WITH_REASON} with the reason its writer does not store a typed
 * login name. A new principal-shaped column fails here until someone decides which it is. Needs the PostgreSQL 16
 * fixture (UI2_TEST_JDBC_URL or Testcontainers), as every test of this package.
 */
class EstatePrincipalColumnSchemaTest {

    private static final String FINGERPRINT = "gate actor fingerprint: the writer stores the actor of "
            + "GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, a 12-hex SHA-256 prefix of the principal, never the name";
    private static final String NO_WRITER = "no live writer: only the repository stores it, no controller calls it yet";
    private static final String TRUST_ENTRY = "a trust entry id, not a person";
    private static final String INSTANCE = "a runtime or worker instance name, not a person";
    private static final String SAME_AS_READ = "a CHECK constraint or the writer makes it the same principal as a column already read";
    private static final String SYSTEM_ROLE = "the database role that ran the migration, not an Overwatch principal";
    private static final String DESTINATION = "the vendor-side account typed for the transfer destination (V240), not an Overwatch principal";

    /** Every principal-shaped live column the repository does not read, with the reason. */
    private static final Map<String, String> EXCLUDED_WITH_REASON = new TreeMap<>();
    static {
        for (String column : new String[] {
                "artefact_store_quota.updated_by", "backup_deviation_record.resolved_by", "backup_deviation_settings.updated_by", "change_feed_settings.updated_by", "cutover_segment.created_by",
                "cutover_segment.updated_by", "cutover_settings.updated_by", "event_intake_counter_setting.updated_by", "event_trigger_silence_setting.updated_by", "event_intake_limit_setting.updated_by", "event_intake_listener_setting.updated_by", "event_intake_retention_setting.updated_by", "event_intake_source.created_by", "event_trigger_settings.updated_by", "event_trigger_timing_setting.updated_by", "failover_vendor_execution_switch.updated_by", "https_endpoint_cert_trust.authorized_by", "job_reconciliation.recorded_by",
                "jobs.diagnostic_viewed_by", "ha_pair_identity.recorded_by", "ldap_settings.updated_by",
                "lifecycle_catalog.imported_by", "lifecycle_catalog_upload.uploaded_by", "local_auth_mode_settings.updated_by",
                "local_password_policy_settings.updated_by", "log_detection_settings.updated_by", "log_finding.review_by",
                "log_finding_suppression.created_by", "log_finding_suppression.revoked_by", "log_review_sample.created_by", "log_template_catalog.created_by",
                "policy_change_proposal.approved_by", "policy_change_proposal.created_by", "policy_change_proposal.rejected_by",
                "policy_change_proposal.submitted_by", "policy_change_proposal.withdrawn_by",
                "policy_cleanup_run.closed_by", "policy_cleanup_run.created_by",
                "log_template_catalog.frozen_by", "management_endpoint_pan_cert_trust.authorized_by",
                "management_endpoint_ssh_trust.authorized_by", "notification_routes.updated_by", "notification_settings.updated_by",
                "packet_analysis_capture.uploaded_by", "policy_schedule_settings.updated_by", "overview_attention_settings.updated_by", "packet_analysis_case.created_by", "packet_analysis_host_telemetry.aligned_by",
                "packet_analysis_host_telemetry.uploaded_by", "packet_analysis_run.requested_by", "path_validation.submitted_by",
                "policy_offline_analysis.uploader", "report_run.requested_by", "report_settings.updated_by", "saml_settings.updated_by", "sanitize_job.created_by",
                "sanitize_revert_job.created_by", "scheduled_job_family.changed_by", "script_execution_settings.updated_by", "script_run.requested_by",
                "script_version.created_by", "snmp_polling_override.updated_by", "snmp_polling_settings.updated_by",
                "static_route_preview.requested_by", "support_bundle_request.cleanup_requested_by",
                "support_bundle_request.deleted_by", "support_bundle_request.downloaded_by", "support_bundle_request.requested_by",
                "rou_ledger_settings.updated_by", "support_bundle_upload.requested_by", "system_log_settings.updated_by", "topology_link_override.created_by",
                "topology_link_override.revoked_by", "topology_snapshot.built_by", "zone_matrix_reference_confirmation.confirmed_by",
                "estate_label.updated_by", "estate_label_assignment.updated_by", "estate_label_group.updated_by",
                "access_path_tufin_setting.updated_by", "access_path_query.updated_by", "access_path_run.requested_by",
                "rule_change_job.created_by", "rule_change_job.updated_by",
                "rule_change_job.cancelled_by", "rule_change_export.exported_by",
                "rule_change_job.settled_by", "rule_change_approval.approved_by", "rule_change_decision.decided_by",
                "rule_change_copy_read.read_by",
                "rule_change_write.created_by", "rule_change_daily_limit.changed_by",
                "access_path_comparison.created_by", "tufin_rule_query_run.requested_by", "tufin_rule_saved_query.updated_by", "generic_device_check_request.requested_by", "topology_source_read_run.requested_by",
                "rule_change_vendor_switch.changed_by", "rule_change_target_permission.changed_by",
                "rule_change_account_permission.changed_by", "rule_change_manager_certificate.authorized_by",
                "policy_edit_format_settings.changed_by", "splunk_setting.updated_by",
                "protected_site_settings.changed_by",
                "api_access_setting.changed_by", "api_account.created_by", "api_account.changed_by",
                "api_account_key.created_by", "api_account_key.revoked_by",
                "ipam_network.zone_set_by", "ipam_network.role_set_by", "ipam_network.environment_set_by",
                "ipam_label_mapping.updated_by", "ipam_network_label.updated_by", "ipam_vrf_mapping.updated_by", "ipam_vrf_tenant_mapping.updated_by",
                "zone_matrix_settings.updated_by", "zone_matrix_version.created_by", "zone_matrix_version.published_by", "zone_matrix_version.updated_by"}) {
            EXCLUDED_WITH_REASON.put(column, FINGERPRINT);
        }
        EXCLUDED_WITH_REASON.put("rou_ledger_upload.uploader", NO_WRITER);
        EXCLUDED_WITH_REASON.put("rou_ledger_gateway_alias.confirmed_by", NO_WRITER);
        EXCLUDED_WITH_REASON.put("support_bundle_upload.remote_user", DESTINATION);
        EXCLUDED_WITH_REASON.put("support_bundle_upload.owner", INSTANCE);
        EXCLUDED_WITH_REASON.put("management_endpoint_pan_cert_trust.superseded_by", TRUST_ENTRY);
        EXCLUDED_WITH_REASON.put("management_endpoint_ssh_trust.superseded_by", TRUST_ENTRY);
        EXCLUDED_WITH_REASON.put("failover_resume.business_hours_ack_by", SAME_AS_READ);
        EXCLUDED_WITH_REASON.put("failover_resume.approval_ack_by", SAME_AS_READ);
        EXCLUDED_WITH_REASON.put("jobs.business_hours_ack_by", SAME_AS_READ);
        EXCLUDED_WITH_REASON.put("flyway_schema_history.installed_by", SYSTEM_ROLE);
        for (String column : new String[] {"endpoint_admission.owner_instance", "failover_dispatch_intent.owner_instance",
                "module_runtime_control.effective_owner", "module_runtime_control.owner_instance",
                "runtime_instance_heartbeat.owner_instance", "runtime_task_lease.owner_instance"}) {
            EXCLUDED_WITH_REASON.put(column, INSTANCE);
        }
    }

    private static Ui2PostgresFixture fixture;

    @BeforeAll static void migrate() { fixture = Ui2PostgresFixture.createAndMigrate("estate_principal_columns"); }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    private static Set<String> queryColumns(Connection db, String where) throws SQLException {
        Set<String> out = new TreeSet<>();
        try (var statement = db.createStatement(); ResultSet rs = statement.executeQuery(
                "select table_name || '.' || column_name from information_schema.columns where table_schema = current_schema() "
                        + "and data_type in ('text', 'character varying') and (" + where + ")")) {
            while (rs.next()) out.add(rs.getString(1));
        }
        return out;
    }

    @Test
    void everyPrincipalShapedTextColumnIsReadOrExcludedWithAReason() throws Exception {
        Set<String> read = JooqEstateNameRepository.userColumns();
        Set<String> live;
        Set<String> readExist;
        try (Connection db = fixture.migrateConnection()) {
            live = queryColumns(db, "column_name ~ '_by$' or column_name in ('uploader', 'remote_user', 'owner', 'effective_owner', "
                    + "'owner_instance', 'requester_id', 'approver_id', 'second_approver_id', 'local_identity_name')");
            readExist = queryColumns(db, "true");
        }
        Set<String> undecided = new TreeSet<>(live);
        undecided.removeAll(read);
        undecided.removeAll(EXCLUDED_WITH_REASON.keySet());
        assertTrue(undecided.isEmpty(), "a principal-shaped column is neither read by JooqEstateNameRepository.FLAT nor in "
                + "EXCLUDED_WITH_REASON (decide: does its writer store a typed login name?): " + undecided);

        Set<String> stale = new TreeSet<>(EXCLUDED_WITH_REASON.keySet());
        stale.removeAll(live);
        assertTrue(stale.isEmpty(), "an excluded column is no longer in the live schema: " + stale);

        Set<String> both = new TreeSet<>(read);
        both.retainAll(EXCLUDED_WITH_REASON.keySet());
        assertTrue(both.isEmpty(), "a column is both read and excluded: " + both);

        Set<String> missing = new TreeSet<>(read);
        missing.removeAll(readExist);
        assertTrue(missing.isEmpty(), "a column read by FLAT does not exist as TEXT in the live schema (the read would fail): " + missing);
    }

    @Test
    void everyExclusionCarriesAReason() {
        EXCLUDED_WITH_REASON.forEach((column, reason) -> assertFalse(reason.isBlank(), column));
        assertEquals(EXCLUDED_WITH_REASON.size(), new TreeSet<>(EXCLUDED_WITH_REASON.keySet()).size());
    }
}
