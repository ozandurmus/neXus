package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Set;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

class AiviewDiagnosticReadOnlyTest {
    @Test
    void replayViewerHasOnlyReadExecutionAuthorityAndNoNonReadGateCanResolve() {
        var actions = new ActionRegistry();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER),
                actions.find(ActionRegistry.FMG_DIAGNOSTIC_RUN).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.OPERATOR, RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER),
                actions.find(ActionRegistry.CP_READINESS_START).orElseThrow().requiredRoleTokens());
        // Module structure step 2 (Option P1): policy_engineer took onboarding_admin's policy collection.
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.POLICY_ENGINEER, RoleToken.REPLAY_VIEWER),
                actions.find(ActionRegistry.POLICY_COLLECT).orElseThrow().requiredRoleTokens());
        assertFalse(actions.find(ActionRegistry.JOB_CANCEL).orElseThrow().requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        for (String action : new String[]{ActionRegistry.CP_FAILOVER_APPROVE, ActionRegistry.CP_FAILOVER_START}) {
            assertFalse(actions.find(action).orElseThrow().requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        }
        var rows = GateRegistryFixtureLoader.loadFromStream(getClass().getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        GateRegistryPort gates = key -> rows.stream().filter(row -> row.key().equals(key)).toList();
        assertTrue(rows.stream().anyMatch(row -> row.actionClass() != ActionClass.CLASS_0_READ));
        for (var row : rows) {
            if (row.actionClass() == ActionClass.CLASS_0_READ) continue;
            for (String role : new String[]{"gateway", "management_server"}) {
                assertTrue(DiagnosticRead.resolve(row.vendor(), role, row.platformRoleScope(), row.gateId(), null, gates).isEmpty(), row.gateId());
            }
        }
    }

    /**
     * PO decision 2026-10-18: aiview may run Packet Analysis (create a case, upload captures, request an analysis) next
     * to the actions it already held; the raw view stays out of reach. This is an exact allow-list: a new action that
     * names the replay viewer fails here until a decision record adds it on purpose.
     */
    @Test
    @SuppressWarnings("unchecked")
    void replayViewerHoldsExactlyTheDecidedActionsAndPacketAnalysisRunNeverRawView() throws Exception {
        var registry = new ActionRegistry();
        var field = ActionRegistry.class.getDeclaredField("actions");
        field.setAccessible(true);
        var all = (java.util.Map<String, com.securityexpert.nexus.ui2.service.security.ActionDescriptor>) field.get(registry);
        Set<String> held = new java.util.TreeSet<>();
        all.forEach((id, descriptor) -> {
            if (descriptor.requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER)) held.add(id);
        });
        assertEquals(new java.util.TreeSet<>(Set.of(
                // read-only measurements and reads decided on 2026-10-04 and earlier
                ActionRegistry.POLICY_COLLECT, ActionRegistry.POLICY_READ, ActionRegistry.DATA_SANITIZE_INFO,
                ActionRegistry.FMG_DIAGNOSTIC_RUN, ActionRegistry.SYSTEM_LOG_MEASURE_START, ActionRegistry.SYSTEM_LOG_READ,
                ActionRegistry.CP_READINESS_START, ActionRegistry.CP_FAILOVER_READ,
                // Packet Analysis: read, and run (PO decision 2026-10-18)
                ActionRegistry.PACKET_ANALYSIS_READ, ActionRegistry.PACKET_ANALYSIS_RUN,
                // path analysis A6: CLASS_0 vendor matchers under the 2026-10-04 CLASS_0 diagnostic allowance
                ActionRegistry.PATH_ANALYSIS_VALIDATE,
                // Reports R1 (docs/design/REPORTS_R1_CONTRACT.md, FROZEN 2026-11-05): catalogue, preview, history and
                // generate, always in the masked projection; never report_raw_view
                ActionRegistry.REPORT_READ, ActionRegistry.REPORT_GENERATE,
                // inventory collection start, read-only (PO_DECISION_RECORD_2026_11_05_EVENING_BATCH.md item 5)
                ActionRegistry.DEVICE_INVENTORY_COLLECT,
                // configuration collection and discovery run start (PO_DECISION_RECORD_2026_11_11_AIVIEW_CONFIGURATION_AND_DISCOVERY.md)
                ActionRegistry.DEVICE_CONFIGURATION_COLLECT, ActionRegistry.DISCOVERY_RUN_START,
                // the approved Generic Device reads and the comparison of stored path results, masked
                // (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS)
                ActionRegistry.GENERIC_DEVICE_READ_RUN, ActionRegistry.ACCESS_PATH_COMPARISON_RUN,
                // zone matrix read, masked: zone names pseudonymised, no blocks (docs/design/ZONE_MATRIX_CONTRACT.md 3.4, FROZEN 2026-11-13)
                ActionRegistry.ZONE_MATRIX_READ,
                // the rule list resolver, a read of stored policies with pseudonymised names; no write path exists
                // (PO task 2026-12-26, docs/design/RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3)
                ActionRegistry.CHANGE_RULE_LIST_RESOLVE,
                // rule change job records, a masked read (RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 2: aiview reads
                // masked jobs and has no action)
                ActionRegistry.CHANGE_RULE_JOB_READ,
                // pre-cutover impact analysis read, masked (PO_DECISION_RECORD_2026_11_14_ACI_SEGMENTATION_SUPPORT.md,
                // step 1 under ACI-6); never cutover_assessment_write
                ActionRegistry.CUTOVER_ASSESSMENT_READ,
                // support bundle list and status, masked (SUPPORT_BUNDLE_COLLECTION_DESIGN_2026_11_14.md 5.10.1); never a write
                ActionRegistry.SUPPORT_BUNDLE_READ,
                // latest daily security scan summary (counts, rule ids, paths; no device data), read-only, through the masking
                // advice (PO request 2026-11-18: the daily HIGH/MEDIUM findings reach aiview too)
                ActionRegistry.SECURITY_SCAN_SUMMARY_READ,
                // the Delivery plan read: an engineering surface for aiview alone, every customer role refused with 403
                // (PO 2026-12-07, UI review lane C); read-only. SECURITY_SCAN_SUMMARY_READ above is now aiview-only too.
                ActionRegistry.PROJECT_PLAN_READ,
                // Operations static route phase R0 (OPERATIONS_STATIC_ROUTE_R0_READ_COMMANDS_2026_11_18.md, APPROVED 2026-11-18):
                // CLASS_0 read-only preview and preview read, always masked; no write route or action exists
                ActionRegistry.STATIC_ROUTE_PREVIEW, ActionRegistry.STATIC_ROUTE_READ,
                // firewall and policy labels, read only and masked: names pseudonymised, never the name part behind a
                // suggestion; never label_write (PO_DECISION_RECORD_2026_12_23_FIREWALL_AND_POLICY_LABELS.md). The same
                // read covers the IPAM network list: masked rows carry no block, VLAN or description (PO 2026-12-23)
                ActionRegistry.LABEL_READ,
                // access path report, read only and masked; never its run or connection actions
                // (PO_DECISION_RECORD_2026_12_23_ACCESS_PATH_REPORT_TUFIN_BACKED.md)
                ActionRegistry.ACCESS_PATH_REPORT_READ,
                // Module structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4, FROZEN; PO 2026-12-07): the
                // reads that were open to every session (Optional.empty) now name their roles, aiview among them, masked.
                // Not a new reach: aiview already passed each of these routes.
                ActionRegistry.DEVICE_READ, ActionRegistry.COMPLIANCE_READ, ActionRegistry.COMPLIANCE_EVALUATE,
                ActionRegistry.ESTATE_SHELL_READ, ActionRegistry.DISCOVERY_RUN_READ, ActionRegistry.SSH_TRUST_READ,
                ActionRegistry.TOPOLOGY_READ, ActionRegistry.PATH_ANALYSIS_READ, ActionRegistry.POLICY_INSTALL_READ,
                ActionRegistry.DEVICE_BACKUP_READ, ActionRegistry.FMG_DIAGNOSTIC_READ, ActionRegistry.SCRIPT_READ,
                ActionRegistry.JOB_LOG_READ, ActionRegistry.NOTIFICATIONS_READ, ActionRegistry.SCHEDULED_JOBS_READ,
                ActionRegistry.SYSTEM_STATUS_READ,
                // ... and the two the matrix gives aiview: the global search (all modules, masked) and the masked target summary
                ActionRegistry.GLOBAL_SEARCH_READ, ActionRegistry.TARGET_SUMMARY_READ,
                // the live view of a running job, every line masked at read time (PO task 2026-12-26, live step window);
                // the stored transcript stays closed to aiview
                ActionRegistry.JOB_LIVE_READ,
                // Policy Change Investigation run route, masked (PO_DECISION_RECORD_2026_12_16_POLICY_CHANGE_INVESTIGATION.md
                // PCI-Q1); never its CSV export, never the actor candidates
                ActionRegistry.POLICY_CHANGE_INVESTIGATION_READ)), held);
        // the sibling writes stay closed to the replay viewer
        for (String closed : new String[]{ActionRegistry.DISCOVERY_RUN_IMPORT, ActionRegistry.DISCOVERY_ACKNOWLEDGE,
                ActionRegistry.DEVICE_CONFIGURATION_TEXT_READ, ActionRegistry.DEVICE_REGISTER, ActionRegistry.DEVICE_DELETE,
                ActionRegistry.DISCOVERY_SSH_TRUST_ENROLL, ActionRegistry.DISCOVERY_PAN_TRUST_ENROLL,
                ActionRegistry.ZONE_MATRIX_ZONES_READ, ActionRegistry.ZONE_MATRIX_EDIT, ActionRegistry.ZONE_MATRIX_PUBLISH,
                ActionRegistry.ZONE_MATRIX_EVALUATE,
                // PO 2026-12-25: not the switch's configuration text read, not starting, cancelling or retiring Tufin runs
                ActionRegistry.GENERIC_DEVICE_CONFIGURATION_READ_RUN, ActionRegistry.ACCESS_PATH_REPORT_RUN,
                ActionRegistry.CUTOVER_ASSESSMENT_WRITE, ActionRegistry.POLICY_OFFLINE_WRITE,
                ActionRegistry.SUPPORT_BUNDLE_REQUEST, ActionRegistry.SUPPORT_BUNDLE_CANCEL, ActionRegistry.SUPPORT_BUNDLE_RETRIEVE,
                ActionRegistry.SUPPORT_BUNDLE_DELETE, ActionRegistry.SUPPORT_BUNDLE_CLEANUP_WORKDIR, ActionRegistry.SUPPORT_BUNDLE_UPLOAD,
                ActionRegistry.ZONE_MATRIX_REFERENCE_CONFIRM,
                // Policy Insights Part R lane R-4: saving and approving a proposal are non-device writes the replay viewer never holds
                ActionRegistry.POLICY_PROPOSAL_WRITE, ActionRegistry.POLICY_PROPOSAL_APPROVE,
                // Policy Change Investigation (PCI-Q1): no export and no candidate names for aiview
                ActionRegistry.POLICY_CHANGE_INVESTIGATION_EXPORT, ActionRegistry.POLICY_CHANGE_INVESTIGATION_ACTOR_CANDIDATES}) {
            assertFalse(all.get(closed).requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER), closed);
        }
        assertFalse(all.get(ActionRegistry.REPORT_RAW_VIEW).requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        assertFalse(ActionRegistry.REPORT_RAW_ROLES.contains(RoleToken.REPLAY_VIEWER));
        assertFalse(all.get(ActionRegistry.PACKET_ANALYSIS_RAW_VIEW).requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        assertFalse(ActionRegistry.PACKET_ANALYSIS_RAW_ROLES.contains(RoleToken.REPLAY_VIEWER));
        assertTrue(ActionRegistry.PACKET_ANALYSIS_RUN_ROLES.contains(RoleToken.REPLAY_VIEWER));
        // the data sanitizer (a different run action) stays closed to the replay viewer
        assertFalse(all.get(ActionRegistry.DATA_SANITIZE_RUN).requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        assertFalse(all.get(ActionRegistry.DATA_SANITIZE_REVERT).requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
        // the engineering surfaces (PO 2026-12-07): aiview alone, no customer role
        for (String engineering : new String[]{ActionRegistry.PROJECT_PLAN_READ, ActionRegistry.SECURITY_SCAN_SUMMARY_READ}) {
            assertEquals(Set.of(RoleToken.REPLAY_VIEWER), all.get(engineering).requiredRoleTokens(), engineering);
        }
    }
}
