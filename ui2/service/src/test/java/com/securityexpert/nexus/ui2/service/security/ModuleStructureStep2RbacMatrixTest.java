package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Module structure step 2 (docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4, ratified matrix P1 + N2 + E1):
 * the final role set of every action the step changed, checked for each of the nine roles in both directions (admitted
 * and refused), the absence of any open action, and the business-module entitlement those sets derive.
 */
class ModuleStructureStep2RbacMatrixTest {

    private static final String SA = RoleToken.SECURITY_ADMIN;
    private static final String PE = RoleToken.POLICY_ENGINEER;
    private static final String OA = RoleToken.OPERATION_ADMIN;
    private static final String OP = RoleToken.OPERATOR;
    private static final String ON = RoleToken.ONBOARDING_ADMIN;
    private static final String CA = RoleToken.COMPLIANCE_ADMIN;
    private static final String BA = RoleToken.BACKUP_ADMIN;
    private static final String VI = RoleToken.VIEWER;
    private static final String RV = RoleToken.REPLAY_VIEWER;
    private static final Set<String> ALL = Set.of(SA, PE, OA, OP, ON, CA, BA, VI, RV);

    /** The ratified role set of every changed action (section 4.4 tables). */
    static Map<String, Set<String>> expected() {
        Map<String, Set<String>> m = new LinkedHashMap<>();
        // Row 1: device_read split.
        m.put(ActionRegistry.DEVICE_READ, Set.of(SA, ON, CA, OA, OP, VI, RV));
        m.put(ActionRegistry.COMPLIANCE_READ, Set.of(SA, ON, CA, OA, OP, VI, RV));
        m.put(ActionRegistry.COMPLIANCE_EVALUATE, Set.of(SA, CA, RV));
        m.put(ActionRegistry.ESTATE_SHELL_READ, ALL);
        // Rows 2-14.
        m.put(ActionRegistry.DISCOVERY_RUN_READ, Set.of(SA, ON, VI, RV));
        m.put(ActionRegistry.SSH_TRUST_READ, Set.of(SA, ON, OA, OP, VI, RV));
        m.put(ActionRegistry.TOPOLOGY_READ, Set.of(SA, PE, CA, VI, RV));
        m.put(ActionRegistry.PATH_ANALYSIS_READ, Set.of(SA, PE, CA, VI, RV));
        m.put(ActionRegistry.POLICY_INSTALL_READ, Set.of(SA, PE, CA, VI, RV));
        m.put(ActionRegistry.DEVICE_BACKUP_READ, Set.of(SA, BA, VI, RV));
        m.put(ActionRegistry.FMG_DIAGNOSTIC_READ, Set.of(SA, OA, OP, VI, RV));
        m.put(ActionRegistry.SCRIPT_READ, Set.of(SA, OA, OP, VI, RV));
        m.put(ActionRegistry.JOB_LOG_READ, ALL);
        m.put(ActionRegistry.NOTIFICATIONS_READ, ALL);
        m.put(ActionRegistry.SCHEDULED_JOBS_READ, ALL);
        m.put(ActionRegistry.SYSTEM_STATUS_READ, ALL);
        m.put(ActionRegistry.PROJECT_PLAN_READ, Set.of(RV));
        // Tightened and widened actions.
        m.put(ActionRegistry.SECURITY_SCAN_SUMMARY_READ, Set.of(RV));
        m.put(ActionRegistry.GLOBAL_SEARCH_READ, ALL);
        m.put(ActionRegistry.REPORT_READ, ALL);
        m.put(ActionRegistry.REPORT_GENERATE, ALL);
        m.put(ActionRegistry.REPORT_RAW_VIEW, Set.of(SA));
        m.put(ActionRegistry.TARGET_SUMMARY_READ, Set.of(SA, ON, CA, OA, OP, VI, BA, RV));
        // Option P1: the policy grants move from onboarding_admin to policy_engineer.
        m.put(ActionRegistry.POLICY_READ, Set.of(SA, PE, CA, VI, RV));
        m.put(ActionRegistry.POLICY_COLLECT, Set.of(SA, PE, RV));
        m.put(ActionRegistry.POLICY_OFFLINE_WRITE, Set.of(SA, PE));
        m.put(ActionRegistry.CUTOVER_ASSESSMENT_READ, Set.of(SA, PE, CA, VI, RV));
        m.put(ActionRegistry.CUTOVER_ASSESSMENT_WRITE, Set.of(SA, PE));
        m.put(ActionRegistry.ZONE_MATRIX_READ, Set.of(SA, PE, CA, VI, RV));
        m.put(ActionRegistry.ZONE_MATRIX_ZONES_READ, Set.of(SA, PE, CA));
        m.put(ActionRegistry.ZONE_MATRIX_EDIT, Set.of(SA, PE, CA));
        m.put(ActionRegistry.ZONE_MATRIX_EVALUATE, Set.of(SA, PE, CA));
        m.put(ActionRegistry.PATH_ANALYSIS_VALIDATE, Set.of(SA, PE, RV));
        return m;
    }

    private final ActionRegistry registry = new ActionRegistry(false);

    @Test
    void everyChangedActionAdmitsExactlyItsRatifiedRolesAndRefusesTheRest() {
        List<String> wrong = new ArrayList<>();
        for (var action : expected().entrySet()) {
            var descriptor = registry.find(action.getKey()).orElseThrow(() -> new AssertionError(action.getKey()));
            assertTrue(descriptor.requiredRoleToken().isPresent(), action.getKey() + " must not be open");
            for (String role : RoleToken.values()) {
                boolean admitted = descriptor.requiredRoleTokens().contains(role);
                boolean want = action.getValue().contains(role);
                if (admitted != want) wrong.add(action.getKey() + " " + role + (want ? " must be admitted" : " must be refused"));
            }
        }
        assertEquals(List.of(), wrong);
    }

    @Test
    void thereAreNineRolesAndPolicyEngineerIsOne() {
        assertEquals(9, RoleToken.values().length);
        assertEquals(ALL, Set.of(RoleToken.values()));
        assertEquals("role:policy_engineer", RoleToken.POLICY_ENGINEER);
    }

    @Test
    void noRoutedActionIsOpenToEverySession() {
        Set<String> open = new TreeSet<>();
        for (String action : ModuleRoutes.ACTION_ID_BY_ROUTE.values()) {
            if (registry.find(action).orElseThrow().requiredRoleToken().isEmpty()) open.add(action);
        }
        assertEquals(Set.of(), open);
    }

    @Test
    void onboardingAdminHoldsNoPolicyRouteAnyMore() {
        // Policy Insights R-4 (PO_DECISION_RECORD_2026_12_07_POLICY_INSIGHTS_PART_R.md, Q-R2) grants
        // policy_proposal_write to onboarding_admin by its own decision, after the step-2 matrix; its role
        // set is kept as main has it and is the one exception here.
        Set<String> r4 = Set.of(ActionRegistry.POLICY_PROPOSAL_WRITE);
        List<String> held = new ArrayList<>();
        for (var route : com.securityexpert.nexus.ui2.service.security.routes.PolicyRoutes.ACTION_ID_BY_ROUTE.entrySet()) {
            if (r4.contains(route.getValue())) continue;
            if (registry.find(route.getValue()).orElseThrow().requiredRoleTokens().contains(ON)) held.add(route.getKey());
        }
        assertEquals(List.of(), held);
    }

    @Test
    void operationAdminAndOperatorReadInventoryWithoutAnyInventoryWrite() {
        for (String role : List.of(OA, OP)) {
            for (String code : List.of("devices", "configuration", "compliance")) {
                for (var route : ModuleRoutes.BY_MODULE.get(code).entrySet()) {
                    boolean read = route.getKey().startsWith("GET ");
                    boolean admitted = registry.find(route.getValue()).orElseThrow().requiredRoleTokens().contains(role);
                    // V458 (PO 2026-12-26): operation_admin, not operator, pauses and resumes the reads of a manager.
                    if (!read && !(OA.equals(role) && ActionRegistry.MANAGER_READS_WRITE.equals(route.getValue()))) {
                        assertFalse(admitted, role + " must not write " + route.getKey());
                    }
                }
            }
            assertTrue(registry.find(ActionRegistry.DEVICE_READ).orElseThrow().requiredRoleTokens().contains(role));
            assertTrue(registry.find(ActionRegistry.COMPLIANCE_READ).orElseThrow().requiredRoleTokens().contains(role));
        }
    }

    @Test
    void theRatifiedMatrixIsWhatTheRoutesDerive() {
        Map<String, Set<String>> want = new LinkedHashMap<>();
        want.put("inventory", Set.of(SA, ON, CA, OA, OP, VI, RV));
        // onboarding_admin: the Policy Insights R-4 proposal routes (policy_proposal_write, PO decision Q-R2) are policy
        // domain routes, so the mechanical section 4.1 derivation entitles it to policy although it lost policy_read.
        want.put("policy", Set.of(SA, PE, CA, ON, VI, RV));
        // script_executor (PO 2026-12-15) is not one of the nine matrix roles; script_run is an operations domain route, so
        // the mechanical derivation entitles it to operations (it is a grant on top of an Operations role).
        want.put("operations", Set.of(SA, OA, OP, VI, RV, RoleToken.SCRIPT_EXECUTOR));
        want.put("recovery", Set.of(SA, BA, VI, RV));
        assertEquals(want, ModuleEntitlements.rolesByModule(registry));
    }

    @Test
    void eachRoleIsEntitledToExactlyItsMatrixModules() {
        // The shell filters (search, reports, jobs) read this per session: a single-module role sees its own module only.
        Map<String, List<String>> want = new LinkedHashMap<>();
        want.put(SA, List.of("inventory", "policy", "operations", "recovery"));
        want.put(VI, List.of("inventory", "policy", "operations", "recovery"));
        want.put(RV, List.of("inventory", "policy", "operations", "recovery"));
        want.put(PE, List.of("policy"));
        want.put(OA, List.of("inventory", "operations"));
        want.put(OP, List.of("inventory", "operations"));
        want.put(ON, List.of("inventory", "policy")); // R-4 policy_proposal_write, see theRatifiedMatrixIsWhatTheRoutesDerive
        want.put(CA, List.of("inventory", "policy"));
        want.put(BA, List.of("recovery"));
        for (var entry : want.entrySet()) {
            var rbac = org.mockito.Mockito.mock(RbacEvaluator.class);
            org.mockito.Mockito.when(rbac.evaluateAny(org.mockito.ArgumentMatchers.eq("synthetic-actor"),
                    org.mockito.ArgumentMatchers.anySet(), org.mockito.ArgumentMatchers.any())).thenAnswer(call ->
                    new RbacEvaluator.Decision(((Set<?>) call.getArgument(1)).contains(entry.getKey())
                            ? com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED
                            : com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED,
                            java.util.Optional.empty(), java.util.Optional.empty(), java.util.Optional.empty()));
            var entitlements = new ModuleEntitlements(registry, rbac);
            var modules = entitlements.entitledModules("synthetic-actor");
            assertEquals(entry.getValue(), List.copyOf(modules), entry.getKey());
            assertEquals(entry.getValue().size() == 4, entitlements.entitledToAll(modules), entry.getKey());
        }
        assertEquals(Set.of(), new ModuleEntitlements(registry, org.mockito.Mockito.mock(RbacEvaluator.class)).entitledModules(null));
    }

    @Test
    void theControllersCanManageAndCanCollectSetsAreTheGatesOwnSets() {
        // RuleUsageLedgerController, OfflineAnalysisController, CutoverAssessmentController and PolicyCollectionController
        // answer canManage / canCollect from these sets; they must equal the route actions, or a policy_engineer would pass
        // the gate and be refused by the controller (the onboarding_admin literal they used before step 2).
        assertEquals(registry.find(ActionRegistry.POLICY_OFFLINE_WRITE).orElseThrow().requiredRoleTokens(),
                ActionRegistry.POLICY_OFFLINE_WRITE_ROLES);
        assertEquals(registry.find(ActionRegistry.POLICY_COLLECT).orElseThrow().requiredRoleTokens(),
                ActionRegistry.POLICY_COLLECT_ROLES);
        assertEquals(registry.find(ActionRegistry.CUTOVER_ASSESSMENT_WRITE).orElseThrow().requiredRoleTokens(),
                ActionRegistry.CUTOVER_ASSESSMENT_WRITE_ROLES);
    }

    @Test
    void theAiviewReadonlyAdminSwitchStillWidensOnlyItsSettingsReads() {
        var widened = new ActionRegistry(true);
        for (var action : expected().keySet()) {
            assertEquals(registry.find(action).orElseThrow().requiredRoleTokens(),
                    widened.find(action).orElseThrow().requiredRoleTokens(), action);
        }
    }
}
