package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Module structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4): every route of every action the step
 * changed, sent through the real gate (GateChainInterceptor + GateChain + ActionRegistry) once for each of the nine roles.
 * A role in the ratified set passes; every other role is refused with 403 before any handler runs.
 */
class ModuleStructureStep2RouteRoleTest {

    @Test
    void everyChangedRouteAdmitsItsRolesAndRefusesTheRestWith403() throws Exception {
        Map<String, Set<String>> expected = ModuleStructureStep2RbacMatrixTest.expected();
        Map<String, String> routes = new TreeMap<>();
        for (var route : SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.entrySet()) {
            if (expected.containsKey(route.getValue())) routes.put(route.getKey(), route.getValue());
        }
        // Every changed action that has a route is reached (report_raw_view is evaluated in the controller, not routed).
        Set<String> routed = new java.util.TreeSet<>(routes.values());
        Set<String> want = new java.util.TreeSet<>(expected.keySet());
        want.remove(ActionRegistry.REPORT_RAW_VIEW);
        assertEquals(want, routed);

        List<String> wrong = new ArrayList<>();
        for (var route : routes.entrySet()) {
            String[] parts = route.getKey().split(" ", 2);
            String path = parts[1].replace("*", "synthetic-id-1");
            Set<String> admitted = expected.get(route.getValue());
            for (String role : RoleToken.values()) {
                var response = new MockHttpServletResponse();
                boolean passed = interceptor(role).preHandle(request(parts[0], path), response, new Object());
                boolean want403 = !admitted.contains(role);
                if (passed == want403 || (want403 && response.getStatus() != 403)) {
                    wrong.add(route.getKey() + " " + role + " passed=" + passed + " status=" + response.getStatus());
                }
            }
        }
        assertEquals(List.of(), wrong);
    }

    @Test
    void theRelocatedRoutesKeepTheirActionsAndLandInTheirNewModules() {
        // Section 4.3 item 6 / section 9 row 2: relocation changes the owning module only, never the action.
        Map<String, String> moved = Map.ofEntries(
                Map.entry("GET /api/v2/event-trigger/status", ActionRegistry.SYSTEM_LOG_READ),
                Map.entry("PUT /api/v2/event-trigger/kill-switch", ActionRegistry.EVENT_TRIGGER_KILL_SWITCH_SET),
                Map.entry("GET /api/v2/config/log-detection", ActionRegistry.LOG_DETECTION_SETTINGS_READ),
                Map.entry("PUT /api/v2/config/system-logs", ActionRegistry.SYSTEM_LOG_SETTINGS_WRITE),
                Map.entry("GET /api/v2/config/snmp-polling", ActionRegistry.SNMP_POLLING_SETTINGS_READ),
                Map.entry("POST /devices/add-single", ActionRegistry.DEVICE_REGISTER),
                Map.entry("POST /devices/*/delete", ActionRegistry.DEVICE_DELETE),
                Map.entry("PUT /devices/*/credential", ActionRegistry.DEVICE_REGISTER),
                Map.entry("GET /api/v2/ssh-trust", ActionRegistry.SSH_TRUST_READ),
                Map.entry("POST /credentials", ActionRegistry.CREDENTIAL_CREATE),
                Map.entry("POST /discovery/runs", ActionRegistry.DISCOVERY_RUN_START),
                Map.entry("GET /discovery/runs/*", ActionRegistry.DISCOVERY_RUN_READ),
                Map.entry("POST /devices/*/secrets/export_passphrase", ActionRegistry.DEVICE_REGISTER),
                Map.entry("POST /devices/*/secrets/backup_receiver", ActionRegistry.DEVICE_REGISTER));
        for (var route : moved.entrySet()) {
            assertEquals(route.getValue(), ModuleRoutes.ACTION_ID_BY_ROUTE.get(route.getKey()), route.getKey());
            assertEquals("platform-shared", ModuleRoutes.moduleOf(route.getKey()), route.getKey());
        }
        assertEquals("reporting", ModuleRoutes.moduleOf("GET /api/v2/reports/catalogue"));
        assertEquals("sanitizer", ModuleRoutes.moduleOf("POST /api/v2/sanitize"));
        assertEquals("tools", ModuleRoutes.moduleOf("GET /api/v2/packet-analysis/runs/*"));
        assertEquals("platform-shared", ModuleRoutes.moduleOf("GET /api/v2/targets/summary"));
        // No event-trigger or config route stays in the operations module, no registry route in devices or backup.
        for (String key : ModuleRoutes.BY_MODULE.get("operations").keySet()) {
            assertFalse(key.contains("/api/v2/event-trigger/") || key.contains("/api/v2/config/"), key);
        }
        for (String key : ModuleRoutes.BY_MODULE.get("backup").keySet()) assertFalse(key.contains("/secrets/"), key);
        for (String key : ModuleRoutes.BY_MODULE.get("devices").keySet()) {
            assertFalse(key.contains("ssh-trust") || key.startsWith("POST /credentials") || key.contains("/discovery/"), key);
        }
    }

    @Test
    void reportRawViewStaysSecurityAdminOnlyAndAiviewGainsNoWrite() {
        var registry = new ActionRegistry(false);
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.REPORT_RAW_VIEW).orElseThrow().requiredRoleTokens());
        // The aiview persona's write-like grants are exactly the PO-ratified CLASS_0 starts listed in the matrix.
        List<String> aiviewChanged = new ArrayList<>();
        for (var action : ModuleStructureStep2RbacMatrixTest.expected().entrySet()) {
            if (action.getValue().contains(RoleToken.REPLAY_VIEWER)) aiviewChanged.add(action.getKey());
        }
        assertTrue(aiviewChanged.contains(ActionRegistry.COMPLIANCE_EVALUATE));
        assertFalse(aiviewChanged.contains(ActionRegistry.POLICY_OFFLINE_WRITE));
        assertFalse(aiviewChanged.contains(ActionRegistry.CUTOVER_ASSESSMENT_WRITE));
        assertFalse(aiviewChanged.contains(ActionRegistry.ZONE_MATRIX_EDIT));
        assertFalse(aiviewChanged.contains(ActionRegistry.REPORT_RAW_VIEW));
    }

    private static MockHttpServletRequest request(String method, String path) {
        var request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        request.setCookies(new jakarta.servlet.http.Cookie("ui2_session", "synthetic-cookie"));
        request.addHeader("X-CSRF-Token", "synthetic-csrf");
        request.addHeader("Origin", "https://example.invalid");
        return request;
    }

    private static GateChainInterceptor interceptor(String role) {
        Instant now = Instant.now();
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluate(anyString(), any(), any())).thenReturn(denied);
        when(rbac.evaluate(eq("synthetic-actor"), eq(Optional.of(role)), any())).thenReturn(permitted);
        when(rbac.evaluate(anyString(), eq(Optional.empty()), any())).thenReturn(new RbacEvaluator.Decision(
                AuthzOutcome.NO_APPLICABLE_AUTHORITY, Optional.empty(), Optional.empty(), Optional.empty()));
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        when(sessions.findBySessionId(anyString(), any())).thenReturn(Optional.of(new SessionRecord(
                SessionHasher.hash("synthetic-cookie"), "synthetic-actor", "synthetic-csrf", SessionState.ACTIVE,
                now, now, now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(),
                false)));
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class));
        return new GateChainInterceptor(gate, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE, Set.of());
    }
}
