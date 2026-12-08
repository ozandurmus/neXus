package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;

/**
 * The log detection engine's routes (design section 9): five GET reads of one action ({@code system_log_read}: operator and
 * above, aiview included; the aiview action set is unchanged), the acknowledgement ({@code log_finding_acknowledge}: the two administrators, never aiview) and the
 * switch ({@code log_detection_settings_*}: security_admin only). No route maps to the system-log read action.
 */
class LogFindingSecurityRouteTest {
    private static final String BASE = "/api/v2/log-findings";
    private static final Map<String, String> READS = Map.of(
            "GET " + BASE, "list", "GET " + BASE + "/chips", "chips", "GET " + BASE + "/coverage", "coverage",
            "GET " + BASE + "/budget", "budget", "GET " + BASE + "/retention", "retention",
            "GET " + BASE + "/" + "a".repeat(32), "one");

    @Test
    void theActionsAreRegisteredWithTheirRoles() {
        var registry = new ActionRegistry();
        assertEquals(Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER),
                registry.find(ActionRegistry.SYSTEM_LOG_READ).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.LOG_FINDING_ACKNOWLEDGE).orElseThrow().requiredRoleTokens(),
                "aiview never acknowledges");
        for (String action : new String[] {ActionRegistry.LOG_DETECTION_SETTINGS_READ, ActionRegistry.LOG_DETECTION_SETTINGS_WRITE}) {
            assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(action).orElseThrow().requiredRoleTokens(), action);
        }
    }

    @Test
    void routesMapToTheirActionAndNothingElseResolves() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        for (String route : READS.keySet()) {
            String[] parts = route.split(" ", 2);
            assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, parts[0], parts[1]), route);
        }
        assertEquals(ActionRegistry.LOG_FINDING_ACKNOWLEDGE, method.invoke(interceptor, "POST", BASE + "/" + "a".repeat(32) + "/acknowledge"));
        assertEquals(ActionRegistry.LOG_DETECTION_SETTINGS_READ, method.invoke(interceptor, "GET", "/api/v2/config/log-detection"));
        assertEquals(ActionRegistry.LOG_DETECTION_SETTINGS_WRITE, method.invoke(interceptor, "PUT", "/api/v2/config/log-detection"));
        assertNull(method.invoke(interceptor, "DELETE", BASE + "/" + "a".repeat(32)));
        assertNull(method.invoke(interceptor, "POST", BASE));
        assertNull(method.invoke(interceptor, "POST", "/api/v2/config/log-detection"));
        // P2: the template catalog routes reuse the two settings actions (no new action id)
        assertEquals(ActionRegistry.LOG_DETECTION_SETTINGS_READ, method.invoke(interceptor, "GET", "/api/v2/config/log-detection/catalogs"));
        assertEquals(ActionRegistry.LOG_DETECTION_SETTINGS_READ, method.invoke(interceptor, "GET", "/api/v2/config/log-detection/catalogs/cat-1"));
        assertEquals(ActionRegistry.LOG_DETECTION_SETTINGS_WRITE, method.invoke(interceptor, "POST", "/api/v2/config/log-detection/catalogs"));
        assertEquals(ActionRegistry.LOG_DETECTION_SETTINGS_WRITE,
                method.invoke(interceptor, "POST", "/api/v2/config/log-detection/catalogs/cat-1/freeze"));
        assertNull(method.invoke(interceptor, "DELETE", "/api/v2/config/log-detection/catalogs/cat-1"));
        assertNull(method.invoke(interceptor, "PUT", "/api/v2/config/log-detection/catalogs/cat-1"));
        assertTrue(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.entrySet().stream()
                .filter(e -> e.getKey().contains("log-detection") || e.getKey().contains("acknowledge"))
                .noneMatch(e -> e.getValue().equals(ActionRegistry.SYSTEM_LOG_READ)), "the switch and the acknowledgement are never a plain read");
    }

    @Test
    void operatorAndAboveAndAiviewMayReadAndTheOtherRolesMayNot() throws Exception {
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN,
                RoleToken.REPLAY_VIEWER}) {
            for (String route : READS.keySet()) {
                String[] parts = route.split(" ", 2);
                assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(parts[1]),
                        new MockHttpServletResponse(), new Object()), role + " " + route);
            }
        }
        for (String role : new String[] {RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN,
                RoleToken.COMPLIANCE_ADMIN}) {
            for (String route : READS.keySet()) {
                String[] parts = route.split(" ", 2);
                var response = new MockHttpServletResponse();
                assertFalse(interceptor(role, false).preHandle(request(parts[1]), response, new Object()), role + " " + route);
                assertEquals(403, response.getStatus(), role + " " + route);
            }
        }
    }

    @Test
    void theSwitchIsSecurityAdminOnly() throws Exception {
        assertTrue(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request("/api/v2/config/log-detection"),
                new MockHttpServletResponse(), new Object()));
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request("/api/v2/config/log-detection"),
                    response, new Object()), role);
            assertEquals(403, response.getStatus(), role);
        }
    }

    @Test
    void theCriticalNotificationSwitchWriteIsSecurityAdminOnlyAndNeverAiview() throws Exception {
        String path = "/api/v2/config/log-detection";
        assertTrue(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request("PUT", path), new MockHttpServletResponse(), new Object()));
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request("PUT", path), response, new Object()), role);
            assertEquals(403, response.getStatus(), role);
        }
    }

    @Test
    void theRetentionAgesUseTheSameWriteRouteAndSoTheSameRolesAndNoNewAction() throws Exception {
        // V356: the two retention ages travel in the body of the one PUT; there is no new route and no action id.
        String path = "/api/v2/config/log-detection";
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request("PUT", path), response, new Object()), role);
            assertEquals(403, response.getStatus(), role);
        }
        assertTrue(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request("PUT", path), new MockHttpServletResponse(), new Object()));
    }

    @Test
    void theTuningNumbersUseTheSameWriteRouteAndSoTheSameRolesAndNoNewAction() throws Exception {
        // V340: the fleet threshold and the budget targets travel in the body of the one PUT; there is no new route and no action id.
        String path = "/api/v2/config/log-detection";
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request("PUT", path), response, new Object()), role);
            assertEquals(403, response.getStatus(), role);
        }
        assertTrue(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request("PUT", path), new MockHttpServletResponse(), new Object()));
    }

    private static MockHttpServletRequest request(String path) {
        return request("GET", path);
    }

    private static MockHttpServletRequest request(String method, String path) {
        var request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        request.setCookies(new jakarta.servlet.http.Cookie("ui2_session", "synthetic-cookie"));
        request.addHeader("Origin", "https://example.invalid");
        if (!method.equals("GET")) request.addHeader("X-CSRF-Token", "synthetic-csrf");
        return request;
    }

    // ------------------------------------------------------------ suppression of a finding rule (design section 7.3)

    private static final String SUPPRESSIONS = "/api/v2/log-suppressions";
    private static final String REVOKE = SUPPRESSIONS + "/00000000-0000-0000-0000-000000000001/revoke";

    @Test
    void suppressionActionsAreSecurityAdminOnlyAndTheListIsAPlainRead() throws Exception {
        var registry = new ActionRegistry();
        for (String action : new String[] {ActionRegistry.LOG_FINDING_SUPPRESS, ActionRegistry.LOG_FINDING_UNSUPPRESS}) {
            assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(action).orElseThrow().requiredRoleTokens(), action);
        }
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, "GET", SUPPRESSIONS));
        assertEquals(ActionRegistry.LOG_FINDING_SUPPRESS, method.invoke(interceptor, "POST", SUPPRESSIONS));
        assertEquals(ActionRegistry.LOG_FINDING_UNSUPPRESS, method.invoke(interceptor, "POST", REVOKE));
        assertNull(method.invoke(interceptor, "DELETE", SUPPRESSIONS));
        assertNull(method.invoke(interceptor, "PUT", SUPPRESSIONS + "/x"));
        assertNull(method.invoke(interceptor, "DELETE", SUPPRESSIONS + "/00000000-0000-0000-0000-000000000001"));
    }

    @Test
    void onlySecurityAdminMayCreateOrRevokeAndNoOtherRoleNorAiviewNorAMachineSession() throws Exception {
        for (String path : new String[] {SUPPRESSIONS, REVOKE}) {
            assertTrue(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request("POST", path), new MockHttpServletResponse(), new Object()), path);
            for (String role : new String[] {RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN,
                    RoleToken.BACKUP_ADMIN, RoleToken.COMPLIANCE_ADMIN}) {
                var response = new MockHttpServletResponse();
                assertFalse(interceptor(role, false).preHandle(request("POST", path), response, new Object()), role + " " + path);
                assertEquals(403, response.getStatus(), role + " " + path);
            }
            // aiview: the replay_viewer role is not in the action's role set
            var aiview = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.REPLAY_VIEWER, true).preHandle(request("POST", path), aiview, new Object()), "aiview " + path);
            assertEquals(403, aiview.getStatus());
            // a machine session is read-only, even with the security_admin role behind it
            var machine = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.SECURITY_ADMIN, true).preHandle(request("POST", path), machine, new Object()), "machine " + path);
            assertEquals(403, machine.getStatus());
            assertTrue(machine.getContentAsString().contains("MACHINE_SESSION_READ_ONLY"), machine.getContentAsString());
        }
    }

    @Test
    void theSuppressionListIsReadableByOperatorAndAboveAndAiview() throws Exception {
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER}) {
            assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(SUPPRESSIONS), new MockHttpServletResponse(),
                    new Object()), role);
        }
        var response = new MockHttpServletResponse();
        assertFalse(interceptor(RoleToken.VIEWER, false).preHandle(request(SUPPRESSIONS), response, new Object()));
        assertEquals(403, response.getStatus());
    }

    // ------------------------------------------------------------ the review sample (design section 6.2 items 5 and 6)

    private static final String SAMPLES = BASE + "/review-samples";
    private static final String SAMPLE_ID = "00000000-0000-0000-0000-000000000001";

    @Test
    void reviewSampleActionsAndRoutesMapAsTheDesignSays() throws Exception {
        var registry = new ActionRegistry();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(ActionRegistry.LOG_REVIEW_SAMPLE_DRAW).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.LOG_REVIEW_SAMPLE_LABEL).orElseThrow().requiredRoleTokens());
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, "GET", SAMPLES));
        assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, "GET", SAMPLES + "/" + SAMPLE_ID));
        assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, "GET", SAMPLES + "/" + SAMPLE_ID + "/result"));
        assertEquals(ActionRegistry.LOG_REVIEW_SAMPLE_DRAW, method.invoke(interceptor, "POST", SAMPLES));
        assertEquals(ActionRegistry.LOG_REVIEW_SAMPLE_LABEL, method.invoke(interceptor, "PUT", SAMPLES + "/" + SAMPLE_ID + "/label"));
        // nothing else resolves: no delete, no put on the collection, no post on one sample
        assertNull(method.invoke(interceptor, "DELETE", SAMPLES + "/" + SAMPLE_ID));
        assertNull(method.invoke(interceptor, "PUT", SAMPLES));
        assertNull(method.invoke(interceptor, "POST", SAMPLES + "/" + SAMPLE_ID));
        assertNull(method.invoke(interceptor, "PUT", SAMPLES + "/" + SAMPLE_ID + "/items/" + "a".repeat(32) + "/label"));
    }

    @Test
    void onlySecurityAdminMayDrawAndOperationAdminAndAboveMayLabelAndNeverAiviewNorAMachineSession() throws Exception {
        String label = SAMPLES + "/" + SAMPLE_ID + "/label";
        assertTrue(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request("POST", SAMPLES), new MockHttpServletResponse(), new Object()));
        for (String role : new String[] {RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN,
                RoleToken.BACKUP_ADMIN, RoleToken.COMPLIANCE_ADMIN}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, false).preHandle(request("POST", SAMPLES), response, new Object()), "draw " + role);
            assertEquals(403, response.getStatus(), "draw " + role);
        }
        for (String role : new String[] {RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN}) {
            assertTrue(interceptor(role, false).preHandle(request("PUT", label), new MockHttpServletResponse(), new Object()), "label " + role);
        }
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN,
                RoleToken.COMPLIANCE_ADMIN}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, false).preHandle(request("PUT", label), response, new Object()), "label " + role);
            assertEquals(403, response.getStatus(), "label " + role);
        }
        for (String[] write : new String[][] {{"POST", SAMPLES}, {"PUT", label}}) {
            var aiview = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.REPLAY_VIEWER, true).preHandle(request(write[0], write[1]), aiview, new Object()), "aiview " + write[1]);
            assertEquals(403, aiview.getStatus());
            var machine = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.SECURITY_ADMIN, true).preHandle(request(write[0], write[1]), machine, new Object()), "machine " + write[1]);
            assertTrue(machine.getContentAsString().contains("MACHINE_SESSION_READ_ONLY"), machine.getContentAsString());
        }
    }

    @Test
    void theReviewSampleReadsAreOpenToOperatorAndAboveAndAiviewAndRefuseTheOtherRoles() throws Exception {
        for (String path : new String[] {SAMPLES, SAMPLES + "/" + SAMPLE_ID, SAMPLES + "/" + SAMPLE_ID + "/result"}) {
            for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER}) {
                assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(path), new MockHttpServletResponse(),
                        new Object()), role + " " + path);
            }
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.VIEWER, false).preHandle(request(path), response, new Object()), path);
            assertEquals(403, response.getStatus());
        }
    }

    private static GateChainInterceptor interceptor(String role, boolean machine) {
        Instant now = Instant.now();
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluate(anyString(), any(), any())).thenReturn(denied);
        when(rbac.evaluate(eq("synthetic-actor"), eq(Optional.of(role)), any())).thenReturn(permitted);
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        when(sessions.findBySessionId(anyString(), any())).thenReturn(Optional.of(new SessionRecord(
                SessionHasher.hash("synthetic-cookie"), "synthetic-actor", "synthetic-csrf", SessionState.ACTIVE,
                now, now, now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), machine)));
        var gate = new GateChain(sessions, new ActionRegistry(), rbac,
                mock(com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository.class));
        return new GateChainInterceptor(gate, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE, Set.of());
    }
}
