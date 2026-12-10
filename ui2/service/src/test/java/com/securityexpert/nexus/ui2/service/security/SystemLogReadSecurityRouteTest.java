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
 * The phase B read side of the system-log programme (contract section 14): GET routes, all one action
 * ({@code system_log_read}: operator and above, aiview included); the unmasked view is a second action the text route's
 * controller checks, never a route of its own.
 */
class SystemLogReadSecurityRouteTest {
    private static final String BASE = "/api/v2/system-logs";
    private static final Map<String, String> ROUTES = Map.of(
            "GET " + BASE + "/dev-1/sources", "sources",
            "GET " + BASE + "/dev-1/chunks", "chunks",
            "GET " + BASE + "/chunks/chunk-1/text", "text",
            "GET " + BASE + "/gaps", "gaps",
            "GET " + BASE + "/crash-files", "crash-files",
            "GET " + BASE + "/dev-1/hcp", "hcp",
            "GET " + BASE + "/dev-1/spike-data", "spike-data",
            "GET " + BASE + "/health", "health");

    /**
     * Every route mapped to {@code system_log_read}: the eight system-log reads, the log detection engine reads (findings,
     * chips, coverage, budget, retention, pipeline status, one finding), the fleet rare-events reads, the suppression list read, the review sample reads and the event-trigger status, receiver-limits and timing reads, whose
     * writes are their own security_admin actions. They share the action so the aiview action set stays what the PO decided.
     */
    private static final Set<String> EXPECTED_READ_ROUTES = Set.of(
            "GET /api/v2/system-logs/*/sources",
            "GET /api/v2/system-logs/*/chunks",
            "GET /api/v2/system-logs/chunks/*/text",
            "GET /api/v2/system-logs/gaps",
            "GET /api/v2/system-logs/crash-files",
            "GET /api/v2/system-logs/*/hcp",
            "GET /api/v2/system-logs/*/spike-data",
            "GET /api/v2/system-logs/health",
            "GET /api/v2/log-findings",
            "GET /api/v2/log-findings/chips",
            "GET /api/v2/log-findings/coverage",
            "GET /api/v2/log-findings/budget",
            "GET /api/v2/log-findings/pipeline",
            "GET /api/v2/log-findings/retention",
            "GET /api/v2/log-findings/*",
            "GET /api/v2/log-templates",
            "GET /api/v2/log-templates/*",
            "GET /api/v2/log-suppressions",
            "GET /api/v2/log-findings/review-samples",
            "GET /api/v2/log-findings/review-samples/*",
            "GET /api/v2/log-findings/review-samples/*/result",
            "GET /api/v2/event-trigger/status",
            "GET /api/v2/event-trigger/event-retention",
            "GET /api/v2/event-trigger/pilot-measurement",
            "GET /api/v2/event-trigger/receiver-limits",
            "GET /api/v2/event-trigger/timing",
            "GET /api/v2/event-trigger/counter-retention",
            "GET /api/v2/event-trigger/silence-days");

    @Test
    void theTwoActionsAreRegisteredWithTheirRoles() {
        var registry = new ActionRegistry();
        assertEquals("system_log_read", ActionRegistry.SYSTEM_LOG_READ);
        assertEquals("system_log_read_unmasked", ActionRegistry.SYSTEM_LOG_READ_UNMASKED);
        assertEquals(Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER),
                registry.find(ActionRegistry.SYSTEM_LOG_READ).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.SYSTEM_LOG_READ_UNMASKED).orElseThrow().requiredRoleTokens());
        assertTrue(registry.find(ActionRegistry.SYSTEM_LOG_READ).orElseThrow().consoleSubmittable());
    }

    @Test
    void everyRouteMappedToSystemLogReadIsAllowlistedAndNoRouteMapsToTheUnmaskedAction() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        for (String route : ROUTES.keySet()) {
            String[] parts = route.split(" ", 2);
            assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, parts[0], parts[1]), route);
        }
        // Reads only: nothing resolves for a write on the same paths.
        assertNull(method.invoke(interceptor, "POST", BASE + "/dev-1/sources"));
        assertNull(method.invoke(interceptor, "DELETE", BASE + "/chunks/chunk-1/text"));
        // No route count is pinned: every route mapped to the action must be in EXPECTED_READ_ROUTES (adding a read route is
        // adding one line there) and every listed route must still be mapped.
        var mapped = SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.entrySet().stream()
                .filter(e -> ActionRegistry.SYSTEM_LOG_READ.equals(e.getValue()))
                .map(Map.Entry::getKey).collect(java.util.stream.Collectors.toCollection(java.util.TreeSet::new));
        var unexpected = new java.util.TreeSet<>(mapped);
        unexpected.removeAll(EXPECTED_READ_ROUTES);
        assertTrue(unexpected.isEmpty(), "routes mapped to system_log_read but not in the allowlist: " + unexpected);
        var missing = new java.util.TreeSet<>(EXPECTED_READ_ROUTES);
        missing.removeAll(mapped);
        assertTrue(missing.isEmpty(), "allowlisted routes no longer mapped to system_log_read: " + missing);
        assertTrue(mapped.stream().allMatch(r -> r.startsWith("GET ")), "only reads share the action: " + mapped);
        assertTrue(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.values().stream()
                .noneMatch(ActionRegistry.SYSTEM_LOG_READ_UNMASKED::equals));
    }

    @Test
    void operatorAndAboveAndAiviewMayReadAndTheOtherRolesMayNot() throws Exception {
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN,
                RoleToken.REPLAY_VIEWER}) {
            for (String route : ROUTES.keySet()) {
                String[] parts = route.split(" ", 2);
                assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(parts[1]),
                        new MockHttpServletResponse(), new Object()), role + " " + route);
            }
        }
        for (String role : new String[] {RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN,
                RoleToken.COMPLIANCE_ADMIN}) {
            for (String route : ROUTES.keySet()) {
                String[] parts = route.split(" ", 2);
                var response = new MockHttpServletResponse();
                assertFalse(interceptor(role, false).preHandle(request(parts[1]), response, new Object()), role + " " + route);
                assertEquals(403, response.getStatus(), role + " " + route);
            }
        }
    }

    private static MockHttpServletRequest request(String path) {
        var request = new MockHttpServletRequest("GET", path);
        request.setServletPath(path);
        request.setCookies(new jakarta.servlet.http.Cookie("ui2_session", "synthetic-cookie"));
        request.addHeader("Origin", "https://example.invalid");
        return request;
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
