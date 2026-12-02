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
 * The fleet rare-events routes (design section 9): two GET reads of the one existing action {@code system_log_read} (operator
 * and above, aiview included, so the aiview action set is unchanged), nothing else. There is no write route.
 */
class LogTemplateSecurityRouteTest {
    private static final String BASE = "/api/v2/log-templates";
    private static final String ID = "t" + "a".repeat(31);
    private static final List<String> READS = List.of(BASE, BASE + "/" + ID);

    @Test
    void bothRoutesMapToTheExistingReadActionAndNoWriteResolves() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        for (String route : READS) assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, "GET", route), route);
        for (String verb : new String[] {"POST", "PUT", "PATCH", "DELETE"}) {
            for (String route : READS) assertNull(method.invoke(interceptor, verb, route), verb + " " + route);
        }
        assertEquals(Set.of("GET " + BASE, "GET " + BASE + "/*"), SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.keySet().stream()
                .filter(k -> k.contains("/api/v2/log-templates")).collect(java.util.stream.Collectors.toSet()), "the allowlisted routes");
        assertTrue(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.keySet().stream().filter(k -> k.contains("/api/v2/log-templates"))
                .allMatch(k -> k.startsWith("GET ")), "only reads are mapped");
        assertEquals(Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER),
                new ActionRegistry().find(ActionRegistry.SYSTEM_LOG_READ).orElseThrow().requiredRoleTokens());
    }

    @Test
    void operatorAndAboveAndAiviewMayReadAndTheOtherRolesAndAnAnonymousCallerMayNot() throws Exception {
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER}) {
            for (String route : READS) {
                assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(route, true),
                        new MockHttpServletResponse(), new Object()), role + " " + route);
            }
        }
        for (String role : new String[] {RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN, RoleToken.COMPLIANCE_ADMIN}) {
            for (String route : READS) {
                var response = new MockHttpServletResponse();
                assertFalse(interceptor(role, false).preHandle(request(route, true), response, new Object()), role + " " + route);
                assertEquals(403, response.getStatus(), role + " " + route);
            }
        }
        for (String route : READS) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request(route, false), response, new Object()), route);
            assertEquals(401, response.getStatus(), "unauthenticated " + route);
        }
    }

    private static MockHttpServletRequest request(String path, boolean withSession) {
        var request = new MockHttpServletRequest("GET", path);
        request.setServletPath(path);
        if (withSession) request.setCookies(new jakarta.servlet.http.Cookie("ui2_session", "synthetic-cookie"));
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
