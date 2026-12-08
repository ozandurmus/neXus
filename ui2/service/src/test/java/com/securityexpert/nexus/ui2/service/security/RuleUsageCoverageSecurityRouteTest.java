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
 * The rule-day coverage route (ledger step L6): one GET of the existing action {@code policy_read} (the roles that read policy,
 * aiview included), nothing else; any other role and an anonymous caller are refused, and no write verb resolves to an action.
 */
class RuleUsageCoverageSecurityRouteTest {
    private static final String ROUTE = "/api/v2/policy/policies/policy-1/rule-usage-coverage";

    @Test
    void theRouteMapsToPolicyReadOnlyAndNoWriteVerbResolves() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        assertEquals(ActionRegistry.POLICY_READ, method.invoke(interceptor, "GET", ROUTE));
        for (String verb : new String[] {"POST", "PUT", "PATCH", "DELETE"}) assertNull(method.invoke(interceptor, verb, ROUTE), verb);
        assertEquals(Set.of("GET /api/v2/policy/policies/*/rule-usage-coverage"), SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.keySet().stream()
                .filter(k -> k.contains("rule-usage-coverage")).collect(java.util.stream.Collectors.toSet()), "the allowlisted routes");
        // Module structure step 2 (contract section 4.4): the policy read roles.
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.POLICY_ENGINEER, RoleToken.COMPLIANCE_ADMIN, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER),
            new ActionRegistry().find(ActionRegistry.POLICY_READ).orElseThrow().requiredRoleTokens());
    }

    @Test
    void thePolicyReadRolesMayReadAndEveryOtherRoleAndAnAnonymousCallerMayNot() throws Exception {
        for (String role : new String[] {RoleToken.SECURITY_ADMIN, RoleToken.POLICY_ENGINEER, RoleToken.COMPLIANCE_ADMIN,
                RoleToken.VIEWER, RoleToken.REPLAY_VIEWER}) {
            assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(true), new MockHttpServletResponse(), new Object()), role);
        }
        for (String role : new String[] {RoleToken.ONBOARDING_ADMIN, RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.BACKUP_ADMIN}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, false).preHandle(request(true), response, new Object()), role);
            assertEquals(403, response.getStatus(), role);
        }
        var response = new MockHttpServletResponse();
        assertFalse(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request(false), response, new Object()));
        assertEquals(401, response.getStatus());
    }

    private static MockHttpServletRequest request(boolean withSession) {
        var request = new MockHttpServletRequest("GET", ROUTE);
        request.setServletPath(ROUTE);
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
