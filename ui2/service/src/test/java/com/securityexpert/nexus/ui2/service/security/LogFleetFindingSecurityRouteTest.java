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
 * The fleet log findings route: one GET of the existing action {@code system_log_read} (the literal segment falls under the
 * {@code /api/v2/log-templates/*} mapping, so no new mapping and no new action), aiview included, no write verb resolves.
 */
class LogFleetFindingSecurityRouteTest {
    private static final String ROUTE = "/api/v2/log-templates/fleet-findings";

    @Test
    void theRouteMapsToTheExistingReadActionAndNoWriteResolves() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        assertEquals(ActionRegistry.SYSTEM_LOG_READ, method.invoke(interceptor, "GET", ROUTE));
        for (String verb : new String[] {"POST", "PUT", "PATCH", "DELETE", "HEAD"}) assertNull(method.invoke(interceptor, verb, ROUTE), verb);
    }

    @Test
    void systemLogReadRolesMayReadAndTheOtherRolesAndAnAnonymousCallerMayNot() throws Exception {
        for (String role : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER}) {
            assertTrue(interceptor(role, role.equals(RoleToken.REPLAY_VIEWER)).preHandle(request(true), new MockHttpServletResponse(),
                    new Object()), role);
        }
        for (String role : new String[] {RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN, RoleToken.COMPLIANCE_ADMIN}) {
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
