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
 * The log detection backtest route: one GET of the action {@code log_backtest_read} (its own mapping before the
 * {@code /api/v2/log-findings/*} one); operation_admin and security_admin only. Viewer, operator, the aiview persona (human and
 * machine session) and every other role are refused 403, an anonymous caller 401, and no write verb resolves.
 */
class LogBacktestSecurityRouteTest {
    private static final String ROUTE = "/api/v2/log-findings/backtest";

    @Test
    void theRouteMapsToTheExistingReadActionAndNoWriteResolves() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var method = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        method.setAccessible(true);
        assertEquals(ActionRegistry.LOG_BACKTEST_READ, method.invoke(interceptor, "GET", ROUTE));
        for (String verb : new String[] {"POST", "PUT", "PATCH", "DELETE", "HEAD"}) assertNull(method.invoke(interceptor, verb, ROUTE), verb);
    }

    @Test
    void onlyTheTwoAdministratorRolesMayRunTheBacktestAndAiviewAndViewerAreRefused() throws Exception {
        for (String role : new String[] {RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN}) {
            assertTrue(interceptor(role, false).preHandle(request(true), new MockHttpServletResponse(), new Object()), role);
        }
        for (String role : new String[] {RoleToken.VIEWER, RoleToken.OPERATOR, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN,
                RoleToken.COMPLIANCE_ADMIN}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(role, false).preHandle(request(true), response, new Object()), role);
            assertEquals(403, response.getStatus(), role);
        }
        for (boolean machine : new boolean[] {false, true}) {
            var response = new MockHttpServletResponse();
            assertFalse(interceptor(RoleToken.REPLAY_VIEWER, machine).preHandle(request(true), response, new Object()), "aiview " + machine);
            assertEquals(403, response.getStatus(), "aiview " + machine);
        }
        var response = new MockHttpServletResponse();
        assertFalse(interceptor(RoleToken.SECURITY_ADMIN, false).preHandle(request(false), response, new Object()));
        assertEquals(401, response.getStatus());
    }

    @Test
    void theActionIsRegisteredWithExactlyTheTwoAdministratorRoles() {
        var descriptor = new ActionRegistry().find(ActionRegistry.LOG_BACKTEST_READ).orElseThrow();
        assertEquals(Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN), descriptor.requiredRoleTokens());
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
