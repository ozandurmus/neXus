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
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;

/**
 * The Script Executor permission (PO 2026-12-15, Mythos M-01): running a script, now or on a schedule, needs the selectively
 * granted {@code role:script_executor} or {@code role:security_admin}. {@code role:operator} (and {@code role:operation_admin})
 * alone no longer suffices; writing a script keeps its rule. Every bindable role is sent through the real gate
 * (GateChainInterceptor + GateChain + ActionRegistry) at the run route and at the write route.
 */
class ScriptExecutorPermissionGateTest {

    private static final String RUN = "/api/v2/scripts/synthetic-id-1/run";
    private static final String WRITE = "/api/v2/scripts";

    @Test
    void theRunActionAdmitsOnlyScriptExecutorAndSecurityAdmin() {
        var registry = new ActionRegistry();
        assertEquals(Set.of(RoleToken.SCRIPT_EXECUTOR, RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.SCRIPT_RUN).orElseThrow().requiredRoleTokens());
        // The write rule and the output download rule are not touched by the new permission.
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(ActionRegistry.SCRIPT_WRITE).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN),
                registry.find(ActionRegistry.SCRIPT_OUTPUT_READ).orElseThrow().requiredRoleTokens());
    }

    @Test
    void operatorWithoutThePermissionIsRefusedWith403AndEveryHolderIsAdmitted() throws Exception {
        List<String> wrong = new ArrayList<>();
        for (String role : RoleToken.bindable()) {
            var response = new MockHttpServletResponse();
            boolean passed = interceptor(role).preHandle(request("POST", RUN), response, new Object());
            boolean admitted = role.equals(RoleToken.SCRIPT_EXECUTOR) || role.equals(RoleToken.SECURITY_ADMIN);
            if (passed != admitted || (!admitted && response.getStatus() != 403)) {
                wrong.add(role + " passed=" + passed + " status=" + response.getStatus());
            }
        }
        assertEquals(List.of(), wrong);
    }

    @Test
    void anOperatorHoldingTheGrantOnTopOfOperatorIsAdmittedAndWithoutItIsNot() throws Exception {
        // A user with role:operator plus the grant: the gate asks "any of the admitted tokens", and the grant is one.
        assertTrue(interceptorHolding(Set.of(RoleToken.OPERATOR, RoleToken.SCRIPT_EXECUTOR))
                .preHandle(request("POST", RUN), new MockHttpServletResponse(), new Object()));
        var response = new MockHttpServletResponse();
        assertFalse(interceptorHolding(Set.of(RoleToken.OPERATOR)).preHandle(request("POST", RUN), response, new Object()));
        assertEquals(403, response.getStatus());
    }

    @Test
    void theGrantDoesNotWidenWritingAScript() throws Exception {
        var response = new MockHttpServletResponse();
        assertFalse(interceptor(RoleToken.SCRIPT_EXECUTOR).preHandle(request("POST", WRITE), response, new Object()));
        assertEquals(403, response.getStatus());
        assertTrue(interceptor(RoleToken.SECURITY_ADMIN).preHandle(request("POST", WRITE), new MockHttpServletResponse(), new Object()));
    }

    @Test
    void theGrantIsBindableButIsNotOneOfTheNineRatifiedModuleRoles() {
        assertEquals(9, RoleToken.values().length);
        assertFalse(Arrays.asList(RoleToken.values()).contains(RoleToken.SCRIPT_EXECUTOR));
        assertTrue(Arrays.asList(RoleToken.bindable()).contains(RoleToken.SCRIPT_EXECUTOR));
        assertEquals(RoleToken.values().length + 1, RoleToken.bindable().length);
        assertEquals("role:script_executor", RoleToken.SCRIPT_EXECUTOR);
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
        return interceptorHolding(Set.of(role));
    }

    private static GateChainInterceptor interceptorHolding(Set<String> held) {
        Instant now = Instant.now();
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluate(anyString(), any(), any())).thenReturn(denied);
        for (String role : held) {
            when(rbac.evaluate(eq("synthetic-actor"), eq(Optional.of(role)), any())).thenReturn(permitted);
        }
        when(rbac.evaluate(anyString(), eq(Optional.empty()), any())).thenReturn(new RbacEvaluator.Decision(
                AuthzOutcome.NO_APPLICABLE_AUTHORITY, Optional.empty(), Optional.empty(), Optional.empty()));
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).stream().anyMatch(held::contains) ? permitted : denied);
        when(sessions.findBySessionId(anyString(), any())).thenReturn(Optional.of(new SessionRecord(
                SessionHasher.hash("synthetic-cookie"), "synthetic-actor", "synthetic-csrf", SessionState.ACTIVE,
                now, now, now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(),
                false)));
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, mock(AuthzDecisionRepository.class));
        return new GateChainInterceptor(gate, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE, Set.of());
    }
}
