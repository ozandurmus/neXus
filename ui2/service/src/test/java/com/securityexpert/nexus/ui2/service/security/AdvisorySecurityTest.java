package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.*;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/** Route mapping of the advisory read and ingest routes (ADVISORY_MATCHING_CONTRACT.md sections 4 and 8). */
class AdvisorySecurityTest {
    @Test void theThreeReadRoutesResolveToTheLifecycleReadAction() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        Method resolve = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        resolve.setAccessible(true);
        assertEquals(resolve.invoke(interceptor, "GET", "/api/v2/lifecycle"), ActionRegistry.DEVICE_READ);
        for (String path : List.of("/api/v2/lifecycle/advisories", "/api/v2/lifecycle/advisories/paloalto:CVE-2026-0001",
                "/api/v2/lifecycle/advisories/cisco:cisco-sa-example", "/api/v2/lifecycle/advisory-sources")) {
            assertEquals(ActionRegistry.DEVICE_READ, resolve.invoke(interceptor, "GET", path), path);
        }
        // The one write is the fix-rule decision (contract A.9); nothing else but GET is mapped under the advisory paths.
        for (String method : List.of("POST", "PUT", "DELETE")) {
            assertNull(resolve.invoke(interceptor, method, "/api/v2/lifecycle/advisories"), method);
            assertNull(resolve.invoke(interceptor, method, "/api/v2/lifecycle/advisories/paloalto:CVE-2026-0001"), method);
        }
        for (String method : List.of("PUT", "DELETE", "GET")) {
            assertNotEquals(ActionRegistry.ADVISORY_FIX_RULE_DECIDE,
                    resolve.invoke(interceptor, method, "/api/v2/lifecycle/advisories/checkpoint:CVE-2026-90002/fix-rule-decision"), method);
        }
    }

    @Test void theFixRuleDecisionIsItsOwnActionForTheSecurityAdminOnly() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        Method resolve = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        resolve.setAccessible(true);
        assertEquals(ActionRegistry.ADVISORY_FIX_RULE_DECIDE,
                resolve.invoke(interceptor, "POST", "/api/v2/lifecycle/advisories/checkpoint:CVE-2026-90002/fix-rule-decision"));
        var action = new ActionRegistry().find(ActionRegistry.ADVISORY_FIX_RULE_DECIDE).orElseThrow();
        assertTrue(action.consoleSubmittable());
        assertEquals(java.util.Set.of(com.securityexpert.nexus.ui2.platform.RoleToken.SECURITY_ADMIN), action.requiredRoleTokens(),
                "security_admin only: not operation_admin, not the replay viewer");
    }

    @Test void theLifecycleSourceIngestRoutesAreExplicitlyUngatedForTheKnownSourceOnly() {
        assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/lifecycle-sources/cisco_eol"));
        assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/lifecycle-sources/cisco_eol/complete"));
        assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/lifecycle-sources/checkpoint_lifecycle"));
        assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/lifecycle-sources/paloalto_eol/complete"));
        assertFalse(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/lifecycle-sources/fortinet_eol"));
        assertFalse(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /api/v2/lifecycle/catalog/vendor-page"));
        assertEquals(ActionRegistry.LIFECYCLE_CATALOG_WRITE, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.get("POST /api/v2/lifecycle/catalog/vendor-page"));
        assertEquals(ActionRegistry.DEVICE_READ, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.get("GET /api/v2/lifecycle/catalog-sources"));
    }

    @Test void theIngestRoutesAreExplicitlyUngatedForEachKnownSourceOnly() {
        for (String source : List.of("paloalto", "fortinet", "cisco", "cisa_kev", "checkpoint")) {
            assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/advisories/" + source), source);
            assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/advisories/" + source + "/complete"), source);
        }
        assertFalse(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/advisories/infoblox"));
        assertFalse(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("GET /internal/advisories/paloalto"));
        assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/machine-session"));
        assertEquals(12 + 10 + 6 + 3 + 3 + 4, SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.size(), "two lifecycle-source ingest routes per online source, the three SAML handshake routes, the three script-run broker routes and GET/HEAD /livez and /readyz");
        for (String probe : List.of("GET /livez", "HEAD /livez", "GET /readyz", "HEAD /readyz")) {
            assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains(probe), probe);
        }
        for (String path : List.of("start", "finish", "abort")) {
            assertTrue(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES.contains("POST /internal/script-runs/" + path), path);
        }
    }

    @Test void theScriptRunBrokerRoutesAreServedOnTheInternalPortOnly() {
        for (String path : List.of("/internal/script-runs/start", "/internal/script-runs/finish", "/internal/script-runs/abort")) {
            assertTrue(MachinePortConfiguration.internalPortAllows("POST", path), path);
            assertFalse(MachinePortConfiguration.internalPortAllows("GET", path), path);
        }
        assertFalse(MachinePortConfiguration.internalPortAllows("POST", "/internal/script-runs/body"));
    }

    @Test void anIngestRouteReachesItsOwnTokenCheckAndAnUnknownSourceIsRefused() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE, SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES);
        for (String path : List.of("/internal/advisories/paloalto", "/internal/advisories/cisa_kev/complete")) {
            HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
            Mockito.when(request.getMethod()).thenReturn("POST");
            Mockito.when(request.getServletPath()).thenReturn(path);
            assertTrue(interceptor.preHandle(request, Mockito.mock(HttpServletResponse.class), null), path);
        }
        HttpServletRequest unknown = Mockito.mock(HttpServletRequest.class);
        HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
        StringWriter body = new StringWriter();
        Mockito.when(unknown.getMethod()).thenReturn("POST");
        Mockito.when(unknown.getServletPath()).thenReturn("/internal/advisories/infoblox");
        Mockito.when(response.getWriter()).thenReturn(new PrintWriter(body));
        assertFalse(interceptor.preHandle(unknown, response, null));
        Mockito.verify(response).setStatus(403);
        assertTrue(body.toString().contains("ACTION_MAPPING_REQUIRED"));
    }
}
