package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;

/**
 * {@code AG-J2} of the identity contract, extended by its Amendment A-2026-12-30: every route reachable on the read-only API port
 * passes the gate of that port with E2 and E3, nothing else is reachable there, and on every other port the account of a key means
 * nothing. {@link RouteAuthorizationDecisionTableTest} holds the unchanged decisions for people.
 */
class ReadOnlyApiGateTest {

    private static final int API_PORT = 18_087;
    private static final ReadOnlyApiCaller REAL = caller(true, Set.of(ReadOnlyApiRoutes.Feature.values()));
    private static final ReadOnlyApiCaller MASKED = caller(false, Set.of(ReadOnlyApiRoutes.Feature.values()));

    private final SessionRepository sessions = mock(SessionRepository.class);
    private final AuthzDecisionRepository decisions = mock(AuthzDecisionRepository.class);

    private static ReadOnlyApiCaller caller(boolean realNames, Set<ReadOnlyApiRoutes.Feature> features) {
        return new ReadOnlyApiCaller("account-1", "0123456789abcdef", realNames, features);
    }

    private RouteActionGate gate(Map<String, String> routes) {
        return new RouteActionGate(new GateChain(sessions, new ActionRegistry(), null, decisions), routes,
                SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES, null, null).withReadOnlyApiPort(API_PORT);
    }

    private static MockHttpServletRequest request(int port, String method, String path, Object caller) {
        var request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        request.setLocalPort(port);
        if (caller != null) request.setAttribute(ReadOnlyApiCaller.ATTRIBUTE, caller);
        return request;
    }

    private static String concrete(String path) {
        return path.replace("*", "id-1");
    }

    @Test
    void everyRouteOfTheServiceIsClosedOnTheApiPortExceptTheListedReads() {
        RouteActionGate gate = gate(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        Set<String> listed = new TreeSet<>(ReadOnlyApiRoutes.all().stream().map(ReadOnlyApiRoutes.Route::key).toList());
        Set<String> all = new TreeSet<>(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.keySet());
        all.addAll(SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES);
        assertTrue(all.containsAll(listed), "every listed route has an action of the map");
        Set<String> open = new TreeSet<>();
        for (String route : all) {
            String[] parts = route.split(" ", 2);
            var verdict = gate.decide(request(API_PORT, parts[0], concrete(parts[1]), REAL), false);
            if (verdict.permitted()) open.add(route);
            else assertEquals("API_ROUTE_NOT_ALLOWED", ((Map<?, ?>) verdict.body()).get("error"), route);
            assertFalse(gate.decide(request(API_PORT, parts[0], concrete(parts[1]), REAL), true).permitted(), "a static file: " + route);
        }
        assertEquals(listed, open);
        verifyNoInteractions(sessions, decisions);
    }

    /** The gate checks the feature again, from the account of the filter alone, and answers as for a route that is not listed. */
    @Test
    void aListedRouteOpensOnlyWithItsFeatureForGetAndHead() {
        RouteActionGate gate = gate(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        var unknown = gate.decide(request(API_PORT, "GET", "/unknown", REAL), false);
        for (var route : ReadOnlyApiRoutes.all()) {
            for (String method : List.of("GET", "HEAD")) {
                for (var feature : ReadOnlyApiRoutes.Feature.values()) {
                    var verdict = gate.decide(request(API_PORT, method, concrete(route.path()), caller(true, Set.of(feature))), false);
                    assertEquals(feature == route.feature(), verdict.permitted(), method + " " + route.path() + " " + feature);
                    if (!verdict.permitted()) assertEquals(unknown, verdict, route.path());
                }
                for (var nothing : java.util.Arrays.asList(Set.<ReadOnlyApiRoutes.Feature>of(), null)) {
                    assertEquals(unknown, gate.decide(request(API_PORT, method, concrete(route.path()), caller(true, nothing)), false));
                }
            }
        }
    }

    @Test
    void withoutTheAccountOfTheFilterNothingOpensNotEvenForASession() {
        RouteActionGate gate = gate(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        for (var route : ReadOnlyApiRoutes.all()) {
            for (Object caller : new Object[] {null, "real", Boolean.TRUE}) {
                var request = request(API_PORT, "GET", concrete(route.path()), caller);
                request.setCookies(new Cookie("ui2_session", "synthetic"));
                assertEquals(403, gate.decide(request, false).status(), route.path());
            }
        }
        verifyNoInteractions(sessions);
    }

    /** E2 and E3 run on this port: an action that is not in the registry, and one the console may not submit. */
    @Test
    void theActionOfAListedRouteMustExistAndBeSubmittable() {
        String notSubmittable = null;
        for (String action : new TreeSet<>(actionIds())) {
            if (!new ActionRegistry().find(action).orElseThrow().consoleSubmittable()) notSubmittable = action;
        }
        for (var route : ReadOnlyApiRoutes.all()) {
            Map<String, String> routes = new HashMap<>(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
            routes.put(route.key(), "no_such_action");
            var unknown = gate(routes).decide(request(API_PORT, "GET", concrete(route.path()), REAL), false);
            assertEquals(404, unknown.status());
            assertEquals("ACTION_UNKNOWN", ((Map<?, ?>) unknown.body()).get("error"));
            if (notSubmittable != null) {
                routes.put(route.key(), notSubmittable);
                assertEquals(403, gate(routes).decide(request(API_PORT, "GET", concrete(route.path()), REAL), false).status());
            }
        }
        GateChain chain = mock(GateChain.class);
        when(chain.refuseInadmissible(any())).thenReturn(java.util.Optional.of(new GateOutcome.Refused("E3", 403, Map.of("error", "E3"))));
        var refused = new RouteActionGate(chain, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE, Set.of(), null, null)
                .withReadOnlyApiPort(API_PORT).decide(request(API_PORT, "GET", "/devices", REAL), false);
        assertEquals(403, refused.status());
        assertEquals(Map.of("error", "E3"), refused.body());
    }

    private static Set<String> actionIds() {
        var registry = new ActionRegistry();
        Set<String> ids = new TreeSet<>();
        for (var field : ActionRegistry.class.getDeclaredFields()) {
            if (field.getType() != String.class || !java.lang.reflect.Modifier.isStatic(field.getModifiers())) continue;
            try {
                field.setAccessible(true);
                String id = (String) field.get(null);
                if (registry.find(id).isPresent()) ids.add(id);
            } catch (IllegalAccessException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
        return ids;
    }

    @Test
    void theVerdictCarriesTheActorAndMaskedAccountsAreMaskedLikeAiview() {
        RouteActionGate gate = gate(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        assertEquals(Map.of(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "api:account-1"),
                gate.decide(request(API_PORT, "GET", "/devices", REAL), false).attributes());
        assertEquals(Map.of(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "api:account-1",
                GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true),
                gate.decide(request(API_PORT, "GET", "/devices", MASKED), false).attributes());
    }

    @Test
    void onAnyOtherPortTheAccountOpensNothing() {
        RouteActionGate gate = gate(SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        RouteActionGate closed = new RouteActionGate(new GateChain(sessions, new ActionRegistry(), null, decisions),
                SecurityWebMvcConfig.ACTION_ID_BY_ROUTE, SecurityWebMvcConfig.EXPLICITLY_UNGATED_ROUTES, null, null);
        for (var route : ReadOnlyApiRoutes.all()) {
            for (int port : List.of(8080, 8086, API_PORT + 1)) {
                assertEquals(401, gate.decide(request(port, "GET", concrete(route.path()), REAL), false).status(), route.path());
            }
            assertEquals(401, closed.decide(request(API_PORT, "GET", concrete(route.path()), REAL), false).status(),
                    "no API port is configured");
        }
    }
}
