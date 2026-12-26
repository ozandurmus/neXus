package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.platform.RouteKind;
import com.securityexpert.nexus.ui2.service.security.RouteAuthorizationDecisionTableTest.Fixture;
import com.securityexpert.nexus.ui2.service.security.RouteAuthorizationDecisionTableTest.Kind;
import com.securityexpert.nexus.ui2.service.security.RouteAuthorizationDecisionTableTest.Route;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Module structure step 3 (docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 3.3 and 6.2): {@link RouteActionGate}
 * refuses a request to a domain route of a module the actor holds no entitlement to with
 * {@code 403 {"error":"MODULE_ACCESS_DENIED","module":"<id>"}} before the controller runs, carries no entity payload, and
 * leaves the refused {@code authz_decisions} row. Every one of the nine roles is swept over every domain route of the route
 * map, against the ratified matrix of section 4.4; the aiview persona (a masked human session and the machine session) is
 * entitled to all four modules and is never refused on a module ground.
 */
class ModuleAccessDeniedGateTest {

    /** The ratified matrix (contract section 4.4, with the R-4 onboarding_admin policy entitlement the derivation yields). */
    private static final Map<String, Set<ProductModuleId>> MATRIX = new LinkedHashMap<>();
    static {
        Set<ProductModuleId> all4 = Set.copyOf(ProductModuleId.activeBusinessModules());
        MATRIX.put(RoleToken.SECURITY_ADMIN, all4);
        MATRIX.put(RoleToken.VIEWER, all4);
        MATRIX.put(RoleToken.REPLAY_VIEWER, all4);
        MATRIX.put(RoleToken.POLICY_ENGINEER, Set.of(ProductModuleId.POLICY));
        MATRIX.put(RoleToken.OPERATION_ADMIN, Set.of(ProductModuleId.INVENTORY, ProductModuleId.OPERATIONS));
        MATRIX.put(RoleToken.OPERATOR, Set.of(ProductModuleId.INVENTORY, ProductModuleId.OPERATIONS));
        MATRIX.put(RoleToken.ONBOARDING_ADMIN, Set.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY));
        MATRIX.put(RoleToken.COMPLIANCE_ADMIN, Set.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY));
        MATRIX.put(RoleToken.BACKUP_ADMIN, Set.of(ProductModuleId.RECOVERY));
    }

    private final Fixture fixture = new Fixture();
    private final RouteActionGate gate = SecurityWebMvcConfig.routeGate(fixture.gateChain, fixture.identityResolver,
            fixture.roleTokenResolver);

    private static Route concrete(String routeKey) {
        String[] parts = routeKey.split(" ", 2);
        return new Route(parts[0], parts[1].replace("*", "synthetic-ref"), false);
    }

    private Kind kind(String name) {
        return fixture.kinds.stream().filter(k -> k.name().equals(name)).findFirst().orElseThrow();
    }

    private RouteActionGate.Verdict decide(Kind kind, Route route) {
        MockHttpServletRequest request = RouteAuthorizationDecisionTableTest.requestFor(kind, route, fixture);
        fixture.authzRows.clear();
        return gate.decide(request, false);
    }

    private static Map<String, Object> deniedBody(ProductModuleId module) {
        return Map.of("error", "MODULE_ACCESS_DENIED", "module", module.wire());
    }

    private static boolean isModuleDenial(RouteActionGate.Verdict verdict) {
        return !verdict.permitted() && verdict.body() instanceof Map<?, ?> body && "MODULE_ACCESS_DENIED".equals(body.get("error"));
    }

    /** The domain routes the sweep covers, each with the placement the gate resolves its concrete path to. */
    private List<Route> domainRoutes() {
        List<Route> routes = new ArrayList<>();
        for (var entry : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            if (entry.getValue().kind() == RouteKind.DOMAIN) routes.add(concrete(entry.getKey()));
        }
        return routes;
    }

    private ProductModuleMapping.Placement resolved(Route route) {
        return ProductModuleMapping.placementOf(gate.routeKeyFor(route.method(), route.path()));
    }

    @Test
    void everyRoleIsRefusedWithModuleAccessDeniedOnEveryDomainRouteOfAModuleItDoesNotHold() {
        List<Route> routes = domainRoutes();
        assertTrue(routes.size() > 250, "the sweep must cover the domain routes of the route map, got " + routes.size());
        List<String> wrong = new ArrayList<>();
        int denials = 0;
        for (String role : RoleToken.values()) {
            Kind kind = kind(role.replace("role:", "role-"));
            Set<ProductModuleId> entitled = MATRIX.get(role);
            for (Route route : routes) {
                var placement = resolved(route);
                if (placement == null || placement.kind() != RouteKind.DOMAIN) continue;
                // The reserved change module has no entitlement to hold: its own action decides (tested below).
                if (placement.module() == ProductModuleId.CHANGE) continue;
                var verdict = decide(kind, route);
                if (entitled.contains(placement.module())) {
                    if (isModuleDenial(verdict)) wrong.add(role + " " + route.label() + " refused as module denied but is entitled");
                    continue;
                }
                denials++;
                if (verdict.permitted()) {
                    wrong.add(role + " " + route.label() + " permitted without entitlement to " + placement.module().wire());
                } else if (verdict.status() != 403 || !deniedBody(placement.module()).equals(verdict.body())) {
                    wrong.add(role + " " + route.label() + " -> " + verdict.status() + " " + verdict.body());
                } else if (fixture.authzRows.isEmpty() || !fixture.authzRows.get(0).endsWith(":DENIED")) {
                    wrong.add(role + " " + route.label() + " left no refused authz_decisions row: " + fixture.authzRows);
                }
            }
        }
        assertEquals(List.of(), wrong);
        assertTrue(denials > 1000, "the sweep must exercise the refusals, got " + denials);
    }

    @Test
    void theRuleListReadIsHeldByItsActionAloneAndNeverRefusedOnAModuleGround() {
        var route = concrete("POST /api/v2/change/rule-lists/resolve");
        var admitted = Set.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER);
        for (String role : RoleToken.values()) {
            var verdict = decide(kind(role.replace("role:", "role-")), route);
            assertEquals(admitted.contains(role), verdict.permitted(), role);
            assertFalse(isModuleDenial(verdict), role);
        }
        assertTrue(decide(kind("machine-replay-viewer"), route).permitted(), "the aiview machine session may resolve");
    }

    @Test
    void theSingleModuleRolesAreRefusedOnEveryOtherModuleByName() {
        for (var single : Map.of(RoleToken.POLICY_ENGINEER, ProductModuleId.POLICY,
                RoleToken.BACKUP_ADMIN, ProductModuleId.RECOVERY).entrySet()) {
            Kind kind = kind(single.getKey().replace("role:", "role-"));
            for (ProductModuleId other : ProductModuleId.activeBusinessModules()) {
                if (other == single.getValue()) continue;
                int checked = 0;
                for (Route route : domainRoutes()) {
                    var placement = resolved(route);
                    if (placement == null || placement.module() != other) continue;
                    var verdict = decide(kind, route);
                    assertEquals(403, verdict.status(), single.getKey() + " " + route.label());
                    assertEquals(deniedBody(other), verdict.body(), single.getKey() + " " + route.label());
                    checked++;
                }
                assertTrue(checked > 0, "no domain route of " + other.wire());
            }
        }
    }

    @Test
    void aRefusalCarriesNoEntityPayloadAndOnlyNamesTheModule() {
        var route = domainRoutes().stream().filter(r -> resolved(r).module() == ProductModuleId.POLICY).findFirst().orElseThrow();
        var verdict = decide(kind("role-backup_admin"), route);
        assertFalse(verdict.permitted());
        assertEquals(Map.of("error", "MODULE_ACCESS_DENIED", "module", "policy"), verdict.body());
        assertTrue(verdict.attributes().isEmpty());
    }

    @Test
    void anEntitledRoleKeepsTheActionsOwnRefusalWhenItLacksTheAction() {
        // viewer is entitled to inventory but may not register a device: the action refusal stays, not a module denial.
        var route = concrete("POST /devices/add-single");
        var verdict = decide(kind("role-viewer"), route);
        assertFalse(verdict.permitted());
        assertEquals(403, verdict.status());
        assertEquals("ACTION_REFUSED", ((Map<?, ?>) verdict.body()).get("error"));
        assertEquals(ActionRegistry.DEVICE_REGISTER, ((Map<?, ?>) verdict.body()).get("action_id"));
    }

    @Test
    void shellRoutesAndTheCapabilityProbeAreNeverRefusedOnAModuleGround() {
        List<String> wrong = new ArrayList<>();
        for (var entry : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            if (entry.getValue().kind() == RouteKind.DOMAIN) continue;
            Route route = concrete(entry.getKey());
            for (String role : RoleToken.values()) {
                if (isModuleDenial(decide(kind(role.replace("role:", "role-")), route))) wrong.add(role + " " + route.label());
            }
        }
        assertEquals(List.of(), wrong);
        // The probe lists eight roles (every role but policy_engineer): each is permitted, and it grants no module.
        for (String role : RoleToken.values()) {
            if (role.equals(RoleToken.POLICY_ENGINEER)) continue;
            assertTrue(decide(kind(role.replace("role:", "role-")), concrete("GET /api/v2/sanitize/jobs")).permitted(), role);
        }
    }

    @Test
    void theAiviewSweepNeverRefusesAnAiviewSessionOnAModuleGround() {
        // aiview is entitled to all four modules: the masked human session and the read-only machine session.
        for (String name : List.of("role-replay_viewer", "machine-replay-viewer")) {
            Kind kind = kind(name);
            for (Route route : domainRoutes()) {
                boolean read = route.method().equals("GET") || route.method().equals("HEAD");
                if (!read && name.startsWith("machine")) continue;
                var verdict = decide(kind, route);
                assertFalse(isModuleDenial(verdict), name + " " + route.label() + " " + verdict.body());
            }
        }
        // And every domain GET of the four modules answers the aiview human session with a permit or the action's own refusal.
        int permitted = 0;
        for (Route route : domainRoutes()) {
            if (!route.method().equals("GET")) continue;
            if (decide(kind("role-replay_viewer"), route).permitted()) permitted++;
        }
        assertTrue(permitted > 50, "the aiview persona reads the four modules, got " + permitted);
    }

    @Test
    void theRootIdentityIsNeverRefusedOnAModuleGround() {
        for (Route route : domainRoutes()) {
            assertFalse(isModuleDenial(decide(kind("root"), route)), route.label());
        }
    }

    @Test
    void anAuthenticatedIdentityWithNoRoleHoldsNoModule() {
        for (ProductModuleId module : ProductModuleId.activeBusinessModules()) {
            var route = domainRoutes().stream().filter(r -> resolved(r).module() == module).findFirst().orElseThrow();
            var verdict = decide(kind("no-role"), route);
            assertEquals(deniedBody(module), verdict.body(), module.wire());
        }
    }

    @Test
    void theModuleCheckNeverTurnsASessionFailureIntoAModuleDenial() {
        var route = domainRoutes().get(0);
        for (String name : List.of("anonymous", "unknown-cookie", "expired", "revoked")) {
            var verdict = decide(kind(name), route);
            assertEquals(401, verdict.status(), name);
            assertNotEquals("MODULE_ACCESS_DENIED", ((Map<?, ?>) verdict.body()).get("error"), name);
        }
    }

    @Test
    void aStaleOrUnboundRoleBindingKeepsTheActionRefusalBecauseItIsNotAModuleDenial() {
        Instant now = Instant.now();
        SessionRepository sessions = mock(SessionRepository.class);
        when(sessions.findBySessionId(anyString(), any(Instant.class))).thenReturn(Optional.of(new SessionRecord(
                SessionHasher.hash("cookie-stale"), "actor-stale", "csrf", SessionState.ACTIVE, now.minusSeconds(60), now,
                now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), false)));
        AuthzDecisionRepository decisions = mock(AuthzDecisionRepository.class);
        when(decisions.insert(anyString(), anyString(), anyString(), any(), any(), any(), any(), any())).thenReturn(7L);
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var notEvaluated = new RbacEvaluator.Decision(AuthzOutcome.AUTHZ_NOT_EVALUATED, Optional.of("ui2_local"),
                Optional.of("actor_group_set_stale"), Optional.empty());
        when(rbac.evaluate(anyString(), any(), any(Instant.class))).thenReturn(notEvaluated);
        when(rbac.evaluateAny(anyString(), any(), any(Instant.class))).thenReturn(notEvaluated);
        var chain = new GateChain(sessions, new ActionRegistry(false), rbac, decisions);
        var request = new GateRequest("GET", Optional.of("cookie-stale"), Optional.empty(), Optional.empty(),
                ActionRegistry.POLICY_READ, Optional.empty(), ProductModuleId.POLICY);

        var outcome = (GateOutcome.Refused) chain.evaluate(request, now);

        assertEquals(403, outcome.httpStatus());
        assertEquals("ACTION_REFUSED", outcome.body().get("error"));
        assertEquals(7L, outcome.body().get("decision_id"));
        // The same chain without a module (a shell route or the probe) is the action refusal too.
        var withoutModule = new GateRequest("GET", Optional.of("cookie-stale"), Optional.empty(), Optional.empty(),
                ActionRegistry.POLICY_READ, Optional.empty());
        assertEquals("ACTION_REFUSED", ((GateOutcome.Refused) chain.evaluate(withoutModule, now)).body().get("error"));
    }

    @Test
    void aModuleCheckThatCannotBeEvaluatedFailsClosedToTheActionRefusal() {
        Instant now = Instant.now();
        SessionRepository sessions = mock(SessionRepository.class);
        when(sessions.findBySessionId(anyString(), any(Instant.class))).thenReturn(Optional.of(new SessionRecord(
                SessionHasher.hash("cookie-x"), "actor-x", "csrf", SessionState.ACTIVE, now.minusSeconds(60), now,
                now.plusSeconds(600), now.plusSeconds(1800), Optional.empty(), Optional.empty(), Optional.empty(), false)));
        AuthzDecisionRepository decisions = mock(AuthzDecisionRepository.class);
        when(decisions.insert(anyString(), anyString(), anyString(), any(), any(), any(), any(), any())).thenReturn(8L);
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.of("ui2_local"), Optional.of("actor_not_in_required_group"),
                Optional.empty());
        when(rbac.evaluateAny(anyString(), any(), any(Instant.class))).thenAnswer(call -> {
            Set<?> roles = call.getArgument(1);
            // the action's own role set is refused normally; the inventory union check blows up
            if (roles.contains(RoleToken.OPERATOR) && roles.contains(RoleToken.ONBOARDING_ADMIN)) throw new IllegalStateException("synthetic evaluation failure");
            return denied;
        });
        when(rbac.evaluate(anyString(), any(), any(Instant.class))).thenReturn(denied);
        var chain = new GateChain(sessions, new ActionRegistry(false), rbac, decisions);
        var request = new GateRequest("GET", Optional.of("cookie-x"), Optional.empty(), Optional.empty(),
                ActionRegistry.POLICY_READ, Optional.empty(), ProductModuleId.INVENTORY);

        var outcome = (GateOutcome.Refused) chain.evaluate(request, now);

        assertEquals(403, outcome.httpStatus());
        assertEquals("ACTION_REFUSED", outcome.body().get("error"));
    }

    @Test
    void theRouteKeyLookupIsTheActionLookup() {
        // The key the gate resolves a concrete path to names the action the map holds, for every mapped route.
        for (String key : ModuleRoutes.ACTION_ID_BY_ROUTE.keySet()) {
            Route route = concrete(key);
            String resolvedKey = gate.routeKeyFor(route.method(), route.path());
            assertTrue(resolvedKey != null, key);
            assertEquals(ModuleRoutes.ACTION_ID_BY_ROUTE.get(resolvedKey), gate.actionIdFor(route.method(), route.path()), key);
        }
        assertEquals(null, gate.routeKeyFor("GET", "/not-a-controller-route"));
        assertEquals(null, gate.actionIdFor("GET", "/not-a-controller-route"));
    }
}
