package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * {@code GET/PUT /api/v2/changes/settings} behind the gate: the read answers the value, its source, the range and
 * {@code can_write}; the write is security_admin only and never the aiview persona; a bad body is a 400 that names the
 * range and stores nothing; the same value is a no-op 200. The literal {@code settings} segment is its own route, not a
 * feed id. The audit row of a write is asserted against PostgreSQL in the integration-test class of the table.
 */
class ChangeFeedSettingsControllerTest {
    final FakeChangeFeedSettingsRepository stored = new FakeChangeFeedSettingsRepository().seeded();
    ChangeFeedSettingsController controller;
    String role;

    @BeforeEach
    void setUp() {
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        controller = new ChangeFeedSettingsController(
                new ChangeFeedSettingsService(stored, Clock.fixed(Instant.parse("2026-12-05T12:00:00Z"), ZoneOffset.UTC)),
                new ActionRegistry(), rbac);
    }

    private MockHttpServletRequest request(String roleToken, boolean replayViewer) {
        role = roleToken;
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + roleToken);
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> body(Object hours) {
        Map<String, Object> body = new HashMap<>();
        body.put("stale_after_hours", hours);
        return body;
    }

    @Test
    void theReadShapeIsTheValueItsSourceTheRangeAndCanWrite() {
        var admin = controller.read(request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, admin.getStatusCode().value());
        Map<String, Object> view = admin.getBody();
        assertEquals(48L, view.get("stale_after_hours"));
        assertEquals("DEFAULT", view.get("source"));
        assertEquals(48, view.get("default_hours"));
        assertEquals(6, view.get("min_hours"));
        assertEquals(720, view.get("max_hours"));
        assertEquals(true, view.get("can_write"));
        assertTrue(view.containsKey("updated_at"));
        assertEquals(false, controller.read(request(RoleToken.OPERATOR, false)).getBody().get("can_write"));
        assertEquals(false, controller.read(request(RoleToken.SECURITY_ADMIN, true)).getBody().get("can_write"), "aiview reads, never writes");
    }

    @Test
    void aValidWriteStoresAndAnswersTheNewViewAndTheSameValueIsAnOkNoOp() {
        var put = controller.write(body(72), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, put.getStatusCode().value());
        assertEquals(72L, put.getBody().get("stale_after_hours"));
        assertEquals("SETTING", put.getBody().get("source"));
        assertEquals(1, stored.writes);
        assertEquals("actor-" + RoleToken.SECURITY_ADMIN, stored.lastActor);
        var same = controller.write(body(72), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, same.getStatusCode().value());
        assertEquals(1, stored.writes, "the same value stores nothing");
        assertEquals(72L, controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody().get("stale_after_hours"));
    }

    @Test
    void theEdgesAreAcceptedAndWhatIsOutsideThemIsA400WithTheRangeInTheWords() {
        assertEquals(200, controller.write(body(6), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(200, controller.write(body(720), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        int writes = stored.writes;
        for (Object bad : new Object[] {5, 721, "abc", 12.5, null}) {
            // the service's refusal is turned into the 400 body by the controller's exception handler
            var thrown = assertThrows(ChangeFeedService.RefusedException.class,
                    () -> controller.write(body(bad), request(RoleToken.SECURITY_ADMIN, false)), String.valueOf(bad));
            var refused = controller.refused(thrown);
            assertEquals(400, refused.getStatusCode().value(), String.valueOf(bad));
            assertEquals("CHANGE_FEED_SETTINGS_INVALID", refused.getBody().get("code"));
            assertTrue(String.valueOf(refused.getBody().get("message")).contains("6 to 720"), "the range is in the words");
        }
        assertEquals(writes, stored.writes);
    }

    @Test
    void theReadShapeCarriesTheThreeRangeValuesTheirDefaultsBoundsAndSource() {
        Map<String, Object> view = controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody();
        assertEquals(24L, view.get("default_range_hours"));
        assertEquals(31L, view.get("max_range_days"));
        assertEquals(7L, view.get("failure_lookback_days"));
        assertEquals("DEFAULT", view.get("range_source"));
        assertEquals(Map.of("default_range_hours", 24, "max_range_days", 31, "failure_lookback_days", 7), view.get("range_defaults"));
        assertEquals(Map.of("default_range_hours", 1, "max_range_days", 1, "failure_lookback_days", 1), view.get("range_min"));
        assertEquals(Map.of("default_range_hours", 168, "max_range_days", 31, "failure_lookback_days", 31), view.get("range_max"));
        // the masked persona reads the same numbers (they name no device and no person)
        assertEquals(24L, controller.read(request(RoleToken.SECURITY_ADMIN, true)).getBody().get("default_range_hours"));
    }

    @Test
    void aWriteOfTheRangeKeysStoresAnySubsetKeepsTheRestAndTheSameValuesAreAnOkNoOp() {
        var put = controller.write(Map.of("default_range_hours", 6, "max_range_days", 7), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, put.getStatusCode().value());
        assertEquals(6L, put.getBody().get("default_range_hours"));
        assertEquals(7L, put.getBody().get("max_range_days"));
        assertEquals(7L, put.getBody().get("failure_lookback_days"));
        assertEquals(48L, put.getBody().get("stale_after_hours"));
        assertEquals("SETTING", put.getBody().get("range_source"));
        assertEquals(1, stored.writes);
        assertEquals(200, controller.write(Map.of("failure_lookback_days", 31), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(6L, controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody().get("default_range_hours"));
        int writes = stored.writes;
        assertEquals(200, controller.write(Map.of("default_range_hours", 6), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(writes, stored.writes);
    }

    @Test
    void theRangeBoundsAreRefusedWithTheRangeInTheWordsAndACrossFieldClashWithBothNumbers() {
        Map<String, Integer[]> bad = Map.of("default_range_hours", new Integer[] {0, 169}, "max_range_days", new Integer[] {0, 32},
                "failure_lookback_days", new Integer[] {0, 32});
        for (var entry : bad.entrySet()) {
            for (Integer value : entry.getValue()) {
                var thrown = assertThrows(ChangeFeedService.RefusedException.class,
                        () -> controller.write(Map.of(entry.getKey(), value), request(RoleToken.SECURITY_ADMIN, false)), entry.getKey() + "=" + value);
                var refused = controller.refused(thrown);
                assertEquals(400, refused.getStatusCode().value());
                assertTrue(String.valueOf(refused.getBody().get("message")).contains(entry.getKey()));
            }
        }
        var unknown = assertThrows(ChangeFeedService.RefusedException.class,
                () -> controller.write(Map.of("range_days", 3), request(RoleToken.SECURITY_ADMIN, false)));
        assertEquals(400, controller.refused(unknown).getStatusCode().value());
        var clash = assertThrows(ChangeFeedService.RefusedException.class,
                () -> controller.write(Map.of("default_range_hours", 72, "max_range_days", 2), request(RoleToken.SECURITY_ADMIN, false)));
        String words = String.valueOf(controller.refused(clash).getBody().get("message"));
        assertTrue(words.contains("72") && words.contains("2 days") && words.contains("48"), words);
        assertEquals(0, stored.writes);
        // a role that cannot write and the masked persona store nothing for the new keys either
        assertEquals(403, controller.write(Map.of("max_range_days", 7), request(RoleToken.OPERATION_ADMIN, false)).getStatusCode().value());
        assertEquals(403, controller.write(Map.of("max_range_days", 7), request(RoleToken.SECURITY_ADMIN, true)).getStatusCode().value());
        assertEquals(0, stored.writes);
    }

    @Test
    void aWriteWithoutTheActionOrByAiviewStoresNothing() {
        for (String other : new String[] {RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER}) {
            var refused = controller.write(body(72), request(other, false));
            assertEquals(403, refused.getStatusCode().value(), other);
            assertEquals("CHANGE_FEED_SETTINGS_NOT_PERMITTED", refused.getBody().get("code"));
        }
        var aiview = controller.write(body(72), request(RoleToken.SECURITY_ADMIN, true));
        assertEquals(403, aiview.getStatusCode().value());
        var anonymous = controller.write(body(72), new MockHttpServletRequest());
        assertEquals(403, anonymous.getStatusCode().value());
        assertEquals(0, stored.writes);
    }

    @Test
    void theRoutesAreTheirOwnLiteralPathsWithTheFeedReadRightAndTheSecurityAdminWriteAction() {
        Map<String, String> routes = ModuleRoutes.ACTION_ID_BY_ROUTE;
        assertEquals(ActionRegistry.POLICY_READ, routes.get("GET /api/v2/changes/settings"));
        assertEquals(ActionRegistry.CHANGE_FEED_SETTINGS_WRITE, routes.get("PUT /api/v2/changes/settings"));
        assertEquals(ActionRegistry.POLICY_READ, routes.get("GET /api/v2/changes/feed"));
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN),
                new ActionRegistry().find(ActionRegistry.CHANGE_FEED_SETTINGS_WRITE).orElseThrow().requiredRoleTokens());
        // no wildcard route could read "settings" as an id: nothing under /api/v2/changes ends in /*
        assertTrue(routes.keySet().stream().noneMatch(r -> r.contains("/api/v2/changes/*")), routes.keySet().toString());
    }
}
