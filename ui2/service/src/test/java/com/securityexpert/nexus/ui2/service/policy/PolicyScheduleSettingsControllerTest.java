package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.Settings;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Administration › Policy schedules behind the gate: the read answers the stored value, the default, the range and the
 * caller's own can_write; the write is security_admin only and never aiview, validates the whole body before storing,
 * and the same value is a no-op. The service side reads the value cached for 60 s against an injected clock and falls
 * back to 14 days on any read failure. Pinned instants only.
 */
class PolicyScheduleSettingsControllerTest {
    private static final Instant T0 = Instant.parse("2026-12-01T12:00:00Z");
    private final AtomicReference<Instant> clockAt = new AtomicReference<>(T0);
    private final Clock clock = new Clock() {
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return clockAt.get(); }
    };
    private Settings stored;
    private boolean failReads;
    private final List<String> writes = new ArrayList<>();
    private int reads;
    private String role;
    private PolicyScheduleSettingsService service;
    private PolicyScheduleSettingsController controller;

    @BeforeEach
    void setUp() {
        stored = new Settings(14, 180, T0.minusSeconds(3600), "policy-schedule-settings-migration");
        service = new PolicyScheduleSettingsService(new PolicyScheduleSettingsService.Store() {
            @Override public Settings read() {
                reads++;
                if (failReads) throw new IllegalStateException("database unavailable");
                return stored;
            }
            @Override public Settings write(String actor, Integer days, Integer unused, Integer staleHours, Integer oldDays) {
                writes.add(actor + ":" + days + ":" + unused);
                stored = new Settings(days == null ? stored.expiringHorizonDays() : days, unused == null ? stored.unusedDays() : unused, clockAt.get(), actor);
                return stored;
            }
        }, clock);
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        controller = new PolicyScheduleSettingsController(service, new ActionRegistry(), rbac);
    }

    private MockHttpServletRequest request(String roleToken, boolean replayViewer) {
        role = roleToken;
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + roleToken);
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> body(Object value) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("expiring_horizon_days", value);
        return body;
    }

    @Test void theReadAnswersTheStoredValueTheRangeAndTheCallersOwnWriteRight() {
        var view = controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody();
        assertEquals(14, view.get("expiring_horizon_days"));
        assertEquals(14, view.get("default_days")); assertEquals(1, view.get("min_days")); assertEquals(90, view.get("max_days"));
        assertEquals(T0.minusSeconds(3600).toString(), view.get("updated_at"));
        assertEquals(true, view.get("can_write"));
        assertFalse(view.toString().contains("migration"), "the writer's fingerprint is not part of the answer");
        assertEquals(false, controller.read(request(RoleToken.OPERATOR, false)).getBody().get("can_write"));
        assertEquals(false, controller.read(request(RoleToken.SECURITY_ADMIN, true)).getBody().get("can_write"), "never aiview");
    }

    @Test void aValidWriteStoresAndAnswersTheNewValue() {
        for (int days : new int[] {1, 7, 90}) {
            var answer = controller.write(body(days), request(RoleToken.SECURITY_ADMIN, false));
            assertEquals(200, answer.getStatusCode().value());
            assertEquals(days, answer.getBody().get("expiring_horizon_days"));
            assertEquals(days, controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody().get("expiring_horizon_days"));
        }
        assertEquals(3, writes.size());
        assertTrue(writes.get(0).endsWith(":1:null"));
    }

    @Test void outOfRangeAndNonIntegerBodiesStoreNothingAndNameTheRange() {
        for (Object bad : new Object[] {0, 91, -1, 1000000, "abc", "14", 14.5, true, null, List.of(14)}) {
            var refused = controller.write(body(bad), request(RoleToken.SECURITY_ADMIN, false));
            assertEquals(400, refused.getStatusCode().value(), String.valueOf(bad));
            assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", refused.getBody().get("code"));
            assertTrue(String.valueOf(refused.getBody().get("message")).contains("1 to 90"), "the range is in the words");
        }
        assertEquals(400, controller.write(Map.of(), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(400, controller.write(null, request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(400, controller.write(Map.of("expiring_horizon_days", 10, "colour", "red"), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertTrue(writes.isEmpty());
        assertEquals(14, stored.expiringHorizonDays());
    }

    @Test void anIntegralDecimalIsAWholeNumberAndTheSameValueIsAnUnwrittenNoOp() {
        assertEquals(200, controller.write(body(30.0), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(30, stored.expiringHorizonDays());
        writes.clear();
        var same = controller.write(body(30), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, same.getStatusCode().value());
        assertEquals(30, same.getBody().get("expiring_horizon_days"));
        assertTrue(writes.isEmpty(), "the same value writes nothing, so no audit row");
    }

    @Test void onlyTheSecurityAdminMayWriteAndNeverAiview() {
        for (var denied : List.<java.util.function.Supplier<MockHttpServletRequest>>of(() -> request(RoleToken.OPERATOR, false),
                () -> request(RoleToken.OPERATION_ADMIN, false), () -> request(RoleToken.SECURITY_ADMIN, true))) {
            var refused = controller.write(body(30), denied.get());
            assertEquals(403, refused.getStatusCode().value());
            assertEquals("POLICY_SCHEDULE_SETTINGS_NOT_PERMITTED", refused.getBody().get("code"));
        }
        var noSession = new MockHttpServletRequest();
        assertEquals(403, controller.write(body(30), noSession).getStatusCode().value());
        assertTrue(writes.isEmpty());
        var action = new ActionRegistry().find(ActionRegistry.POLICY_SCHEDULE_SETTINGS_WRITE).orElseThrow();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
    }

    @Test void theHorizonIsCachedSixtySecondsAndAWriteRefreshesItAtOnce() {
        assertEquals(Duration.ofDays(14), service.expiringHorizon());
        int afterFirst = reads;
        stored = new Settings(30, 180, T0, "x");
        clockAt.set(T0.plusSeconds(59));
        assertEquals(Duration.ofDays(14), service.expiringHorizon(), "still cached at 59 s");
        assertEquals(afterFirst, reads);
        clockAt.set(T0.plusSeconds(60));
        assertEquals(Duration.ofDays(30), service.expiringHorizon(), "read again at 60 s");
        controller.write(body(45), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(Duration.ofDays(45), service.expiringHorizon(), "a write drops the cache");
    }

    @Test void aFailingOrImplausibleReadFallsBackToFourteenDaysAndNeverThrows() {
        failReads = true;
        assertEquals(Duration.ofDays(14), service.expiringHorizon());
        assertEquals(14, service.view(false).get("expiring_horizon_days"));
        failReads = false;
        clockAt.set(T0.plusSeconds(61));
        stored = new Settings(500, 180, T0, "x");   // cannot happen (CHECK), but never trusted
        assertEquals(Duration.ofDays(14), service.expiringHorizon());
        assertNull(new PolicyScheduleSettingsService(new PolicyScheduleSettingsService.Store() {
            @Override public Settings read() { return new Settings(14, 180, null, null); }
            @Override public Settings write(String actor, Integer days, Integer unused, Integer staleHours, Integer oldDays) { return null; }
        }, clock).view(true).get("updated_at"));
        assertEquals(Duration.ofDays(14), PolicyScheduleSettingsService.defaultHorizon().get());
    }

    @Test void thePolicyQueryServiceReadsTheStoredHorizonThroughTheService() {
        var query = new PolicyQueryService(mock(com.securityexpert.nexus.ui2.persistence.TransactionBoundary.class),
                new com.fasterxml.jackson.databind.ObjectMapper(), new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(new byte[32]));
        assertEquals(14, query.expiringHorizonDays());
        query.setScheduleSettings(service);
        assertEquals(14, query.expiringHorizonDays());
        controller.write(body(60), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(60, query.expiringHorizonDays());
        failReads = true; clockAt.set(T0.plusSeconds(3600)); // cache expired, the read now fails
        assertEquals(14, query.expiringHorizonDays());
    }
}
