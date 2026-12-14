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
 * The snapshot freshness thresholds (stale after N hours, default 24, 1 to 168; old after N days, default 7, 1 to 90) beside the
 * other two policy schedule settings: valid values at both bounds, the refused ones, the cross rule with its closed code, whole
 * body validation, the no-op write, the default on a failing read, the 60 second cache against an injected clock, and the
 * controller's answer shape and refusal of a non-writer. Pinned instants only; synthetic actors.
 */
class PolicySnapshotFreshnessSettingTest {
    private static final Instant T0 = Instant.parse("2026-12-09T12:00:00Z");
    private final AtomicReference<Instant> clockAt = new AtomicReference<>(T0);
    private final Clock clock = new Clock() {
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return clockAt.get(); }
    };
    private Settings stored;
    private boolean failReads;
    private int reads;
    private final List<String> writes = new ArrayList<>();
    private PolicyScheduleSettingsService service;
    private PolicyScheduleSettingsController controller;
    private String role;

    @BeforeEach
    void setUp() {
        stored = new Settings(14, 180, 24, 7, T0.minusSeconds(3600), "policy-schedule-settings-migration");
        service = new PolicyScheduleSettingsService(new PolicyScheduleSettingsService.Store() {
            @Override public Settings read() {
                reads++;
                if (failReads) throw new IllegalStateException("database unavailable");
                return stored;
            }
            @Override public Settings write(String actor, Integer horizon, Integer unused, Integer staleHours, Integer oldDays) {
                writes.add(actor + ":" + horizon + ":" + unused + ":" + staleHours + ":" + oldDays);
                stored = new Settings(horizon == null ? stored.expiringHorizonDays() : horizon, unused == null ? stored.unusedDays() : unused,
                        staleHours == null ? stored.snapshotStaleHours() : staleHours, oldDays == null ? stored.snapshotOldDays() : oldDays, clockAt.get(), actor);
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

    private MockHttpServletRequest request(String roleToken) {
        role = roleToken;
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + roleToken);
        return request;
    }

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) body.put((String) pairs[i], pairs[i + 1]);
        return body;
    }

    @Test void theViewCarriesBothThresholdsTheirDefaultsAndRanges() {
        var view = service.view(true);
        assertEquals(24, view.get("snapshot_stale_hours"));
        assertEquals(24, view.get("snapshot_stale_default_hours")); assertEquals(1, view.get("snapshot_stale_min_hours")); assertEquals(168, view.get("snapshot_stale_max_hours"));
        assertEquals(7, view.get("snapshot_old_days"));
        assertEquals(7, view.get("snapshot_old_default_days")); assertEquals(1, view.get("snapshot_old_min_days")); assertEquals(90, view.get("snapshot_old_max_days"));
        assertEquals(false, view.get("snapshot_freshness_is_default"));
        assertEquals(180, view.get("unused_days"), "the older keys are unchanged");
        assertEquals(14, view.get("expiring_horizon_days"));
    }

    @Test void theControllerReadAnswersTheNewKeysAndTheCallersOwnWriteRight() {
        var view = controller.read(request(RoleToken.SECURITY_ADMIN)).getBody();
        assertEquals(24, view.get("snapshot_stale_hours"));
        assertEquals(7, view.get("snapshot_old_days"));
        assertEquals(true, view.get("can_write"));
        assertEquals(false, controller.read(request(RoleToken.OPERATOR)).getBody().get("can_write"));
        assertEquals(24, controller.read(request(RoleToken.OPERATOR)).getBody().get("snapshot_stale_hours"), "a reader sees the values");
    }

    @Test void validValuesAtBothBoundsAreStoredAndTheOtherKeysAreKept() {
        for (int[] pair : new int[][] {{1, 1}, {23, 1}, {168, 90}, {12, 3}, {24, 7}}) {
            var result = service.update("actor-synthetic", body("snapshot_stale_hours", pair[0], "snapshot_old_days", pair[1]));
            assertTrue(result.isOk(), pair[0] + "/" + pair[1]);
            assertEquals(pair[0], result.body().get("snapshot_stale_hours"));
            assertEquals(pair[1], result.body().get("snapshot_old_days"));
            assertEquals(pair[0], service.snapshotFreshness().staleHours(), "a write drops the cache");
            assertEquals(pair[1], service.snapshotFreshness().oldDays());
        }
        assertEquals(180, stored.unusedDays());
        assertEquals(14, stored.expiringHorizonDays());
    }

    @Test void oneKeyAloneIsStoredAgainstTheOtherStoredValue() {
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 8)).isOk());
        assertEquals("actor-synthetic:null:null:8:null", writes.get(0));
        assertEquals(7, stored.snapshotOldDays());
        assertTrue(service.update("actor-synthetic", body("snapshot_old_days", 2)).isOk());
        assertEquals(2, stored.snapshotOldDays());
        assertEquals(8, stored.snapshotStaleHours());
    }

    @Test void oneBelowAndOneAboveEachRangeAreRefusedWithTheRangeInTheWords() {
        for (Object bad : new Object[] {0, 169, -1, 100000}) {
            var result = service.update("actor-synthetic", body("snapshot_stale_hours", bad));
            assertFalse(result.isOk(), String.valueOf(bad));
            assertEquals(400, result.refusal().status());
            assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", result.refusal().code());
            assertTrue(result.refusal().message().contains("hours from 1 to 168"), result.refusal().message());
        }
        for (Object bad : new Object[] {0, 91, -1, 100000}) {
            var result = service.update("actor-synthetic", body("snapshot_old_days", bad));
            assertFalse(result.isOk(), String.valueOf(bad));
            assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", result.refusal().code());
            assertTrue(result.refusal().message().contains("days from 1 to 90"), result.refusal().message());
        }
        assertTrue(writes.isEmpty());
    }

    @Test void nonIntegerValuesAreRefused() {
        for (Object bad : new Object[] {"abc", "12", 12.5, true, null, List.of(12)}) {
            for (String key : new String[] {"snapshot_stale_hours", "snapshot_old_days"}) {
                var result = service.update("actor-synthetic", body(key, bad));
                assertFalse(result.isOk(), key + "=" + bad);
                assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", result.refusal().code());
            }
        }
        assertTrue(writes.isEmpty());
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 12.0)).isOk(), "an integral decimal is a whole number");
    }

    @Test void theCrossRuleRefusesOldNotLongerThanStaleWithItsOwnClosedCode() {
        // old days x 24 must be greater than stale hours: 1 d = 24 h is not greater than 24 h, 2 d = 48 h is not greater than 48 h
        for (int[] pair : new int[][] {{24, 1}, {48, 2}, {168, 7}, {100, 4}}) {
            var result = service.update("actor-synthetic", body("snapshot_stale_hours", pair[0], "snapshot_old_days", pair[1]));
            assertFalse(result.isOk(), pair[0] + "/" + pair[1]);
            assertEquals(400, result.refusal().status());
            assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", result.refusal().code());
            assertEquals(PolicyScheduleSettingsService.FRESHNESS_ORDER, result.refusal().code());
            assertTrue(result.refusal().message().contains("must be greater than"), result.refusal().message());
        }
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 23, "snapshot_old_days", 1)).isOk(), "one hour inside the rule");
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 47, "snapshot_old_days", 2)).isOk());
        writes.clear();
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 167, "snapshot_old_days", 7)).isOk());
    }

    @Test void theCrossRuleJudgesAKeyAloneAgainstTheStoredOtherValue() {
        var tooLong = service.update("actor-synthetic", body("snapshot_stale_hours", 168));   // stored old is 7 days = 168 h
        assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", tooLong.refusal().code());
        var tooShort = service.update("actor-synthetic", body("snapshot_old_days", 1));        // stored stale is 24 h
        assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", tooShort.refusal().code());
        assertTrue(writes.isEmpty());
        assertEquals(24, stored.snapshotStaleHours());
        assertEquals(7, stored.snapshotOldDays());
    }

    @Test void theCrossRuleIsNotTheOldKeysRangeCode() {
        // A range problem wins over the cross rule: the body is validated for ranges first.
        var result = service.update("actor-synthetic", body("snapshot_stale_hours", 200, "snapshot_old_days", 1));
        assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", result.refusal().code());
    }

    @Test void theWholeBodyIsValidatedBeforeAnythingIsStored() {
        var refused = service.update("actor-synthetic", body("expiring_horizon_days", 30, "unused_days", 100, "snapshot_stale_hours", 0, "snapshot_old_days", 3));
        assertFalse(refused.isOk());
        assertEquals(1, refused.refusal().problems().size(), "only the bad key is named");
        refused = service.update("actor-synthetic", body("expiring_horizon_days", 30, "snapshot_stale_hours", 30, "snapshot_old_days", 1));
        assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", refused.refusal().code());
        assertTrue(writes.isEmpty(), "the valid keys of a refused body are not stored either");
        assertEquals(14, stored.expiringHorizonDays());
        assertEquals(400, service.update("actor-synthetic", body("snapshot_stale_hours", 12, "colour", "red")).refusal().status());
        assertEquals(400, service.update("actor-synthetic", Map.of()).refusal().status());
        assertTrue(service.update("actor-synthetic", body("expiring_horizon_days", 30, "unused_days", 100, "snapshot_stale_hours", 12, "snapshot_old_days", 3)).isOk());
        assertEquals(1, writes.size(), "four keys, one statement, one audit row");
    }

    @Test void theSameValuesAreANoOpWithNoWrite() {
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 24)).isOk());
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 24, "snapshot_old_days", 7, "unused_days", 180, "expiring_horizon_days", 14)).isOk());
        assertTrue(writes.isEmpty(), "the stored values again write nothing, so no audit row");
        assertTrue(service.update("actor-synthetic", body("snapshot_stale_hours", 24, "snapshot_old_days", 8)).isOk());
        assertEquals(1, writes.size(), "one key changed, so the call is written");
    }

    @Test void aMissingStoredRowWritesEvenTheDefaultValues() {
        stored = new Settings(14, 180, 24, 7, null, null);
        assertTrue(service.update("actor-synthetic", body("snapshot_old_days", 7)).isOk());
        assertEquals(1, writes.size());
    }

    @Test void theThresholdsAreCachedSixtySecondsAgainstTheInjectedClock() {
        assertEquals(24, service.snapshotFreshness().staleHours());
        int afterFirst = reads;
        stored = new Settings(14, 180, 12, 3, T0, "x");
        clockAt.set(T0.plusSeconds(59));
        assertEquals(24, service.snapshotFreshness().staleHours(), "still cached at 59 s");
        assertEquals(afterFirst, reads);
        clockAt.set(T0.plusSeconds(60));
        assertEquals(12, service.snapshotFreshness().staleHours(), "read again at 60 s");
        assertEquals(3, service.snapshotFreshness().oldDays());
        assertEquals(14, service.expiringHorizon().toDays(), "all values come from the one cached read");
    }

    @Test void aFailingOrImplausibleReadFallsBackToTheDefaultsAndSaysSo() {
        stored = new Settings(14, 180, 12, 3, T0, "x");
        clockAt.set(T0.plusSeconds(120));
        assertEquals(12, service.snapshotFreshness().staleHours());
        failReads = true;
        clockAt.set(T0.plusSeconds(240));
        assertEquals(24, service.snapshotFreshness().staleHours(), "a policy read never fails because of the setting");
        assertEquals(7, service.snapshotFreshness().oldDays());
        var view = service.view(false);
        assertEquals(24, view.get("snapshot_stale_hours"));
        assertEquals(7, view.get("snapshot_old_days"));
        assertEquals(true, view.get("snapshot_freshness_is_default"), "the default is flagged as the default, never as a stored value");
        assertNull(view.get("updated_at"));
        failReads = false;
        for (Settings odd : new Settings[] {new Settings(14, 180, 500, 7, T0, "x"), new Settings(14, 180, 12, 0, T0, "x"), new Settings(14, 180, 48, 2, T0, "x")}) {
            stored = odd;   // cannot happen (CHECK and the service's rule), but never trusted
            clockAt.set(clockAt.get().plusSeconds(120));
            assertEquals(24, service.snapshotFreshness().staleHours());
            assertEquals(7, service.snapshotFreshness().oldDays());
        }
    }

    @Test void theControllerRefusesANonWriterAndStoresNothing() {
        for (String denied : new String[] {RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN}) {
            var refused = controller.write(body("snapshot_stale_hours", 12), request(denied));
            assertEquals(403, refused.getStatusCode().value());
            assertEquals("POLICY_SCHEDULE_SETTINGS_NOT_PERMITTED", refused.getBody().get("code"));
        }
        assertTrue(writes.isEmpty());
        var written = controller.write(body("snapshot_stale_hours", 12, "snapshot_old_days", 3), request(RoleToken.SECURITY_ADMIN));
        assertEquals(200, written.getStatusCode().value());
        assertEquals(12, written.getBody().get("snapshot_stale_hours"));
        var order = controller.write(body("snapshot_stale_hours", 100, "snapshot_old_days", 2), request(RoleToken.SECURITY_ADMIN));
        assertEquals(400, order.getStatusCode().value());
        assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", order.getBody().get("code"));
        assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", order.getBody().get("error"));
        assertTrue(String.valueOf(order.getBody().get("message")).contains("must be greater than"));
        assertEquals(12, stored.snapshotStaleHours(), "the refused body stored nothing");
    }
}
