package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.Settings;

/**
 * The "unused for N days" threshold (V364) beside the expiring horizon: valid values, the refused ones, whole-body validation,
 * the no-op write, the default on a failing read and the 60 second cache against an injected clock. Pinned instants only.
 */
class PolicyUnusedDaysSettingTest {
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

    @BeforeEach
    void setUp() {
        stored = new Settings(14, 180, T0.minusSeconds(3600), "policy-schedule-settings-migration");
        service = new PolicyScheduleSettingsService(new PolicyScheduleSettingsService.Store() {
            @Override public Settings read() {
                reads++;
                if (failReads) throw new IllegalStateException("database unavailable");
                return stored;
            }
            @Override public Settings write(String actor, Integer horizon, Integer unused, Integer staleHours, Integer oldDays) {
                writes.add(actor + ":" + horizon + ":" + unused);
                stored = new Settings(horizon == null ? stored.expiringHorizonDays() : horizon, unused == null ? stored.unusedDays() : unused, clockAt.get(), actor);
                return stored;
            }
        }, clock);
    }

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) body.put((String) pairs[i], pairs[i + 1]);
        return body;
    }

    @Test void theViewCarriesTheThresholdItsDefaultAndItsRange() {
        var view = service.view(true);
        assertEquals(180, view.get("unused_days"));
        assertEquals(180, view.get("unused_default_days")); assertEquals(1, view.get("unused_min_days")); assertEquals(3650, view.get("unused_max_days"));
        assertEquals(14, view.get("expiring_horizon_days"), "the V360 keys are unchanged");
        assertEquals(false, view.get("unused_days_is_default"));
    }

    @Test void validValuesAreStoredAndTheOtherKeyIsKept() {
        for (int days : new int[] {1, 30, 365, 3650}) {
            var result = service.update("actor-synthetic", body("unused_days", days));
            assertTrue(result.isOk(), String.valueOf(days));
            assertEquals(days, result.body().get("unused_days"));
            assertEquals(days, service.unusedDays(), "a write drops the cache");
            assertEquals(14, result.body().get("expiring_horizon_days"));
        }
        assertEquals("actor-synthetic:null:3650", writes.get(3));
    }

    @Test void zeroAndThreeThousandSixHundredFiftyOneAreRefusedWithTheRangeInTheWords() {
        for (Object bad : new Object[] {0, 3651, -1, 36500, "abc", "90", 90.5, true, null, List.of(90)}) {
            var result = service.update("actor-synthetic", body("unused_days", bad));
            assertFalse(result.isOk(), String.valueOf(bad));
            assertEquals(400, result.refusal().status());
            assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", result.refusal().code());
            assertTrue(result.refusal().message().contains("1 to 3650"), result.refusal().message());
        }
        assertTrue(writes.isEmpty());
        assertEquals(180, stored.unusedDays());
    }

    @Test void bothKeysInOneCallAreWrittenTogetherAndOneBadKeyRefusesTheWholeBody() {
        var both = service.update("actor-synthetic", body("expiring_horizon_days", 30, "unused_days", 120));
        assertTrue(both.isOk());
        assertEquals(30, stored.expiringHorizonDays());
        assertEquals(120, stored.unusedDays());
        assertEquals(1, writes.size(), "one statement, one audit row");
        writes.clear();
        var refused = service.update("actor-synthetic", body("expiring_horizon_days", 45, "unused_days", 0));
        assertFalse(refused.isOk());
        assertEquals(1, refused.refusal().problems().size(), "only the bad key is named");
        refused = service.update("actor-synthetic", body("expiring_horizon_days", 91, "unused_days", 0));
        assertEquals(2, refused.refusal().problems().size());
        assertTrue(writes.isEmpty(), "nothing was stored");
        assertEquals(30, stored.expiringHorizonDays(), "the valid key of a refused body is not stored either");
        assertEquals(400, service.update("actor-synthetic", body("unused_days", 100, "colour", "red")).refusal().status());
        assertEquals(400, service.update("actor-synthetic", Map.of()).refusal().status());
        assertTrue(writes.isEmpty());
    }

    @Test void theSameValuesAreANoOpWithNoWrite() {
        assertTrue(service.update("actor-synthetic", body("unused_days", 180)).isOk());
        assertTrue(service.update("actor-synthetic", body("unused_days", 180, "expiring_horizon_days", 14)).isOk());
        assertTrue(writes.isEmpty(), "the stored value again writes nothing, so no audit row");
        assertTrue(service.update("actor-synthetic", body("unused_days", 180, "expiring_horizon_days", 15)).isOk());
        assertEquals(1, writes.size(), "one key changed, so the call is written");
    }

    @Test void writingTheDefaultResetsAnEditedValueToOneHundredEightyAndAStoredNinetyIsNotTheDefault() {
        stored = new Settings(14, 120, T0, "actor-synthetic");
        var reset = service.update("actor-synthetic", body("unused_days", PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS));
        assertTrue(reset.isOk());
        assertEquals(180, reset.body().get("unused_days"));
        assertEquals(180, stored.unusedDays(), "the default word of the CLI sends 180, which replaces the edited value");
        assertEquals(1, writes.size());
        stored = new Settings(14, 90, T0, "actor-synthetic");
        assertEquals(90, service.view(true).get("unused_days"), "an operator-chosen 90 stays 90");
        assertEquals(180, service.view(true).get("unused_default_days"));
        assertEquals(false, service.view(true).get("unused_days_is_default"));
        assertEquals(180, PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS);
    }

    @Test void aMissingStoredRowWritesEvenTheDefaultValue() {
        stored = new Settings(14, 180, null, null);
        assertTrue(service.update("actor-synthetic", body("unused_days", 180)).isOk());
        assertEquals(1, writes.size());
    }

    @Test void theThresholdIsCachedSixtySecondsAgainstTheInjectedClock() {
        assertEquals(180, service.unusedDays());
        int afterFirst = reads;
        stored = new Settings(14, 200, T0, "x");
        clockAt.set(T0.plusSeconds(59));
        assertEquals(180, service.unusedDays(), "still cached at 59 s");
        assertEquals(afterFirst, reads);
        clockAt.set(T0.plusSeconds(60));
        assertEquals(200, service.unusedDays(), "read again at 60 s");
        assertEquals(14, service.expiringHorizon().toDays(), "both values come from the one cached read");
    }

    @Test void aFailingOrImplausibleReadFallsBackToTheDefaultOneHundredEightyAndSaysSo() {
        stored = new Settings(14, 200, T0, "x");
        clockAt.set(T0.plusSeconds(120));
        assertEquals(200, service.unusedDays());
        failReads = true;
        clockAt.set(T0.plusSeconds(240));
        assertEquals(180, service.unusedDays(), "a policy read never fails because of the setting");
        var view = service.view(false);
        assertEquals(180, view.get("unused_days"));
        assertEquals(180, view.get("unused_default_days"));
        assertEquals(true, view.get("unused_days_is_default"), "the default is flagged as the default, never as a stored value");
        assertNull(view.get("updated_at"));
        failReads = false;
        stored = new Settings(14, 99999, T0, "x");   // cannot happen (CHECK), but never trusted
        clockAt.set(T0.plusSeconds(360));
        assertEquals(180, service.unusedDays());
    }

    @Test void thePolicyQueryServiceStartsFromTheStoredThresholdAndFallsBackToTheDefault() {
        var query = new PolicyQueryService(org.mockito.Mockito.mock(com.securityexpert.nexus.ui2.persistence.TransactionBoundary.class),
                new com.fasterxml.jackson.databind.ObjectMapper(), new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(new byte[32]));
        assertEquals(180, query.unusedDays(), "no wiring: the default");
        query.setScheduleSettings(service);
        service.update("actor-synthetic", body("unused_days", 365));
        assertEquals(365, query.unusedDays());
        failReads = true;
        clockAt.set(T0.plusSeconds(3600));
        assertEquals(180, query.unusedDays());
        query.setUnusedDays(() -> 0);
        assertEquals(180, query.unusedDays(), "an implausible value is the default");
        query.setUnusedDays(() -> { throw new IllegalStateException("unreadable"); });
        assertEquals(180, query.unusedDays());
    }
}
