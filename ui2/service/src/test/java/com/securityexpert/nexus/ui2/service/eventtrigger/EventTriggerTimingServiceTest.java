package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import static org.mockito.Mockito.mock;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerTimingStore.TimingRow;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.JobActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.Outcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.Target;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.Key;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.Source;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService.WriteResult;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

/**
 * The event trigger timing (PO rule 2026-12-02 01:00): the shipped values are the loosest; every key accepts a stricter value and
 * refuses a looser one with its closed code; absent keys keep their stored value; a same-value write stores nothing; the values in
 * force are read through a 60-second cache on the injected clock and fall back to the shipped values on a read failure; the
 * submit decision follows the stored blackout and guard.
 */
class EventTriggerTimingServiceTest {

    private static final String ADMIN = "actor-admin-synthetic";
    private static final String REASON = "tighten during the pilot";
    private static final Instant START = Instant.parse("2026-12-09T10:00:00Z");

    private final InMemoryEventTriggerTimingStore store = new InMemoryEventTriggerTimingStore();
    private final MutableClock clock = new MutableClock(START);

    private static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration by) {
            now = now.plus(by);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private EventTriggerTimingService service() {
        return new EventTriggerTimingService(store, Set.of(ADMIN)::contains, clock);
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    @Test
    void withNoRowTheShippedValuesAreInForceAndTheViewSaysDefault() {
        var service = service();
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
        var view = service.read();
        assertEquals(Source.DEFAULT, view.source());
        assertEquals(EventTriggerTiming.DEFAULTS, view.timing());
        assertNull(view.updatedAt());
    }

    @Test
    void anUnreadableStoreShowsUnknownAndTheValuesInForceAreTheShippedOnes() {
        store.readFailure = new IllegalStateException("db down");
        var service = service();
        assertEquals(Source.UNKNOWN, service.read().source());
        assertNull(service.read().timing());
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
    }

    @Test
    void everyKeyAcceptsItsStricterBoundAndRefusesOneStepLooserThanShipped() {
        for (Key key : Key.values()) {
            int stricterBound = key.direction() == EventTriggerTimingService.Direction.LOWER_IS_STRICTER ? key.min() : key.max();
            int looser = key.direction() == EventTriggerTimingService.Direction.LOWER_IS_STRICTER ? key.shipped() + 1 : key.shipped() - 1;
            assertEquals(key.shipped(), key.direction() == EventTriggerTimingService.Direction.LOWER_IS_STRICTER ? key.max() : key.min(),
                    key.key() + ": the shipped value is the loosest end of the envelope");

            var fresh = new InMemoryEventTriggerTimingStore();
            var service = new EventTriggerTimingService(fresh, Set.of(ADMIN)::contains, clock);
            WriteResult refused = service.write(ADMIN, map(key.key(), looser), REASON);
            assertEquals(Refusal.TIMING_LOOSENING_NEEDS_PO, refused.refusal(), key.key());
            assertEquals(key, refused.refusedKey());
            assertTrue(fresh.calls.isEmpty(), key.key() + ": nothing stored");

            // The stricter bound is accepted for every key but the fleet cap, which cannot go under the unit cap of 6.
            Map<String, Object> body = key == Key.FLEET_HOURLY_CAP ? map(key.key(), 6) : map(key.key(), stricterBound);
            WriteResult accepted = service.write(ADMIN, body, REASON);
            assertTrue(accepted.ok(), key.key() + ": " + accepted.refusal());
            assertTrue(accepted.changed());
            assertEquals(EventTriggerTimingService.STRICTER_WARNING, accepted.warning());
            assertEquals(body.get(key.key()), key.get(accepted.view().timing()));
        }
    }

    @Test
    void aValueBeyondTheStricterBoundIsOutOfBounds() {
        var service = service();
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("blackout_start_minute", -1), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("blackout_end_minute", 361), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("guard_start_minute", 29), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("quiet_debounce_seconds", 601), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("max_debounce_wait_seconds", 3601), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("unit_cooldown_seconds", 7201), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("unit_hourly_cap", 0), REASON).refusal());
        assertEquals(Refusal.TIMING_OUT_OF_BOUNDS, service.write(ADMIN, map("fleet_hourly_cap", 0), REASON).refusal());
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void theFleetCapCannotFallBelowTheUnitCapNeitherByTheBodyNorByTheStoredValue() {
        var service = service();
        WriteResult refused = service.write(ADMIN, map("fleet_hourly_cap", 3), REASON);
        assertEquals(Refusal.TIMING_FLEET_CAP_BELOW_UNIT_CAP, refused.refusal());
        assertEquals(Key.FLEET_HOURLY_CAP, refused.refusedKey());
        assertTrue(service.write(ADMIN, map("unit_hourly_cap", 2, "fleet_hourly_cap", 3), REASON).ok());
        // Raising the unit cap back above the stored fleet cap is the same contradiction.
        assertEquals(Refusal.TIMING_FLEET_CAP_BELOW_UNIT_CAP, service.write(ADMIN, map("unit_hourly_cap", 4), REASON).refusal());
        assertEquals(1, store.calls.size());
    }

    @Test
    void aSubsetWriteLeavesTheOtherValuesUnchanged() {
        var service = service();
        assertTrue(service.write(ADMIN, map("blackout_start_minute", 60, "unit_hourly_cap", 3), REASON).ok());
        assertTrue(service.write(ADMIN, map("quiet_debounce_seconds", 120), REASON).ok());
        EventTriggerTiming now = store.row.timing();
        assertEquals(new EventTriggerTiming(60, 180, 45, 120, 600, 600, 3, 30), now);
        assertEquals(ADMIN, store.row.updatedBy());
    }

    @Test
    void aSameValueWriteStoresNothingAndWarnsNothing() {
        var service = service();
        WriteResult same = service.write(ADMIN, map("quiet_debounce_seconds", 90), REASON);
        assertTrue(same.ok());
        assertFalse(same.changed());
        assertNull(same.warning());
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void goingBackTowardsTheShippedValuesIsAllowedAndWarnsNothing() {
        var service = service();
        assertTrue(service.write(ADMIN, map("unit_hourly_cap", 2), REASON).ok());
        WriteResult back = service.write(ADMIN, map("unit_hourly_cap", 5), REASON);
        assertTrue(back.ok());
        assertTrue(back.changed());
        assertNull(back.warning(), "a value that is not stricter than the stored one carries no warning");
    }

    @Test
    void useShippedValuesWritesTheShippedValuesBackAndAShippedStateIsANoOp() {
        var service = service();
        assertTrue(service.useShippedValues(ADMIN, REASON).ok());
        assertFalse(service.useShippedValues(ADMIN, REASON).changed());
        assertTrue(store.calls.isEmpty(), "with no row, the shipped values are already in force");
        assertTrue(service.write(ADMIN, map("blackout_end_minute", 300, "guard_start_minute", 30), REASON).ok());
        WriteResult reset = service.useShippedValues(ADMIN, "back to the shipped values");
        assertTrue(reset.ok());
        assertTrue(reset.changed());
        assertEquals(EventTriggerTiming.DEFAULTS, reset.view().timing());
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
        assertEquals(2, store.calls.size());
    }

    @Test
    void theReasonIsEightToFiveHundredCharactersAndANonAdminIsRefusedFirst() {
        var service = service();
        assertEquals(Refusal.REASON_TOO_SHORT, service.write(ADMIN, map("unit_hourly_cap", 2), "short").refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.write(ADMIN, map("unit_hourly_cap", 2), null).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.write(ADMIN, map("unit_hourly_cap", 2), "   short  ").refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.write(ADMIN, map("unit_hourly_cap", 2), "x".repeat(501)).refusal());
        assertTrue(service.write(ADMIN, map("unit_hourly_cap", 2), "x".repeat(500)).ok());
        // A non-admin gets NOT_SECURITY_ADMIN whatever else is wrong with the request.
        assertEquals(Refusal.NOT_SECURITY_ADMIN, service.write("someone-else", map("unit_hourly_cap", 2), "short").refusal());
        assertEquals(Refusal.NOT_SECURITY_ADMIN, service.write("someone-else", map("nonsense", 2), REASON).refusal());
        assertEquals(Refusal.NOT_SECURITY_ADMIN, service.write(null, map("unit_hourly_cap", 2), REASON).refusal());
        assertEquals(Refusal.NOT_SECURITY_ADMIN, service.useShippedValues("someone-else", REASON).refusal());
        assertEquals(1, store.calls.size());
    }

    @Test
    void anEvaluatorThatThrowsCountsAsNotSecurityAdmin() {
        var service = new EventTriggerTimingService(store, actor -> {
            throw new IllegalStateException("rbac down");
        }, clock);
        assertEquals(Refusal.NOT_SECURITY_ADMIN, service.write(ADMIN, map("unit_hourly_cap", 2), REASON).refusal());
    }

    @Test
    void aBodyThatIsEmptyHasAnUnknownKeyOrAValueThatIsNoWholeNumberIsRefused() {
        var service = service();
        assertEquals(Refusal.BODY_INVALID, service.write(ADMIN, map(), REASON).refusal());
        assertEquals(Refusal.BODY_INVALID, service.write(ADMIN, null, REASON).refusal());
        assertEquals(Refusal.TIMING_UNKNOWN_KEY, service.write(ADMIN, map("queue_slots", 2), REASON).refusal());
        assertEquals(Refusal.TIMING_NOT_A_WHOLE_NUMBER, service.write(ADMIN, map("unit_hourly_cap", "3"), REASON).refusal());
        assertEquals(Refusal.TIMING_NOT_A_WHOLE_NUMBER, service.write(ADMIN, map("unit_hourly_cap", 2.5), REASON).refusal());
        assertEquals(Refusal.TIMING_NOT_A_WHOLE_NUMBER, service.write(ADMIN, map("unit_hourly_cap", null), REASON).refusal());
        assertEquals(Refusal.TIMING_NOT_A_WHOLE_NUMBER, service.write(ADMIN, map("unit_hourly_cap", true), REASON).refusal());
        assertTrue(service.write(ADMIN, map("unit_hourly_cap", 2.0), REASON).ok(), "a whole number written as 2.0 is a whole number");
        assertEquals(1, store.calls.size());
    }

    @Test
    void aFailingStoreOnWriteIsStoreUnavailableAndStoresNothing() {
        store.writeFailure = new IllegalStateException("db down");
        assertEquals(Refusal.STORE_UNAVAILABLE, service().write(ADMIN, map("unit_hourly_cap", 2), REASON).refusal());
        store.writeFailure = null;
        store.readFailure = new IllegalStateException("db down");
        assertEquals(Refusal.STORE_UNAVAILABLE, service().write(ADMIN, map("unit_hourly_cap", 2), REASON).refusal());
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void theValuesInForceAreReadOncePerMinuteOnTheInjectedClockAndNeverCachedLonger() {
        var service = service();
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
        assertEquals(1, store.reads);
        // Another pod stores a stricter value; this pod keeps the cached answer for the whole minute and then follows.
        store.row = new TimingRow(new EventTriggerTiming(60, 180, 45, 90, 600, 600, 6, 30), REASON, "other-pod-actor", InMemoryEventTriggerTimingStore.AT);
        clock.advance(Duration.ofSeconds(59));
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
        assertEquals(1, store.reads, "no second read inside the TTL");
        clock.advance(Duration.ofSeconds(1));
        assertEquals(60, service.inForce().blackoutStartMinute(), "the change applies within a minute");
        assertEquals(2, store.reads);
    }

    @Test
    void aWriteOnThisPodAppliesAtOnce() {
        var service = service();
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
        assertTrue(service.write(ADMIN, map("unit_cooldown_seconds", 1200), REASON).ok());
        assertEquals(1200, service.inForce().unitCooldownSeconds());
    }

    @Test
    void aReadFailureFallsBackToTheShippedValuesAndRecoversOnTheNextReadAfterTheTtl() {
        var service = service();
        store.row = new TimingRow(new EventTriggerTiming(60, 180, 45, 90, 600, 600, 6, 30), REASON, "x", InMemoryEventTriggerTimingStore.AT);
        assertEquals(60, service.inForce().blackoutStartMinute());
        store.readFailure = new IllegalStateException("db down");
        clock.advance(Duration.ofSeconds(60));
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce(), "any read failure answers the shipped values");
        int readsAfterFailure = store.reads;
        // Failing again inside the TTL does not read again; a failure streak is one log line, not one per call.
        assertEquals(EventTriggerTiming.DEFAULTS, service.inForce());
        assertEquals(readsAfterFailure, store.reads);
        store.readFailure = null;
        clock.advance(Duration.ofSeconds(60));
        assertEquals(60, service.inForce().blackoutStartMinute());
    }

    // ---------------------------------------------------------------- the submit decision follows the stored values

    private static Instant istanbul(int hour, int minute) {
        return LocalDateTime.of(2026, 12, 9, hour, minute).minusHours(3).toInstant(ZoneOffset.UTC);
    }

    private static ParsedPolicyChangeEvent event() {
        return new ParsedPolicyChangeEvent(Vendor.CHECK_POINT, EventClass.POLICY_INSTALLED, EventOutcome.SUCCEEDED, 1, "emitter-1",
                "domain-token-1", "2026-12-09T10:00:00Z", "a".repeat(64));
    }

    private EventTriggerSubmitDecisionService decisions(EventTriggerSettingsService settings) {
        JobActivity idle = new JobActivity() {
            @Override
            public boolean backupJobNonTerminal(Target target) {
                return false;
            }

            @Override
            public boolean sourceJobNonTerminal(Target target) {
                return false;
            }

            @Override
            public boolean debounceOpen(ParsedPolicyChangeEvent event, Target target, Instant now) {
                return false;
            }
        };
        return new EventTriggerSubmitDecisionService(idle, settings::windowSettings, new EventTriggerDecisionLog(istanbul(0, 0)));
    }

    @Test
    void aBlackoutWidenedToStartAtOneDefersAnEventAtTenPastOneAndADefaultOneDoesNot() {
        var timing = service();
        var settings = new EventTriggerSettingsService(mock(EventTriggerSettingsStore.class), actor -> false, timing.supplier());
        var decisions = decisions(settings);
        var target = new Target("src-1", "domain-token-1");
        assertEquals(Outcome.SUBMIT, decisions.decide(event(), target, istanbul(1, 10)), "shipped blackout starts at 01:45");

        assertTrue(timing.write(ADMIN, map("blackout_start_minute", 60), REASON).ok());
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, decisions.decide(event(), target, istanbul(1, 10)));
        assertEquals(Outcome.SUBMIT, decisions.decide(event(), target, istanbul(0, 59)));
        assertEquals(LocalTime.of(1, 0), settings.windowSettings().blackoutStart());
        assertEquals(LocalTime.of(4, 0), settings.windowSettings().blackoutEnd());
    }

    @Test
    void aBlackoutWidenedToEndAtFiveAndAGuardFromMinuteThirtyDeferAsStored() {
        var timing = service();
        var settings = new EventTriggerSettingsService(mock(EventTriggerSettingsStore.class), actor -> false, timing.supplier());
        var decisions = decisions(settings);
        var target = new Target("src-1", "domain-token-1");
        assertEquals(Outcome.SUBMIT, decisions.decide(event(), target, istanbul(4, 30)));
        assertEquals(Outcome.SUBMIT, decisions.decide(event(), target, istanbul(11, 35)));

        assertEquals(Refusal.TIMING_LOOSENING_NEEDS_PO,
                timing.write(ADMIN, map("blackout_end_minute", 180), REASON).refusal(), "03:00 is now looser than shipped");
        assertTrue(timing.write(ADMIN, map("blackout_end_minute", 300, "guard_start_minute", 30), REASON).ok());
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, decisions.decide(event(), target, istanbul(4, 30)));
        assertEquals(Outcome.SUBMIT, decisions.decide(event(), target, istanbul(5, 0)));
        assertEquals(Outcome.DEFERRED_WINDOW_GUARD, decisions.decide(event(), target, istanbul(11, 35)));
        assertEquals(Outcome.SUBMIT, decisions.decide(event(), target, istanbul(11, 29)));
    }

    @Test
    void withAFailingStoreTheDecisionUsesTheShippedWindows() {
        store.readFailure = new IllegalStateException("db down");
        var settings = new EventTriggerSettingsService(mock(EventTriggerSettingsStore.class), actor -> false, service().supplier());
        assertEquals(EventTriggerSubmitDecisionService.WindowSettings.DEFAULTS, settings.windowSettings());
    }
}
