package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService.Result;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService.Source;

/** The counter retention setting: bounds, closed refusals, the same-value no-op, the warning on lowering, the 60 s cache and the fall-back to 90. Time is an injected clock. */
class EventIntakeCounterSettingsServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");
    private static final String REASON = "pilot record kept short";

    private static final class MutableClock extends Clock {
        Instant instant = NOW;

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
            return instant;
        }
    }

    private final InMemoryEventIntakeCounterSettingStore store = new InMemoryEventIntakeCounterSettingStore();
    private final MutableClock clock = new MutableClock();
    private final EventIntakeCounterSettingsService service = new EventIntakeCounterSettingsService(store, clock);

    @Test
    void withoutAStoredRowTheDefaultIsNinetyDays() {
        assertEquals(90, service.effectiveDays());
        var read = service.read();
        assertEquals(90, read.days());
        assertEquals(Source.DEFAULT, read.source());
        assertNull(read.updatedAt());
    }

    @Test
    void theBoundsAreFourteenAndNinetyAndTheClosedWordsNameThem() {
        assertEquals(Refusal.RETENTION_BELOW_MINIMUM, service.set("actor-synthetic", 13, REASON).refusal());
        assertEquals(Refusal.RETENTION_BELOW_MINIMUM, service.set("actor-synthetic", 0, REASON).refusal());
        assertEquals(Refusal.RETENTION_BELOW_MINIMUM, service.set("actor-synthetic", -5, REASON).refusal());
        assertEquals(Refusal.RETENTION_ABOVE_CEILING, service.set("actor-synthetic", 91, REASON).refusal());
        assertEquals(Refusal.RETENTION_ABOVE_CEILING, service.set("actor-synthetic", 99_999_999_999L, REASON).refusal());
        assertTrue(service.set("actor-synthetic", 14, REASON).ok());
        assertTrue(service.set("actor-synthetic", 90, REASON).ok());
        assertTrue(service.set("actor-synthetic", "45", REASON).ok());
        assertEquals(List.of(
                "event_intake_counter_retention_set|actor-synthetic|14|" + REASON,
                "event_intake_counter_retention_set|actor-synthetic|90|" + REASON,
                "event_intake_counter_retention_set|actor-synthetic|45|" + REASON), store.writes);
    }

    @Test
    void aValueThatIsNotAWholeNumberIsRefusedBeforeAnyWrite() {
        for (Object input : new Object[] {null, 30.5, "thirty", "30.5", "", " ", true, List.of(30), Double.NaN, Double.POSITIVE_INFINITY}) {
            assertEquals(Refusal.RETENTION_NOT_A_WHOLE_NUMBER, service.set("actor-synthetic", input, REASON).refusal(), String.valueOf(input));
        }
        assertEquals(List.of(), store.writes);
        assertTrue(service.set("actor-synthetic", 30.0, REASON).ok(), "a whole number written with a fraction part of zero is a whole number");
    }

    @Test
    void theReasonIsEightToFiveHundredCharacters() {
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("actor-synthetic", 30, null).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("actor-synthetic", 30, "  short  ").refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.set("actor-synthetic", 30, "x".repeat(501)).refusal());
        assertTrue(service.set("actor-synthetic", 30, "x".repeat(500)).ok());
        assertEquals(List.of("event_intake_counter_retention_set|actor-synthetic|30|" + "x".repeat(500)), store.writes);
    }

    @Test
    void theSameValueIsANoOpWithoutAnAuditedWrite() {
        Result sameAsDefault = service.set("actor-synthetic", 90, REASON);
        assertTrue(sameAsDefault.ok());
        assertFalse(sameAsDefault.changed());
        assertEquals(Source.DEFAULT, sameAsDefault.retention().source());
        assertTrue(service.set("actor-synthetic", 30, REASON).changed());
        Result again = service.set("actor-synthetic", 30, REASON);
        assertFalse(again.changed());
        assertNull(again.warning());
        assertEquals(1, store.writes.size());
    }

    @Test
    void onlyLoweringCarriesTheIrreversibilityWarningAndItNeverRefuses() {
        Result lowered = service.set("actor-synthetic", 30, REASON);
        assertTrue(lowered.ok());
        assertTrue(lowered.changed());
        assertEquals("The next hourly pass removes counters older than 30 days; this cannot be undone.", lowered.warning());
        Result lowerAgain = service.set("actor-synthetic", 14, REASON);
        assertEquals("The next hourly pass removes counters older than 14 days; this cannot be undone.", lowerAgain.warning());
        Result raised = service.set("actor-synthetic", 60, REASON);
        assertTrue(raised.changed());
        assertNull(raised.warning(), "raising removes nothing");
        assertEquals(Source.STORED, raised.retention().source());
    }

    @Test
    void theEffectiveValueIsCachedForSixtySecondsAndAWriteRefreshesIt() {
        store.row = new SettingRow(30, REASON, "actor-synthetic", NOW);
        assertEquals(30, service.effectiveDays());
        store.row = new SettingRow(20, REASON, "actor-synthetic", NOW);
        clock.instant = NOW.plusSeconds(59);
        assertEquals(30, service.effectiveDays(), "inside the cache window");
        assertEquals(1, store.reads);
        clock.instant = NOW.plusSeconds(60);
        assertEquals(20, service.effectiveDays(), "after the window the store is read again");
        assertTrue(service.set("actor-synthetic", 25, REASON).changed());
        assertEquals(25, service.effectiveDays(), "this pod follows its own write at once");
    }

    @Test
    void aFailingReadFallsBackToNinetyAndIsNotCached() {
        store.row = new SettingRow(30, REASON, "actor-synthetic", NOW);
        store.failReads = true;
        assertEquals(90, service.effectiveDays());
        store.failReads = false;
        assertEquals(30, service.effectiveDays(), "the failure was not remembered");
        store.failReads = true;
        clock.instant = NOW.plusSeconds(61);
        assertEquals(90, service.effectiveDays());
        assertThrows(IllegalStateException.class, service::read, "the route read says the store is unreadable instead of showing the default");
    }

    @Test
    void aStoreFailureOnWriteIsAClosedRefusalAndStoresNothing() {
        store.failWrites = true;
        assertEquals(Refusal.STORE_UNAVAILABLE, service.set("actor-synthetic", 30, REASON).refusal());
        assertEquals(90, service.effectiveDays());
        store.failWrites = false;
        store.failReads = true;
        assertEquals(Refusal.STORE_UNAVAILABLE, service.set("actor-synthetic", 30, REASON).refusal());
        assertEquals(List.of(), store.writes);
    }
}
