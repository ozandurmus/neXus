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

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService.Result;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService.Source;

/** The silent-source notice setting: bounds, closed refusals, the same-value no-op, the warning above 30, the 60 s cache and the fall-back to 14. Time is an injected clock. */
class EventTriggerSilenceSettingsServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");
    private static final String REASON = "quiet domain, shorter notice";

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

    private final InMemoryEventTriggerSilenceSettingStore store = new InMemoryEventTriggerSilenceSettingStore();
    private final MutableClock clock = new MutableClock();
    private final EventTriggerSilenceSettingsService service = new EventTriggerSilenceSettingsService(store, clock);

    @Test
    void withoutAStoredRowTheDefaultIsFourteenDays() {
        assertEquals(14, service.effectiveDays());
        var read = service.read();
        assertEquals(14, read.days());
        assertEquals(Source.DEFAULT, read.source());
        assertNull(read.updatedAt());
    }

    @Test
    void theBoundsAreOneAndNinetyAndTheClosedWordsNameThem() {
        assertEquals(Refusal.SILENCE_DAYS_BELOW_MINIMUM, service.set("actor-synthetic", 0, REASON).refusal());
        assertEquals(Refusal.SILENCE_DAYS_BELOW_MINIMUM, service.set("actor-synthetic", -5, REASON).refusal());
        assertEquals(Refusal.SILENCE_DAYS_ABOVE_CEILING, service.set("actor-synthetic", 91, REASON).refusal());
        assertEquals(Refusal.SILENCE_DAYS_ABOVE_CEILING, service.set("actor-synthetic", 99_999_999_999L, REASON).refusal());
        assertTrue(service.set("actor-synthetic", 1, REASON).ok());
        assertTrue(service.set("actor-synthetic", 90, REASON).ok());
        assertTrue(service.set("actor-synthetic", "45", REASON).ok());
        assertEquals(List.of(
                "event_trigger_silence_days_set|actor-synthetic|1|" + REASON,
                "event_trigger_silence_days_set|actor-synthetic|90|" + REASON,
                "event_trigger_silence_days_set|actor-synthetic|45|" + REASON), store.writes);
    }

    @Test
    void aValueThatIsNotAWholeNumberIsRefusedBeforeAnyWrite() {
        for (Object input : new Object[] {null, 10.5, "ten", "10.5", "", " ", true, List.of(10), Double.NaN, Double.POSITIVE_INFINITY}) {
            assertEquals(Refusal.SILENCE_DAYS_NOT_A_WHOLE_NUMBER, service.set("actor-synthetic", input, REASON).refusal(), String.valueOf(input));
        }
        assertEquals(List.of(), store.writes);
        assertTrue(service.set("actor-synthetic", 10.0, REASON).ok(), "a whole number written with a fraction part of zero is a whole number");
    }

    @Test
    void theReasonIsEightToFiveHundredCharacters() {
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("actor-synthetic", 10, null).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("actor-synthetic", 10, "  short  ").refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.set("actor-synthetic", 10, "x".repeat(501)).refusal());
        assertTrue(service.set("actor-synthetic", 10, "x".repeat(500)).ok());
        assertEquals(List.of("event_trigger_silence_days_set|actor-synthetic|10|" + "x".repeat(500)), store.writes);
    }

    @Test
    void theSameValueIsANoOpWithoutAnAuditedWrite() {
        Result sameAsDefault = service.set("actor-synthetic", 14, REASON);
        assertTrue(sameAsDefault.ok());
        assertFalse(sameAsDefault.changed());
        assertEquals(Source.DEFAULT, sameAsDefault.silence().source());
        assertTrue(service.set("actor-synthetic", 10, REASON).changed());
        Result again = service.set("actor-synthetic", 10, REASON);
        assertFalse(again.changed());
        assertNull(again.warning());
        assertEquals(1, store.writes.size());
    }

    @Test
    void aValueAboveThirtyWarnsInBothDirectionsAndNeverRefuses() {
        Result raised = service.set("actor-synthetic", 31, REASON);
        assertTrue(raised.ok());
        assertTrue(raised.changed());
        assertEquals("A value above 30 days hides a silent source for longer before the notice appears.", raised.warning());
        Result atThirty = service.set("actor-synthetic", 30, REASON);
        assertTrue(atThirty.changed());
        assertNull(atThirty.warning(), "30 is not above 30");
        Result ninety = service.set("actor-synthetic", 90, REASON);
        assertEquals(EventTriggerSilenceSettingsService.LONG_VALUE_WARNING, ninety.warning());
        Result lowered = service.set("actor-synthetic", 3, REASON);
        assertTrue(lowered.changed());
        assertNull(lowered.warning(), "a shorter value hides nothing");
        assertEquals(Source.STORED, lowered.silence().source());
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
    void aFailingReadFallsBackToFourteenAndIsNotCached() {
        store.row = new SettingRow(30, REASON, "actor-synthetic", NOW);
        store.failReads = true;
        assertEquals(14, service.effectiveDays());
        store.failReads = false;
        assertEquals(30, service.effectiveDays(), "the failure was not remembered");
        store.failReads = true;
        clock.instant = NOW.plusSeconds(61);
        assertEquals(14, service.effectiveDays());
        assertThrows(IllegalStateException.class, service::read, "the route read says the store is unreadable instead of showing the default");
    }

    @Test
    void aStoreFailureOnWriteIsAClosedRefusalAndStoresNothing() {
        store.failWrites = true;
        assertEquals(Refusal.STORE_UNAVAILABLE, service.set("actor-synthetic", 10, REASON).refusal());
        assertEquals(14, service.effectiveDays());
        store.failWrites = false;
        store.failReads = true;
        assertEquals(Refusal.STORE_UNAVAILABLE, service.set("actor-synthetic", 10, REASON).refusal());
        assertEquals(List.of(), store.writes);
    }
}
