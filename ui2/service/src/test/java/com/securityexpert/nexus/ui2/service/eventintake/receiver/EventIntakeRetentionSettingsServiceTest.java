package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeRetentionSettingStore;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService.Refusal;

/** The stored retention window: bounds, the closed refusals, no-op and warning, the 60 s cache and the fall-back to 90 days. */
class EventIntakeRetentionSettingsServiceTest {

    private static final Instant T0 = Instant.parse("2026-12-05T12:00:00Z");
    private static final String REASON = "pilot gateway retention";

    private static final class MutableClock extends Clock {
        Instant now = T0;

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

    private static final class Store implements EventIntakeRetentionSettingStore {
        Row row;
        boolean failing;
        int reads;
        final List<String> writes = new ArrayList<>();

        @Override
        public Optional<Row> read() {
            reads++;
            if (failing) throw new IllegalStateException("db down");
            return Optional.ofNullable(row);
        }

        @Override
        public Row write(String actorFingerprint, int days, String reason) {
            if (failing) throw new IllegalStateException("db down");
            writes.add(actorFingerprint + "|" + days + "|" + reason);
            row = new Row(days, reason, actorFingerprint, T0);
            return row;
        }
    }

    private final MutableClock clock = new MutableClock();
    private final Store store = new Store();
    private final EventIntakeRetentionSettingsService service = new EventIntakeRetentionSettingsService(store, clock);

    @Test
    void noRowMeansTheDefaultOfNinetyDays() {
        assertEquals(90, service.effectiveDays());
        var read = service.read();
        assertEquals(90, read.days());
        assertFalse(read.stored());
        assertNull(read.updatedAt());
    }

    @Test
    void aValidWriteIsStoredAuditedByTheStoreAndTakesEffectAtOnce() {
        var out = service.set("actor-synthetic", 30, "  " + REASON + "  ");
        assertTrue(out.ok());
        assertTrue(out.changed());
        assertEquals(30, out.value().days());
        assertTrue(out.value().stored());
        assertEquals(List.of("actor-synthetic|30|" + REASON), store.writes, "the reason is stored trimmed");
        assertEquals(30, service.effectiveDays(), "the writing pod does not wait for its cache");
    }

    @Test
    void theBoundsAreTwoAndNinetyAndEveryRefusalIsAClosedWord() {
        assertEquals(Refusal.RETENTION_BELOW_MINIMUM, service.set("a", 1, REASON).refusal());
        assertEquals(Refusal.RETENTION_BELOW_MINIMUM, service.set("a", 0, REASON).refusal());
        assertEquals(Refusal.RETENTION_BELOW_MINIMUM, service.set("a", -5, REASON).refusal());
        assertEquals(Refusal.RETENTION_ABOVE_CEILING, service.set("a", 91, REASON).refusal());
        assertEquals(Refusal.RETENTION_ABOVE_CEILING, service.set("a", Long.MAX_VALUE, REASON).refusal());
        assertEquals(Refusal.RETENTION_ABOVE_CEILING, service.set("a", BigInteger.TEN.pow(30), REASON).refusal());
        assertEquals(Refusal.RETENTION_NOT_A_WHOLE_NUMBER, service.set("a", null, REASON).refusal());
        assertEquals(Refusal.RETENTION_NOT_A_WHOLE_NUMBER, service.set("a", "30", REASON).refusal());
        assertEquals(Refusal.RETENTION_NOT_A_WHOLE_NUMBER, service.set("a", 30.0, REASON).refusal());
        assertEquals(Refusal.RETENTION_NOT_A_WHOLE_NUMBER, service.set("a", 30.5, REASON).refusal());
        assertEquals(Refusal.RETENTION_NOT_A_WHOLE_NUMBER, service.set("a", true, REASON).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("a", 30, null).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("a", 30, "short").refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set("a", 30, "          ").refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.set("a", 30, "x".repeat(501)).refusal());
        assertTrue(service.set("a", 2, "x".repeat(500)).ok(), "the floor and a reason of 500 characters are accepted");
        assertTrue(service.set("a", 90, REASON).ok(), "the ceiling is accepted");
        assertEquals(2, store.writes.size(), "a refusal never reaches the store");
    }

    @Test
    void aSameValueWriteIsANoOpAndTheDefaultCannotBeRewrittenAsAChange() {
        var noop = service.set("a", 90, REASON);
        assertTrue(noop.ok());
        assertFalse(noop.changed());
        assertTrue(store.writes.isEmpty(), "90 with no stored row is already in force");
        assertTrue(service.set("a", 30, REASON).changed());
        var again = service.set("a", 30, "another reason text");
        assertFalse(again.changed());
        assertNull(again.warning());
        assertEquals(1, store.writes.size());
    }

    @Test
    void onlyALoweredWindowCarriesTheIrreversibilityWarning() {
        var lowered = service.set("a", 30, REASON);
        assertEquals(EventIntakeRetentionSettingsService.LOWERED_WARNING, lowered.warning(), "90 to 30 lowers the window");
        assertEquals(EventIntakeRetentionSettingsService.LOWERED_WARNING, service.set("a", 2, REASON).warning());
        assertNull(service.set("a", 60, REASON).warning(), "raising the window needs no warning");
        assertNull(service.set("a", 90, REASON).warning());
        assertTrue(lowered.ok(), "a warning never refuses");
    }

    @Test
    void theValueIsCachedForSixtySecondsAndReadAgainAfterwards() {
        store.row = new EventIntakeRetentionSettingStore.Row(10, REASON, "a", T0);
        assertEquals(10, service.effectiveDays());
        store.row = new EventIntakeRetentionSettingStore.Row(20, REASON, "a", T0);
        clock.now = T0.plus(Duration.ofSeconds(59));
        assertEquals(10, service.effectiveDays());
        assertEquals(1, store.reads);
        clock.now = T0.plus(Duration.ofSeconds(60));
        assertEquals(20, service.effectiveDays());
        assertEquals(2, store.reads);
    }

    @Test
    void aFailingReadFallsBackToNinetyAndNeverThrowsAndAFailingWriteIsStoreUnavailable() {
        store.row = new EventIntakeRetentionSettingStore.Row(10, REASON, "a", T0);
        store.failing = true;
        assertEquals(90, service.effectiveDays());
        assertEquals(Refusal.STORE_UNAVAILABLE, service.set("a", 30, REASON).refusal());
        assertTrue(store.writes.isEmpty());
        store.failing = false;
        assertEquals(10, service.effectiveDays(), "a failed read is not cached");
    }

    @Test
    void theRetentionPassUsesTheStoredWindowAndAFailingReadNeverFailsThePass() {
        var cutoffs = new ArrayList<Instant>();
        EventIntakeEventStore events = new EventIntakeEventStore() {
            @Override
            public Stored record(EventRecord event, KillSwitchState killSwitch) {
                throw new UnsupportedOperationException();
            }

            @Override
            public Stored recordChange(ChangeRecord change) {
                throw new UnsupportedOperationException();
            }

            @Override
            public java.util.Optional<PublishSession> publishSession(String sourceId, String sessionUid) {
                throw new UnsupportedOperationException();
            }

            @Override
            public int deletePublishChangesBefore(Instant cutoff, int limit) {
                return 0;
            }

            @Override
            public int deletePublishSessionsBefore(Instant cutoff, int limit) {
                return 0;
            }

            @Override
            public java.util.Map<String, SourceSummary> summaries(Instant now) {
                throw new UnsupportedOperationException();
            }

            @Override
            public int deleteEventsBefore(Instant cutoff, int limit) {
                cutoffs.add(cutoff);
                return 0;
            }

            @Override
            public int deleteIdleScopesBefore(Instant cutoff, int limit) {
                cutoffs.add(cutoff);
                return 0;
            }
        };
        var retention = new EventIntakeRetention(events, Clock.fixed(T0, ZoneOffset.UTC), true, service::effectiveDays);
        assertEquals(0, retention.pass().failures());
        assertEquals(T0.minus(Duration.ofDays(90)), cutoffs.get(0), "no row: the default window");
        store.row = new EventIntakeRetentionSettingStore.Row(3, REASON, "a", T0);
        clock.now = T0.plusSeconds(61);
        cutoffs.clear();
        assertEquals(0, retention.pass().failures());
        assertEquals(T0.minus(Duration.ofDays(3)), cutoffs.get(0), "the stored window");
        assertEquals(T0.minus(Duration.ofDays(3)), cutoffs.get(1));
        store.failing = true;
        clock.now = T0.plusSeconds(200);
        cutoffs.clear();
        assertEquals(0, retention.pass().failures(), "an unreadable setting never fails the pass");
        assertEquals(T0.minus(Duration.ofDays(90)), cutoffs.get(0));
        var brokenSupplier = new EventIntakeRetention(events, Clock.fixed(T0, ZoneOffset.UTC), true, () -> {
            throw new IllegalStateException("boom");
        });
        cutoffs.clear();
        assertEquals(0, brokenSupplier.pass().failures());
        assertEquals(T0.minus(Duration.ofDays(90)), cutoffs.get(0));
        var outOfRange = new EventIntakeRetention(events, Clock.fixed(T0, ZoneOffset.UTC), true, () -> 1);
        cutoffs.clear();
        outOfRange.pass();
        assertEquals(T0.minus(Duration.ofDays(90)), cutoffs.get(0), "a value outside 2 to 90 is never used");
    }
}
