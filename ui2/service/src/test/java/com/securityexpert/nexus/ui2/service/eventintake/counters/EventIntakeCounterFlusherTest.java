package com.securityexpert.nexus.ui2.service.eventintake.counters;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.service.eventintake.counters.EventIntakeCounterFlusher.PassResult;
import com.securityexpert.nexus.ui2.service.eventintake.counters.EventIntakeCounterFlusher.Reading;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

/** The flusher stores differences of the receiver's cumulative counts, once, in the hour of the pass, with a heartbeat. */
class EventIntakeCounterFlusherTest {

    /** A clock the test moves. */
    private static final class MovingClock extends Clock {
        private Instant now = Instant.parse("2026-12-05T10:20:00Z");

        void advance(Duration by) {
            now = now.plus(by);
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private record Write(Instant hour, List<EventIntakeCounterStore.Delta> deltas) {
    }

    private static final class FakeStore implements EventIntakeCounterStore {
        final List<Write> writes = new ArrayList<>();
        boolean failing;

        @Override
        public void addHourCounts(Instant hourBucket, List<Delta> deltas) {
            if (failing) {
                throw new IllegalStateException("store down at 192.0.2.9");
            }
            writes.add(new Write(hourBucket, List.copyOf(deltas)));
        }

        @Override
        public List<HourRow> readRange(Instant fromInclusive, Instant toExclusive) {
            return List.of();
        }

        @Override
        public int deleteOlderThan(Instant cutoff, int limit) {
            return 0;
        }
    }

    private final MovingClock clock = new MovingClock();
    private final FakeStore store = new FakeStore();
    private final AtomicReference<Optional<Reading>> reading = new AtomicReference<>(Optional.empty());
    private final EventIntakeCounterFlusher flusher = new EventIntakeCounterFlusher(reading::get, store, clock);

    private static Map<ReceiveOutcome, Long> counts(Object... pairs) {
        EnumMap<ReceiveOutcome, Long> map = new EnumMap<>(ReceiveOutcome.class);
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((ReceiveOutcome) pairs[i], ((Number) pairs[i + 1]).longValue());
        }
        return map;
    }

    private void receiverShows(Map<String, Map<ReceiveOutcome, Long>> bySource, Map<ReceiveOutcome, Long> unenrolled) {
        reading.set(Optional.of(new Reading(true, bySource, unenrolled)));
    }

    private static List<String> flat(Write write) {
        return write.deltas().stream().map(d -> d.sourceId() + "/" + d.outcome() + "=" + d.count()).toList();
    }

    @Test
    void theFirstPassStoresTheCumulativeValuesAndTheSecondOnlyTheDifference() {
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 5, ReceiveOutcome.DUPLICATE, 1)),
                counts(ReceiveOutcome.UNKNOWN_SOURCE, 7));
        assertEquals(PassResult.STORED, flusher.flush());
        assertEquals(List.of("/UNKNOWN_SOURCE=7", "src-a/ACCEPTED=5", "src-a/DUPLICATE=1"), flat(store.writes.get(0)));
        assertEquals(Instant.parse("2026-12-05T10:00:00Z"), store.writes.get(0).hour());

        clock.advance(Duration.ofSeconds(30));
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 9, ReceiveOutcome.DUPLICATE, 1)),
                counts(ReceiveOutcome.UNKNOWN_SOURCE, 7));
        assertEquals(PassResult.STORED, flusher.flush());
        assertEquals(List.of("src-a/ACCEPTED=4"), flat(store.writes.get(1)));
    }

    @Test
    void aLowerValueMeansTheReceiverRestartedAndStoresTheCurrentValue() {
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 50)), Map.of());
        flusher.flush();
        clock.advance(Duration.ofSeconds(30));
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 3)), Map.of());
        flusher.flush();
        assertEquals(List.of("src-a/ACCEPTED=3"), flat(store.writes.get(1)));
        clock.advance(Duration.ofSeconds(30));
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 4)), Map.of());
        flusher.flush();
        assertEquals(List.of("src-a/ACCEPTED=1"), flat(store.writes.get(2)));
    }

    @Test
    void aFailingStoreKeepsTheRememberedValuesSoTheNextPassStoresTheWholeDifferenceOnce() {
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 5)), Map.of());
        flusher.flush();
        store.failing = true;
        clock.advance(Duration.ofSeconds(30));
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 8)), Map.of());
        assertEquals(PassResult.STORE_FAILED, flusher.flush());
        clock.advance(Duration.ofSeconds(30));
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 12)), Map.of());
        assertEquals(PassResult.STORE_FAILED, flusher.flush());
        store.failing = false;
        clock.advance(Duration.ofSeconds(30));
        assertEquals(PassResult.STORED, flusher.flush());
        assertEquals(2, store.writes.size());
        assertEquals(List.of("src-a/ACCEPTED=7"), flat(store.writes.get(1)));
        // and nothing is stored twice afterwards
        clock.advance(Duration.ofSeconds(30));
        flusher.flush();
        assertEquals(List.of(), flat(store.writes.get(2)));
    }

    @Test
    void anHourBoundaryBetweenTwoPassesPutsTheDifferencesInTwoHourRows() {
        clock.advance(Duration.ofMinutes(39).plusSeconds(40)); // 10:59:40
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 2)), Map.of());
        flusher.flush();
        clock.advance(Duration.ofSeconds(30)); // 11:00:10
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 6)), Map.of());
        flusher.flush();
        assertEquals(Instant.parse("2026-12-05T10:00:00Z"), store.writes.get(0).hour());
        assertEquals(Instant.parse("2026-12-05T11:00:00Z"), store.writes.get(1).hour());
        assertEquals(List.of("src-a/ACCEPTED=2"), flat(store.writes.get(0)));
        assertEquals(List.of("src-a/ACCEPTED=4"), flat(store.writes.get(1)));
    }

    @Test
    void everyPassOfAListeningReceiverIsStoredEvenWhenItCountedNothing() {
        receiverShows(Map.of(), Map.of());
        assertEquals(PassResult.STORED, flusher.flush());
        assertEquals(PassResult.STORED, flusher.flush());
        assertEquals(2, store.writes.size());
        assertTrue(store.writes.get(0).deltas().isEmpty(), "the store adds the FLUSH_TICK itself, in the same transaction");
    }

    @Test
    void noReceiverWritesNothingAndNoTick() {
        reading.set(Optional.empty());
        assertEquals(PassResult.NOT_MEASURED, flusher.flush());
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void aReceiverThatIsNotListeningAndCountedNothingNewWritesNothing_butNewCountsAreNotLost() {
        reading.set(Optional.of(new Reading(false, Map.of(), Map.of())));
        assertEquals(PassResult.NOT_MEASURED, flusher.flush());
        assertTrue(store.writes.isEmpty());
        reading.set(Optional.of(new Reading(false, Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 2)), Map.of())));
        assertEquals(PassResult.STORED, flusher.flush());
        assertEquals(List.of("src-a/ACCEPTED=2"), flat(store.writes.get(0)));
    }

    @Test
    void anUnreadableReceiverIsNotMeasuredAndNeverThrows() {
        EventIntakeCounterFlusher broken = new EventIntakeCounterFlusher(() -> {
            throw new IllegalStateException("boom");
        }, store, clock);
        assertEquals(PassResult.NOT_MEASURED, broken.flush());
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void closeFlushesOnce() {
        receiverShows(Map.of("src-a", counts(ReceiveOutcome.ACCEPTED, 1)), Map.of());
        flusher.close();
        assertEquals(1, store.writes.size());
    }
}
