package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.SourceRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;

/**
 * The degraded flag of a direct-feed source reads the stored hourly counters of the last 7 days as well as this pod's memory
 * (design 7.1): a degrading outcome stored two days ago still reads degraded on a freshly started pod, an old or unrelated row does
 * not, and an unreadable store is never read as clean. The number of days is the operator's DEGRADED lookback (V389; 7 shipped):
 * the tests of the other lookbacks read it through the supplier of the status source. Time is the fixed clock.
 */
class DirectSyslogDegradedSevenDaysTest {

    private static final Instant NOW = Instant.parse("2026-12-12T10:20:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final Instant HOUR = Instant.parse("2026-12-12T10:00:00Z");
    private static final Instant WINDOW_START = HOUR.minus(Duration.ofDays(7));
    private static final String SOURCE = "cp-src-1";
    private static final String OTHER = "cp-src-2";

    /** A counter store for tests: fixed rows, a read counter and an optional failure. */
    private static final class FakeCounterStore implements EventIntakeCounterStore {
        final List<HourRow> rows = new ArrayList<>();
        RuntimeException failure;
        int reads;

        @Override
        public void addHourCounts(Instant hourBucket, List<Delta> deltas) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<HourRow> readRange(Instant fromInclusive, Instant toExclusive) {
            reads++;
            if (failure != null) {
                throw failure;
            }
            return rows.stream()
                    .filter(r -> !r.hourBucket().isBefore(fromInclusive) && r.hourBucket().isBefore(toExclusive))
                    .toList();
        }

        @Override
        public int deleteOlderThan(Instant cutoff, int limit) {
            throw new UnsupportedOperationException();
        }
    }

    private final InMemoryEventIntakeReceiverStore receiverStore = new InMemoryEventIntakeReceiverStore();
    private final FakeCounterStore counters = new FakeCounterStore();
    private final List<DirectSyslogReceiverRuntime> runtimes = new ArrayList<>();
    private int port;

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private DirectSyslogReceiverRuntime runtime;
    private EventIntakeReceiverService service;

    private DirectSyslogEventTriggerStatusSource source(EventIntakeCounterStore store, String... sourceIds) {
        return source(store, () -> EffectiveDegradedLookback.SHIPPED, sourceIds);
    }

    private DirectSyslogEventTriggerStatusSource source(
            EventIntakeCounterStore store, Supplier<EffectiveDegradedLookback> lookback, String... sourceIds) {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        service = new EventIntakeReceiverService(receiverStore, runtime);
        int n = 10;
        for (String id : sourceIds) {
            // The loopback address is enrolled for the first source only so a test can send it a frame; the rest are synthetic.
            String address = n == 10 ? "127.0.0.1" : "192.0.2." + n;
            receiverStore.sources.add(new SourceRow(id, "CHECK_POINT", address, "FW-TANGO-04", "synthetic-admin",
                    InMemoryEventIntakeReceiverStore.AT));
            n++;
        }
        service.sync();
        return new DirectSyslogEventTriggerStatusSource(service, CLOCK, null, store, lookback);
    }

    private static EventIntakeCounterStore.HourRow row(Instant hour, String sourceId, String outcome, long count) {
        return new EventIntakeCounterStore.HourRow(hour, sourceId, outcome, count);
    }

    private static SourceStatus of(List<SourceStatus> all, String sourceId) {
        return all.stream().filter(s -> s.sourceId().equals(sourceId)).findFirst().orElseThrow();
    }

    @Test
    void aFloodFuseStoredSixDaysAgoReadsDegradedOnAFreshPod() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(6)), SOURCE, "FLOOD_FUSE", 3));
        var status = source(counters, SOURCE).sources().get(0);
        assertEquals(0L, status.countsSinceStart().get("FLOOD_FUSE"), "the since-start counts stay this pod's own");
        assertEquals(Boolean.TRUE, status.degradedLast7d());
    }

    @Test
    void everyDegradingOutcomeStoredInTheWindowDegrades() {
        for (String outcome : List.of("FLOOD_FUSE", "RATE_LIMITED_SOURCE", "RATE_LIMITED_GLOBAL", "QUEUE_FULL", "CONNECTION_LIMIT",
                "OVERSIZE", "FRAMING_ERROR", "RECORD_FAILED")) {
            counters.rows.clear();
            counters.rows.add(row(HOUR.minus(Duration.ofHours(2)), SOURCE, outcome, 1));
            assertEquals(Boolean.TRUE, source(counters, SOURCE).sources().get(0).degradedLast7d(), outcome);
        }
    }

    @Test
    void theSameRowEightDaysAgoIsOutsideTheWindowAndReadsNull() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(8)), SOURCE, "FLOOD_FUSE", 3));
        assertNull(source(counters, SOURCE).sources().get(0).degradedLast7d());
    }

    @Test
    void theFirstHourOfTheWindowCountsAndTheHourBeforeDoesNot() {
        counters.rows.add(row(WINDOW_START.minus(Duration.ofHours(1)), SOURCE, "OVERSIZE", 1));
        assertNull(source(counters, SOURCE).sources().get(0).degradedLast7d(), "the hour before the window");
        counters.rows.add(row(WINDOW_START, SOURCE, "OVERSIZE", 1));
        assertEquals(Boolean.TRUE, source(counters, SOURCE).sources().get(0).degradedLast7d(), "the first hour of the window");
    }

    @Test
    void theCurrentHourCounts() {
        counters.rows.add(row(HOUR, SOURCE, "QUEUE_FULL", 1));
        assertEquals(Boolean.TRUE, source(counters, SOURCE).sources().get(0).degradedLast7d());
    }

    @Test
    void aDegradingRowOfAnotherSourceOrTheUnenrolledIdDoesNotDegradeThisSource() {
        counters.rows.add(row(HOUR, OTHER, "FLOOD_FUSE", 5));
        counters.rows.add(row(HOUR, EventIntakeCounterStore.UNENROLLED_SOURCE_ID, "RATE_LIMITED_GLOBAL", 5));
        var all = source(counters, SOURCE, OTHER).sources();
        assertNull(of(all, SOURCE).degradedLast7d());
        assertEquals(Boolean.TRUE, of(all, OTHER).degradedLast7d());
    }

    @Test
    void anAcceptedDuplicateAndTickOnlyHistoryStaysNullNeverFalse() {
        counters.rows.add(row(HOUR, SOURCE, "ACCEPTED", 100));
        counters.rows.add(row(HOUR, SOURCE, "DUPLICATE", 4));
        counters.rows.add(row(HOUR, SOURCE, "UNPARSABLE", 4));
        counters.rows.add(row(HOUR, SOURCE, EventIntakeCounterStore.FLUSH_TICK, 120));
        assertNull(source(counters, SOURCE).sources().get(0).degradedLast7d());
    }

    @Test
    void anUnreadableStoreKeepsAMemoryDegradedSourceTrueAndAMemoryCleanSourceNullNeverFalse() throws Exception {
        counters.failure = new IllegalStateException("db down 192.0.2.99");
        var statusSource = source(counters, SOURCE, OTHER);
        assertNull(of(statusSource.sources(), SOURCE).degradedLast7d(), "memory clean + unreadable store is not clean");

        // Make the first source degraded in memory with one oversize datagram to the loopback listener.
        port = freeUdpPort();
        assertTrue(service.setListener("synthetic-security-admin", "UDP", port, "pilot gateway intake").ok());
        try (DatagramSocket client = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            byte[] frame = new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 100];
            client.send(new DatagramPacket(frame, frame.length, InetAddress.getLoopbackAddress(), port));
        }
        awaitTrue(() -> runtime.countersFor(SOURCE).count(ReceiveOutcome.OVERSIZE) == 1);
        var all = statusSource.sources();
        assertEquals(Boolean.TRUE, of(all, SOURCE).degradedLast7d());
        assertNull(of(all, OTHER).degradedLast7d());
    }

    @Test
    void aNullStoreBehavesAsBefore() {
        counters.rows.add(row(HOUR, SOURCE, "FLOOD_FUSE", 5));
        assertNull(source(null, SOURCE).sources().get(0).degradedLast7d(), "stored rows are not consulted without a store");
    }

    @Test
    void theStoreIsReadOncePerCallForAnyNumberOfSources() {
        counters.rows.add(row(HOUR, "cp-src-3", "FLOOD_FUSE", 1));
        var statusSource = source(counters, SOURCE, OTHER, "cp-src-3", "cp-src-4");
        var all = statusSource.sources();
        assertEquals(1, counters.reads);
        assertEquals(Boolean.TRUE, of(all, "cp-src-3").degradedLast7d());
        statusSource.sources();
        assertEquals(2, counters.reads);
    }

    private static Supplier<EffectiveDegradedLookback> lookback(int days) {
        return () -> EffectiveDegradedLookback.of(days, 90, false);
    }

    private static Boolean degraded(DirectSyslogEventTriggerStatusSource statusSource) {
        return statusSource.sources().get(0).degradedLast7d();
    }

    @Test
    void aDroppedFrameHourFiveDaysAgoDegradesWithLookbackSevenAndFourteenAndNotWithThree() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(5)), SOURCE, "RATE_LIMITED_SOURCE", 2));
        assertEquals(Boolean.TRUE, degraded(source(counters, lookback(7), SOURCE)));
        assertEquals(Boolean.TRUE, degraded(source(counters, lookback(14), SOURCE)));
        assertNull(degraded(source(counters, lookback(3), SOURCE)), "a quiet source reads healthy sooner with a short lookback; never FALSE");
        assertEquals("DEGRADED",
                EventSourceLiveness.derive(source(counters, lookback(14), SOURCE).sources().get(0), NOW),
                "the liveness state follows the flag");
    }

    @Test
    void anHourTenDaysAgoDegradesOnlyWithLookbackFourteen() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(10)), SOURCE, "OVERSIZE", 1));
        assertNull(degraded(source(counters, lookback(7), SOURCE)));
        assertNull(degraded(source(counters, lookback(9), SOURCE)));
        assertEquals(Boolean.TRUE, degraded(source(counters, lookback(14), SOURCE)));
    }

    @Test
    void theWindowEdgeFollowsTheLookbackInWholeUtcHours() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(3)).minus(Duration.ofHours(1)), SOURCE, "QUEUE_FULL", 1));
        assertNull(degraded(source(counters, lookback(3), SOURCE)), "the hour before a three day window");
        counters.rows.add(row(HOUR.minus(Duration.ofDays(3)), SOURCE, "QUEUE_FULL", 1));
        assertEquals(Boolean.TRUE, degraded(source(counters, lookback(3), SOURCE)), "the first hour of a three day window");
    }

    @Test
    void aLookbackCutByTheCounterRetentionReadsOnlyTheKeptDays() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(12)), SOURCE, "FRAMING_ERROR", 1));
        Supplier<EffectiveDegradedLookback> cut = () -> EffectiveDegradedLookback.of(14, 10, false);
        assertEquals(10, cut.get().days());
        assertNull(degraded(source(counters, cut, SOURCE)), "the counters of day 12 are not kept, so they are not read");
    }

    @Test
    void aFailingOrEmptyLookbackSupplierFallsBackToSevenDays() {
        counters.rows.add(row(HOUR.minus(Duration.ofDays(6)), SOURCE, "FLOOD_FUSE", 1));
        counters.rows.add(row(HOUR.minus(Duration.ofDays(9)), OTHER, "FLOOD_FUSE", 1));
        Supplier<EffectiveDegradedLookback> failing = () -> {
            throw new IllegalStateException("settings down");
        };
        var all = source(counters, failing, SOURCE, OTHER).sources();
        assertEquals(Boolean.TRUE, of(all, SOURCE).degradedLast7d());
        assertNull(of(all, OTHER).degradedLast7d());
        assertEquals(Boolean.TRUE, of(source(counters, () -> null, SOURCE, OTHER).sources(), SOURCE).degradedLast7d());
    }

    private static int freeUdpPort() throws IOException {
        for (int attempt = 0; attempt < 50; attempt++) {
            try (ServerSocket tcp = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                int candidate = tcp.getLocalPort();
                try (DatagramSocket udp = new DatagramSocket(candidate, InetAddress.getLoopbackAddress())) {
                    return candidate;
                } catch (IOException busy) {
                    // try another
                }
            }
        }
        throw new IOException("no free port");
    }

    private static void awaitTrue(BooleanSupplier condition) throws InterruptedException {
        for (int i = 0; i < 100 && !condition.getAsBoolean(); i++) {
            Thread.sleep(50);
        }
        assertTrue(condition.getAsBoolean(), "the receiver did not process the frame in time");
    }
}
