package com.securityexpert.nexus.ui2.service.eventintake.liveness;

import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventIntakeCounterRollup.DedupeWindow;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventIntakeCounterRollup.OutcomeKind;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventIntakeCounterRollup.RollupSnapshot;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventIntakeCounterRollup.SourceHourKey;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventIntakeCounterRollup.UnenrolledHourKey;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EventIntakeCounterRollupTest {

    private static final Instant HOUR_10 = Instant.parse("2026-11-27T10:00:00Z");
    private static final Instant HOUR_10_MID = Instant.parse("2026-11-27T10:23:45Z");
    private static final Instant HOUR_11 = Instant.parse("2026-11-27T11:00:00Z");

    @Test
    void unenrolledAddressClassMapsRfc1918OtherIpv4AndIpv6WithoutRetainingIps() throws Exception {
        List<String> rfc1918Ips = List.of("10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1");
        List<String> otherIpv4Ips = List.of("172.15.255.255", "172.32.0.1", "198.51.100.1");
        List<String> ipv6Ips = List.of("2001:db8::1");

        EventIntakeCounterRollup rollup = new EventIntakeCounterRollup();

        for (String ip : rfc1918Ips) {
            InetAddress addr = InetAddress.getByName(ip);
            assertEquals(UnenrolledAddressClass.RFC1918, UnenrolledAddressClass.classify(addr));
            assertEquals(UnenrolledAddressClass.RFC1918, rollup.recordUnenrolledDrop(addr, HOUR_10_MID));
        }
        for (String ip : otherIpv4Ips) {
            InetAddress addr = InetAddress.getByName(ip);
            assertEquals(UnenrolledAddressClass.OTHER_IPV4, UnenrolledAddressClass.classify(addr));
            assertEquals(UnenrolledAddressClass.OTHER_IPV4, rollup.recordUnenrolledDrop(addr, HOUR_10_MID));
        }
        for (String ip : ipv6Ips) {
            InetAddress addr = InetAddress.getByName(ip);
            assertEquals(UnenrolledAddressClass.IPV6, UnenrolledAddressClass.classify(addr));
            assertEquals(UnenrolledAddressClass.IPV6, rollup.recordUnenrolledDrop(addr, HOUR_10_MID));
        }

        String rollupToString = rollup.toString();
        RollupSnapshot snapshot = rollup.drain();
        String snapshotToString = snapshot.toString();

        assertEquals(4L, snapshot.unenrolledDropCounts().get(new UnenrolledHourKey(HOUR_10, UnenrolledAddressClass.RFC1918)));
        assertEquals(3L, snapshot.unenrolledDropCounts().get(new UnenrolledHourKey(HOUR_10, UnenrolledAddressClass.OTHER_IPV4)));
        assertEquals(1L, snapshot.unenrolledDropCounts().get(new UnenrolledHourKey(HOUR_10, UnenrolledAddressClass.IPV6)));

        for (String ip : List.of(
                "10.0.0.1", "172.16.0.1", "172.31.255.254", "172.32.0.1",
                "192.168.1.1", "198.51.100.1", "2001:db8::1")) {
            assertFalse(rollupToString.contains(ip), "Rollup toString must never contain IP " + ip);
            assertFalse(snapshotToString.contains(ip), "Snapshot toString must never contain IP " + ip);
        }
    }

    @Test
    void perSourceHourCounterIncrementAndAtomicDrainClearing() {
        EventIntakeCounterRollup rollup = new EventIntakeCounterRollup();
        UUID sourceA = UUID.fromString("11111111-1111-1111-1111-111111111111");
        UUID sourceB = UUID.fromString("22222222-2222-2222-2222-222222222222");

        for (OutcomeKind kind : OutcomeKind.values()) {
            rollup.incrementOutcome(sourceA, HOUR_10_MID, kind);
        }
        rollup.incrementOutcome(sourceA, HOUR_10.plusSeconds(59), OutcomeKind.DEBOUNCED, 4L);
        rollup.incrementOutcome(sourceB, HOUR_11, OutcomeKind.TRANSPORT_DOWNGRADE_REFUSED, 2L);

        RollupSnapshot firstDrain = rollup.drain();
        SourceHourKey keyA = new SourceHourKey(sourceA, HOUR_10);
        SourceHourKey keyB = new SourceHourKey(sourceB, HOUR_11);

        assertEquals(OutcomeKind.values().length, firstDrain.sourceOutcomeCounts().get(keyA).size());
        assertEquals(5L, firstDrain.sourceOutcomeCounts().get(keyA).get(OutcomeKind.DEBOUNCED));
        assertEquals(1L, firstDrain.sourceOutcomeCounts().get(keyA).get(OutcomeKind.QUEUE_FULL));
        assertEquals(2L, firstDrain.sourceOutcomeCounts().get(keyB).get(OutcomeKind.TRANSPORT_DOWNGRADE_REFUSED));

        // Snapshot maps are immutable.
        assertThrows(UnsupportedOperationException.class, () -> firstDrain.sourceOutcomeCounts().clear());
        assertThrows(UnsupportedOperationException.class, () -> firstDrain.sourceOutcomeCounts().get(keyA).clear());

        // Second drain immediately after is empty.
        RollupSnapshot secondDrain = rollup.drain();
        assertTrue(secondDrain.isEmpty());
    }

    @Test
    void hourlyTransitionRowCapAllowsSixtyThenCapsAndResetsNextHour() {
        EventIntakeCounterRollup rollup = new EventIntakeCounterRollup();
        UUID sourceId = UUID.fromString("33333333-3333-3333-3333-333333333333");

        for (int i = 0; i < EventIntakeCounterRollup.MAX_TRANSITION_ROWS_PER_SOURCE_PER_HOUR; i++) {
            assertTrue(rollup.tryAcquireTransitionRow(sourceId, HOUR_10.plusSeconds(i)));
        }

        // 61st call in the same UTC hour fails and increments CAPPED.
        assertFalse(rollup.tryAcquireTransitionRow(sourceId, HOUR_10.plusSeconds(120)));

        RollupSnapshot drained = rollup.drain();
        assertEquals(
                1L,
                drained.sourceOutcomeCounts()
                        .get(new SourceHourKey(sourceId, HOUR_10))
                        .get(OutcomeKind.CAPPED)
        );

        // Draining counters must NOT reset the active hour's transition-row cap.
        assertFalse(rollup.tryAcquireTransitionRow(sourceId, HOUR_10.plusSeconds(180)));
        RollupSnapshot afterSecondCap = rollup.drain();
        assertEquals(
                1L,
                afterSecondCap.sourceOutcomeCounts()
                        .get(new SourceHourKey(sourceId, HOUR_10))
                        .get(OutcomeKind.CAPPED)
        );

        // Next UTC hour resets the budget back to 60.
        for (int i = 0; i < EventIntakeCounterRollup.MAX_TRANSITION_ROWS_PER_SOURCE_PER_HOUR; i++) {
            assertTrue(rollup.tryAcquireTransitionRow(sourceId, HOUR_11.plusSeconds(i)));
        }
        assertFalse(rollup.tryAcquireTransitionRow(sourceId, HOUR_11.plusSeconds(120)));
    }

    @Test
    void dedupeBucketsAcrossUtcMidnight() {
        Instant fiveMinutesPastMidnight = Instant.parse("2026-11-27T00:05:00Z");
        DedupeWindow window = EventIntakeCounterRollup.dedupeBucketsFor(fiveMinutesPastMidnight);

        assertEquals(LocalDate.of(2026, 11, 27), window.today());
        assertEquals(LocalDate.of(2026, 11, 26), window.yesterday());
        assertEquals(Instant.parse("2026-11-26T00:05:00Z"), window.cutoff());
    }

    @Test
    void concurrentIncrementsAndDrainsPreserveExactTotals() throws Exception {
        EventIntakeCounterRollup rollup = new EventIntakeCounterRollup();
        UUID sourceId = UUID.fromString("44444444-4444-4444-4444-444444444444");
        int threads = 4;
        int incrementsPerThread = 500;
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            for (int t = 0; t < threads; t++) {
                pool.submit(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < incrementsPerThread; i++) {
                            rollup.incrementOutcome(sourceId, HOUR_10_MID, OutcomeKind.RATE_DROPPED);
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            long drainedTotal = 0L;
            while (!done.await(1, TimeUnit.MILLISECONDS)) {
                RollupSnapshot snap = rollup.drain();
                var perOutcome = snap.sourceOutcomeCounts().get(new SourceHourKey(sourceId, HOUR_10));
                if (perOutcome != null) {
                    drainedTotal += perOutcome.getOrDefault(OutcomeKind.RATE_DROPPED, 0L);
                }
            }
            RollupSnapshot finalSnap = rollup.drain();
            var perOutcome = finalSnap.sourceOutcomeCounts().get(new SourceHourKey(sourceId, HOUR_10));
            if (perOutcome != null) {
                drainedTotal += perOutcome.getOrDefault(OutcomeKind.RATE_DROPPED, 0L);
            }
            assertEquals((long) threads * incrementsPerThread, drainedTotal);
        } finally {
            pool.shutdownNow();
        }
    }
}
