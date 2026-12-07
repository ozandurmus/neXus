package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder.ConnectionDecision;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder.FrameDecision;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder.SourceCounters;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder.SourceStatus;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WireSpeedShedderTest {

    private static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(Instant initial) {
            this.current = initial;
        }

        void advance(Duration delta) {
            this.current = this.current.plus(delta);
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
            return current;
        }
    }

    @Test
    void enforcesPerSourceBurst500AndSustainedRefill50PerSecond() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);

        // Burst of 500 frames admitted immediately.
        for (int i = 0; i < 500; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 128));
            shedder.releaseQueueSlot();
        }
        // 501st is RATE_DROPPED.
        assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 128));

        // After 1 second, 50 tokens refill.
        clock.advance(Duration.ofSeconds(1));
        for (int i = 0; i < 50; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 128));
            shedder.releaseQueueSlot();
        }
        assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 128));

        // After 20 seconds of silence, burst is capped at 500 (not 1,000).
        clock.advance(Duration.ofSeconds(20));
        for (int i = 0; i < 500; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 128));
            shedder.releaseQueueSlot();
        }
        assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 128));

        SourceCounters counters = shedder.countersForSource("src-1");
        assertEquals(1_050L, counters.admitted());
        assertEquals(3L, counters.rateDropped());
    }

    @Test
    void enforcesGlobal2000PerSecondParserBudgetAcrossSources() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);

        // 5 sources x 400 messages = 2,000 messages admitted in the same instant (queue drained).
        for (int s = 0; s < 5; s++) {
            String src = "src-" + s;
            String conn = "conn-" + s;
            for (int i = 0; i < 400; i++) {
                assertEquals(FrameDecision.ADMITTED, shedder.admitFrame(conn, src, 64));
                shedder.releaseQueueSlot();
            }
        }

        // Source 5 still has full per-source burst (500), but global 2,000/s budget is exhausted.
        assertEquals(FrameDecision.GLOBAL_RATE_DROPPED, shedder.admitFrame("conn-5", "src-5", 64));

        // After 1 second, global budget refills by 2,000/s.
        clock.advance(Duration.ofSeconds(1));
        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-5", "src-5", 64));
        shedder.releaseQueueSlot();
    }

    @Test
    void enforcesBounded1000SlotCandidateQueue() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);

        // Fill 1,000 slots across 3 sources (400 + 400 + 200) without draining.
        for (int i = 0; i < 400; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-a", "src-a", 64));
        }
        for (int i = 0; i < 400; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-b", "src-b", 64));
        }
        for (int i = 0; i < 200; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-c", "src-c", 64));
        }
        assertEquals(1_000, shedder.currentQueueDepth());

        // 1,001st frame hits QUEUE_FULL even though src-c has 300 tokens and global has 1,000 tokens.
        assertEquals(FrameDecision.QUEUE_FULL, shedder.admitFrame("conn-c", "src-c", 64));
        assertEquals(1L, shedder.countersForSource("src-c").queueFull());

        // Releasing 3 slots admits exactly 3 more frames before hitting QUEUE_FULL again.
        shedder.releaseQueueSlots(3);
        assertEquals(997, shedder.currentQueueDepth());
        for (int i = 0; i < 3; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-c", "src-c", 64));
        }
        assertEquals(FrameDecision.QUEUE_FULL, shedder.admitFrame("conn-c", "src-c", 64));
    }

    @Test
    void tripsFloodFuseOnSustainedOver5000MsgsPerSecFor10SecondsWith60SecondCooldown() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);

        assertEquals(ConnectionDecision.ACCEPTED,
                shedder.tryAcquireConnection("conn-flood", "peer-key-1", "src-flood"));

        // Exact boundary 5,000 msg/s for 10 seconds must NOT trip the fuse.
        for (int sec = 0; sec < 10; sec++) {
            for (int m = 0; m < 5_000; m++) {
                FrameDecision d = shedder.admitFrame("conn-flood", "src-flood", 64);
                assertTrue(d == FrameDecision.ADMITTED || d == FrameDecision.RATE_DROPPED);
                if (d == FrameDecision.ADMITTED) {
                    shedder.releaseQueueSlot();
                }
            }
            clock.advance(Duration.ofSeconds(1));
        }
        // Over-rate frames were shed in this phase, so the source is DEGRADED (§7.1) but not in cooldown.
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-flood"));
        assertFalse(shedder.isInCooldown("src-flood"));

        // Now sustain 5,001 msg/s for 9 seconds -> not tripped yet.
        for (int sec = 0; sec < 9; sec++) {
            for (int m = 0; m < 5_001; m++) {
                FrameDecision d = shedder.admitFrame("conn-flood", "src-flood", 64);
                assertTrue(d != FrameDecision.FLOOD_FUSE_TRIPPED, "Should not trip on second " + (sec + 1));
                if (d == FrameDecision.ADMITTED) {
                    shedder.releaseQueueSlot();
                }
            }
            clock.advance(Duration.ofSeconds(1));
        }
        // Over-rate frames were shed in this phase, so the source is DEGRADED (§7.1) but not in cooldown.
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-flood"));

        // 10th consecutive second: first 5,000 frames do not trip; 5,001st trips FLOOD_FUSE_TRIPPED.
        for (int m = 0; m < 5_000; m++) {
            FrameDecision d = shedder.admitFrame("conn-flood", "src-flood", 64);
            assertTrue(d != FrameDecision.FLOOD_FUSE_TRIPPED);
            if (d == FrameDecision.ADMITTED) {
                shedder.releaseQueueSlot();
            }
        }
        assertEquals(FrameDecision.FLOOD_FUSE_TRIPPED, shedder.admitFrame("conn-flood", "src-flood", 64));
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-flood"));
        assertTrue(shedder.isInCooldown("src-flood"));
        assertTrue(shedder.isInCooldown("peer-key-1"));

        // Caller closes socket and peer attempts to reconnect during 60s cooldown.
        shedder.releaseConnection("conn-flood");
        clock.advance(Duration.ofSeconds(59));
        assertEquals(ConnectionDecision.COOLDOWN_ACTIVE,
                shedder.tryAcquireConnection("conn-flood-retry-1", "peer-key-1", "src-flood"));

        // At exactly 60s after trip, cooldown expires and reconnect is accepted.
        clock.advance(Duration.ofSeconds(1));
        assertFalse(shedder.isInCooldown("peer-key-1"));
        assertEquals(ConnectionDecision.ACCEPTED,
                shedder.tryAcquireConnection("conn-flood-retry-2", "peer-key-1", "src-flood"));
    }

    @Test
    void tripsFloodFuseOnSustainedOver10MiBPerSecFor10SecondsAndResetsOnQuietGap() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T13:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);

        assertEquals(ConnectionDecision.ACCEPTED,
                shedder.tryAcquireConnection("conn-bytes", "peer-bytes", "src-bytes"));

        // 10 MiB = 10,485,760 bytes. Send 2,000 frames x 5,243 bytes = 10,486,000 bytes/s (> 10 MiB/s)
        // while staying well below 5,000 msg/s.
        // First send 9 seconds, then 1 quiet second -> must reset streak and NOT trip.
        for (int sec = 0; sec < 9; sec++) {
            for (int m = 0; m < 2_000; m++) {
                FrameDecision d = shedder.admitFrame("conn-bytes", "src-bytes", 5_243);
                assertTrue(d != FrameDecision.FLOOD_FUSE_TRIPPED);
                if (d == FrameDecision.ADMITTED) {
                    shedder.releaseQueueSlot();
                }
            }
            clock.advance(Duration.ofSeconds(1));
        }
        // Quiet second breaks the consecutive streak.
        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-bytes", "src-bytes", 100));
        shedder.releaseQueueSlot();
        clock.advance(Duration.ofSeconds(1));

        // 9 consecutive exceeding seconds after reset -> still not tripped.
        for (int sec = 0; sec < 9; sec++) {
            for (int m = 0; m < 2_000; m++) {
                FrameDecision d = shedder.admitFrame("conn-bytes", "src-bytes", 5_243);
                assertTrue(d != FrameDecision.FLOOD_FUSE_TRIPPED);
                if (d == FrameDecision.ADMITTED) {
                    shedder.releaseQueueSlot();
                }
            }
            clock.advance(Duration.ofSeconds(1));
        }
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-bytes"));

        // 10th consecutive second: 1,999 frames x 5,243 = 10,480,757 bytes (<= 10 MiB),
        // 2,000th frame pushes to 10,486,000 bytes (> 10 MiB) -> trips FLOOD_FUSE_TRIPPED!
        for (int m = 0; m < 1_999; m++) {
            FrameDecision d = shedder.admitFrame("conn-bytes", "src-bytes", 5_243);
            assertTrue(d != FrameDecision.FLOOD_FUSE_TRIPPED);
            if (d == FrameDecision.ADMITTED) {
                shedder.releaseQueueSlot();
            }
        }
        assertEquals(FrameDecision.FLOOD_FUSE_TRIPPED, shedder.admitFrame("conn-bytes", "src-bytes", 5_243));
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-bytes"));
        assertEquals(clock.instant().plusSeconds(60), shedder.cooldownUntil("peer-bytes").orElseThrow());
    }

    @Test
    void enforces64TotalAnd4PerPeerConnectionBounds() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T14:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);

        // 4 concurrent connections allowed per peer key; 5th rejected.
        for (int i = 0; i < 4; i++) {
            assertEquals(ConnectionDecision.ACCEPTED,
                    shedder.tryAcquireConnection("p0-c" + i, "peer-0", "src-0"));
        }
        assertEquals(4, shedder.activeConnectionCountForPeer("peer-0"));
        assertEquals(ConnectionDecision.PER_PEER_CONNECTION_LIMIT_EXCEEDED,
                shedder.tryAcquireConnection("p0-c4", "peer-0", "src-0"));

        // Fill remaining 60 connections across 15 additional peers (16 peers x 4 = 64 total).
        for (int peer = 1; peer < 16; peer++) {
            for (int i = 0; i < 4; i++) {
                assertEquals(ConnectionDecision.ACCEPTED,
                        shedder.tryAcquireConnection("p" + peer + "-c" + i, "peer-" + peer, "src-" + peer));
            }
        }
        assertEquals(64, shedder.activeConnectionCount());

        // 65th connection from a brand-new peer is rejected by global limit.
        assertEquals(ConnectionDecision.GLOBAL_CONNECTION_LIMIT_EXCEEDED,
                shedder.tryAcquireConnection("p16-c0", "peer-16", "src-16"));

        // Releasing one connection frees both global and per-peer capacity.
        shedder.releaseConnection("p0-c0");
        assertEquals(63, shedder.activeConnectionCount());
        assertEquals(3, shedder.activeConnectionCountForPeer("peer-0"));
        assertEquals(ConnectionDecision.ACCEPTED,
                shedder.tryAcquireConnection("p16-c0", "peer-16", "src-16"));
        assertEquals(64, shedder.activeConnectionCount());
    }

    @Test
    void neverSeenSourceIsUnknownAndQueueFullDegrades() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T15:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);
        assertEquals(SourceStatus.UNKNOWN, shedder.sourceStatus("src-never"));

        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("c-1", "src-q", 10));
        assertEquals(SourceStatus.HEALTHY, shedder.sourceStatus("src-q"));
        shedder.releaseQueueSlot();

        // Fill the 1,000-slot queue from many sources, then the next frame is dropped as QUEUE_FULL.
        for (int i = 0; i < 1_000; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("c-f", "src-fill-" + (i % 20), 10));
            if (i % 40 == 39) {
                clock.advance(Duration.ofSeconds(1));
            }
        }
        assertEquals(FrameDecision.QUEUE_FULL, shedder.admitFrame("c-1", "src-q", 10));
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-q"));
        clock.advance(WireSpeedShedder.DEGRADED_WINDOW.plusSeconds(1));
        assertEquals(SourceStatus.HEALTHY, shedder.sourceStatus("src-q"));
    }

    @Test
    void wallClockStepBackwardsDoesNotFreezeRefillOrAccumulateFloodSeconds() {
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T16:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);
        assertEquals(ConnectionDecision.ACCEPTED, shedder.tryAcquireConnection("c-1", "peer-1", "src-b"));

        for (int i = 0; i < 500; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("c-1", "src-b", 10));
            shedder.releaseQueueSlot();
        }
        assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("c-1", "src-b", 10));

        // Clock jumps back one hour: after 2 s of new time the bucket refills (100 tokens), not frozen.
        clock.advance(Duration.ofHours(-1));
        shedder.admitFrame("c-1", "src-b", 10);
        clock.advance(Duration.ofSeconds(2));
        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("c-1", "src-b", 10));

        // Messages from before the step are not accumulated into the new second.
        for (int i = 0; i < 4_000; i++) {
            assertTrue(shedder.admitFrame("c-1", "src-b", 1) != FrameDecision.FLOOD_FUSE_TRIPPED);
        }
        clock.advance(Duration.ofHours(-1));
        for (int i = 0; i < 4_000; i++) {
            assertTrue(shedder.admitFrame("c-1", "src-b", 1) != FrameDecision.FLOOD_FUSE_TRIPPED);
        }
    }

    private static WireSpeedShedder.Config withRates(double perSourceRate, int perSourceBurst, double globalRate, int globalBurst) {
        WireSpeedShedder.Config d = WireSpeedShedder.Config.defaults();
        return new WireSpeedShedder.Config(perSourceRate, perSourceBurst, globalRate, globalBurst, d.maxQueueSlots(),
                d.floodMaxMsgsPerSec(), d.floodMaxBytesPerSec(), d.floodSustainedSeconds(), d.floodCooldown(),
                d.maxTotalConnections(), d.maxConnectionsPerPeer());
    }

    @Test
    void aConfiguredPerSourceCapAdmitsExactlyTheBurstThenTheRefillAndCountsTheRest() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-05T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock, withRates(5.0, 10, 2_000.0, 2_000));

        for (int i = 0; i < 10; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
            shedder.releaseQueueSlot();
        }
        for (int i = 0; i < 3; i++) {
            assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 64));
        }
        clock.advance(Duration.ofSeconds(1));
        for (int i = 0; i < 5; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
            shedder.releaseQueueSlot();
        }
        assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 64));
        SourceCounters counters = shedder.countersForSource("src-1");
        assertEquals(15L, counters.admitted());
        assertEquals(4L, counters.rateDropped());
        assertEquals(0L, counters.globalRateDropped());
    }

    @Test
    void aConfiguredGlobalCapCountsTheDropAsGlobalRateDropped() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-05T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock, withRates(50.0, 500, 3.0, 4));

        for (int i = 0; i < 4; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-" + i, 64));
            shedder.releaseQueueSlot();
        }
        assertEquals(FrameDecision.GLOBAL_RATE_DROPPED, shedder.admitFrame("conn-1", "src-9", 64));
        assertEquals(1L, shedder.countersForSource("src-9").globalRateDropped());
    }

    @Test
    void reconfigureAppliesATighterCapToTheVeryNextFrameAndKeepsTheCounters() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-05T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);
        for (int i = 0; i < 100; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
            shedder.releaseQueueSlot();
        }
        assertEquals(100L, shedder.countersForSource("src-1").admitted());

        shedder.reconfigure(withRates(5.0, 10, 2_000.0, 2_000));
        assertEquals(5.0, shedder.config().perSourceRatePerSec());
        assertEquals(10, shedder.config().perSourceBurst());

        for (int i = 0; i < 10; i++) {
            assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
            shedder.releaseQueueSlot();
        }
        assertEquals(FrameDecision.RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 64), "the 11th frame meets the new burst");
        SourceCounters counters = shedder.countersForSource("src-1");
        assertEquals(110L, counters.admitted(), "the counters from before the change are kept");
        assertEquals(1L, counters.rateDropped());
        assertEquals(SourceStatus.DEGRADED, shedder.sourceStatus("src-1"));
    }

    @Test
    void reconfigureKeepsConnectionsQueueDepthAndCooldownsAndTightensTheGlobalBudgetAtOnce() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-05T12:00:00Z"));
        WireSpeedShedder shedder = new WireSpeedShedder(clock);
        assertEquals(ConnectionDecision.ACCEPTED, shedder.tryAcquireConnection("conn-1", "peer-1", "src-1"));
        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
        assertEquals(1, shedder.currentQueueDepth());

        shedder.reconfigure(withRates(50.0, 500, 2.0, 2));
        assertEquals(1, shedder.activeConnectionCount());
        assertEquals(1, shedder.currentQueueDepth());
        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
        assertEquals(FrameDecision.ADMITTED, shedder.admitFrame("conn-1", "src-1", 64));
        assertEquals(FrameDecision.GLOBAL_RATE_DROPPED, shedder.admitFrame("conn-1", "src-1", 64));
    }

    @Test
    void aCeilingValuedConfigBehavesExactlyLikeTheDefaultConstants() {
        WireSpeedShedder.Config ceilings = withRates(50, 500, 2_000, 2_000);
        assertEquals(WireSpeedShedder.Config.defaults(), ceilings);

        MutableClock firstClock = new MutableClock(Instant.parse("2026-12-05T12:00:00Z"));
        MutableClock secondClock = new MutableClock(Instant.parse("2026-12-05T12:00:00Z"));
        WireSpeedShedder viaDefaults = new WireSpeedShedder(firstClock);
        WireSpeedShedder viaReconfigure = new WireSpeedShedder(secondClock, withRates(5.0, 10, 100.0, 100));
        viaReconfigure.reconfigure(ceilings);

        for (int second = 0; second < 5; second++) {
            for (int i = 0; i < 700; i++) {
                String source = "src-" + (i % 3);
                assertEquals(viaDefaults.admitFrame("conn-1", source, 64), viaReconfigure.admitFrame("conn-1", source, 64));
                viaDefaults.releaseQueueSlot();
                viaReconfigure.releaseQueueSlot();
            }
            firstClock.advance(Duration.ofSeconds(1));
            secondClock.advance(Duration.ofSeconds(1));
        }
        for (String source : new String[] {"src-0", "src-1", "src-2"}) {
            assertEquals(viaDefaults.countersForSource(source), viaReconfigure.countersForSource(source));
        }
    }
}
