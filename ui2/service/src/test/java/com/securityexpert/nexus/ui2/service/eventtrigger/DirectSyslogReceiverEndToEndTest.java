package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The whole path on loopback: a stored setting binds a UDP listener, one synthetic Check Point frame from an enrolled sender is
 * counted and raises its last accepted time, and one from a sender that is not enrolled only counts as an unknown source.
 * Receiving starts nothing: the only effects are the in-memory counters.
 */
class DirectSyslogReceiverEndToEndTest {

    private static final String ADMIN = "synthetic-security-admin";
    private static final String REASON = "pilot gateway intake";

    /** A clock the test moves, so "last accepted" is a value the test controls. */
    private static final class TestClock extends Clock {
        private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-05T10:00:00Z"));

        @Override
        public ZoneId getZone() {
            return java.time.ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }

        void advance(Duration by) {
            now.updateAndGet(t -> t.plus(by));
        }
    }

    private final TestClock clock = new TestClock();
    private final InMemoryEventIntakeReceiverStore store = new InMemoryEventIntakeReceiverStore();
    private final InMemoryCountingIntakeSink sink = new InMemoryCountingIntakeSink();
    private DirectSyslogReceiverRuntime runtime;
    private EventIntakeReceiverService service;
    private DirectSyslogEventTriggerStatusSource statusSource;
    private int port;

    @BeforeEach
    void setUp() throws Exception {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        runtime = DirectSyslogReceiverRuntime.create(clock, key, sink, InetAddress.getLoopbackAddress());
        service = new EventIntakeReceiverService(store, runtime);
        statusSource = new DirectSyslogEventTriggerStatusSource(service, clock);
        port = freeUdpPort();
    }

    @AfterEach
    void tearDown() {
        runtime.close();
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

    private static byte[] cpInstallFrame(String session) {
        String frame = "<134>1 2026-12-05T08:00:00Z FW-TANGO-04 CheckPoint 4201 - "
                + "[operation:\"Install Security policy\"; operation number:\"7\"; session_name:\"" + session + "\";]";
        return frame.getBytes(StandardCharsets.UTF_8);
    }

    private void send(byte[] frame) throws IOException {
        try (DatagramSocket client = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            client.send(new DatagramPacket(frame, frame.length, InetAddress.getLoopbackAddress(), port));
        }
    }

    private static void awaitTrue(BooleanSupplier condition) throws InterruptedException {
        for (int i = 0; i < 100 && !condition.getAsBoolean(); i++) {
            Thread.sleep(50);
        }
        assertTrue(condition.getAsBoolean(), "the receiver did not process the frame in time");
    }

    private SourceStatus status(String sourceId) {
        return statusSource.sources().stream().filter(s -> s.sourceId().equals(sourceId)).findFirst().orElseThrow();
    }

    @Test
    void anEnrolledSenderIsCountedAndAnUnenrolledOneOnlyAsUnknownSource() throws Exception {
        assertTrue(service.addSource(ADMIN, "cp-src-loop", "127.0.0.1", "Domain-TANGO", REASON).ok());
        assertTrue(service.setListener(ADMIN, "UDP", port, REASON).ok());
        assertTrue(runtime.status().listening());
        assertNull(status("cp-src-loop").lastEventAt(), "nothing received yet");

        clock.advance(Duration.ofMinutes(3));
        Instant firstFrameAt = clock.instant();
        send(cpInstallFrame("s-1"));
        awaitTrue(() -> runtime.countersFor("cp-src-loop").count(ReceiveOutcome.ACCEPTED) == 1);
        assertEquals(firstFrameAt, runtime.countersFor("cp-src-loop").lastAcceptedAt());
        assertEquals(firstFrameAt, status("cp-src-loop").lastEventAt());
        assertEquals(1L, status("cp-src-loop").countsSinceStart().get("ACCEPTED"));
        assertEquals(1L, sink.totalsFor("cp-src-loop").recorded());
        assertTrue(runtime.unenrolledCounts().isEmpty());

        // A second frame later raises the last accepted time.
        clock.advance(Duration.ofMinutes(2));
        send(cpInstallFrame("s-2"));
        awaitTrue(() -> runtime.countersFor("cp-src-loop").count(ReceiveOutcome.ACCEPTED) == 2);
        assertEquals(clock.instant(), status("cp-src-loop").lastEventAt());

        // The enrolled sender is replaced by another address: the loopback sender is not enrolled any more.
        assertTrue(service.addSource(ADMIN, "cp-src-other", "192.0.2.55", null, REASON).ok());
        assertTrue(service.removeSource(ADMIN, "cp-src-loop", "gateway moved").ok());
        send(cpInstallFrame("s-3"));
        awaitTrue(() -> runtime.unenrolledCounts().getOrDefault(ReceiveOutcome.UNKNOWN_SOURCE, 0L) == 1L);
        assertEquals(1, runtime.unenrolledCounts().size(), "only the UNKNOWN_SOURCE counter");
        assertEquals(0L, runtime.countersFor("cp-src-other").count(ReceiveOutcome.ACCEPTED));
        assertNull(status("cp-src-other").lastEventAt());
        assertEquals(2L, sink.totalsFor("cp-src-loop").recorded(), "the unenrolled frame was not recorded");
        assertEquals(0L, sink.totalsFor("cp-src-other").recorded());
    }

    @Test
    void anEnrolledSourceIsPassiveNeverHealthyAndDegradedOnceFramesWereLost() throws Exception {
        assertTrue(service.addSource(ADMIN, "cp-src-loop", "127.0.0.1", null, REASON).ok());
        assertTrue(service.setListener(ADMIN, "UDP", port, REASON).ok());
        var status = new EventTriggerStatusService(() -> null, statusSource, new TopologyNamePseudonymizer(new byte[32]), clock);
        var row = status.status(false).sources().get(0);
        assertEquals("PASSIVE_NO_HEARTBEAT", row.livenessState());
        assertFalse(row.livenessHealthy());

        send(new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 100]);
        awaitTrue(() -> runtime.countersFor("cp-src-loop").count(ReceiveOutcome.OVERSIZE) == 1);
        row = status.status(false).sources().get(0);
        assertEquals("DEGRADED", row.livenessState());
        assertFalse(row.livenessHealthy());
        assertEquals(1L, row.countsSinceStart().get("OVERSIZE"));
        assertNotNull(row.countsSinceStart().get("UNKNOWN_SOURCE"), "every closed word is present");
    }

    @Test
    void aNewlyStoredSourceWorksWithoutARestartAndNothingListensWithoutASetting() throws Exception {
        assertTrue(service.addSource(ADMIN, "cp-src-loop", "127.0.0.1", null, REASON).ok());
        assertFalse(runtime.status().listening(), "a source alone opens no socket");
        assertNull(status("cp-src-loop").lastEventAt());
    }
}
