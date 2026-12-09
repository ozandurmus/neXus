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
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The traffic counters of the direct receiver reach the status answer: frames of a sender that is not enrolled are counted by
 * address class, the counts start at the receiver's start, no receiver (no dedupe key) is "not measured" and never zero, and
 * neither the status JSON nor the counters' text holds an address.
 */
class DirectSyslogTrafficStatusTest {

    private static final Instant START = Instant.parse("2026-12-09T10:00:00Z");
    private static final Clock CLOCK = Clock.fixed(START, ZoneOffset.UTC);
    private static final String ADMIN = "synthetic-security-admin";
    private static final String REASON = "pilot gateway intake";

    private final InMemoryEventIntakeReceiverStore store = new InMemoryEventIntakeReceiverStore();
    private DirectSyslogReceiverRuntime runtime;

    @AfterEach
    void tearDown() {
        if (runtime != null) {
            runtime.close();
        }
    }

    private EventIntakeReceiverService service(byte[] key) {
        runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        return new EventIntakeReceiverService(store, runtime);
    }

    private static byte[] runtimeKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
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

    @Test
    void anUnenrolledSenderIsCountedByClassFromTheReceiverStartAndNoAddressIsInTheAnswer() throws Exception {
        EventIntakeReceiverService service = service(runtimeKey());
        int port = freeUdpPort();
        // A source with another address is enrolled, so the loopback sender is not enrolled.
        assertTrue(service.addSource(ADMIN, "cp-src-other", "192.0.2.55", null, REASON).ok());
        assertTrue(service.setListener(ADMIN, "UDP", port, REASON).ok());
        DirectSyslogEventTriggerStatusSource source = new DirectSyslogEventTriggerStatusSource(service, CLOCK);

        var idle = source.traffic().orElseThrow();
        assertEquals(START, idle.countedSince());
        assertEquals(0L, idle.unenrolledOtherIpv4(), "measured and zero is not the same as not measured");

        byte[] frame = "<134>1 2026-12-09T10:00:00Z FW-TANGO-04 CheckPoint 4201 - [operation:\"Install Security policy\"; operation number:\"7\";]"
                .getBytes(StandardCharsets.UTF_8);
        try (DatagramSocket client = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            client.send(new DatagramPacket(frame, frame.length, InetAddress.getLoopbackAddress(), port));
        }
        awaitTrue(() -> runtime.unenrolledCounts().getOrDefault(ReceiveOutcome.UNKNOWN_SOURCE, 0L) == 1L);

        var counters = source.traffic().orElseThrow();
        assertEquals(START, counters.countedSince());
        assertEquals(1L, counters.unenrolledOtherIpv4(), "a loopback sender is not an RFC 1918 address");
        assertEquals(0L, counters.unenrolledRfc1918());
        assertEquals(0L, counters.unenrolledIpv6());
        assertEquals(0L, counters.refusedRateLimited());
        assertEquals(0L, counters.refusedQueueFull());
        assertEquals(0L, counters.refusedFloodFuse());

        var response = new EventTriggerStatusService(() -> null, source, new TopologyNamePseudonymizer(new byte[32]), CLOCK)
                .status(false);
        assertNotNull(response.traffic());
        assertEquals(1L, response.traffic().unenrolledOtherIpv4());
        assertEquals(START, response.traffic().countedSince());
        String text = new ObjectMapper().findAndRegisterModules().writeValueAsString(response.traffic())
                + counters + response.traffic();
        assertFalse(text.contains("127.0.0.1"), "an address reached the traffic answer");
        assertFalse(text.contains("192.0.2."), "an address reached the traffic answer");
    }

    @Test
    void noReceiverMeansNotMeasuredAndNeverZero() {
        EventIntakeReceiverService service = service(null);
        DirectSyslogEventTriggerStatusSource source = new DirectSyslogEventTriggerStatusSource(service, CLOCK);

        assertTrue(source.traffic().isEmpty());
        var response = new EventTriggerStatusService(() -> null, source, new TopologyNamePseudonymizer(new byte[32]), CLOCK)
                .status(false);
        assertNull(response.traffic());
    }
}
