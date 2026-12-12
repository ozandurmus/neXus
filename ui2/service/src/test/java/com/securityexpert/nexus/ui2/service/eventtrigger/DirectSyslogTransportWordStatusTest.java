package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The Transport column of the direct Check Point syslog feed tells the transport the listener really uses (PO record 2026-12-02
 * section 2.1): {@code TCP} or {@code UDP} while it listens, {@code UNKNOWN} when it does not listen or its state cannot be read,
 * and never the retired reduced-grade token.
 */
class DirectSyslogTransportWordStatusTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-12T10:00:00Z"), ZoneOffset.UTC);
    private static final String ADMIN = "synthetic-security-admin";
    private static final String REASON = "pilot gateway intake";

    private final InMemoryEventIntakeReceiverStore store = new InMemoryEventIntakeReceiverStore();
    private DirectSyslogReceiverRuntime runtime;
    private EventIntakeReceiverService service;
    private DirectSyslogEventTriggerStatusSource source;

    private void start() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        service = new EventIntakeReceiverService(store, runtime);
        source = new DirectSyslogEventTriggerStatusSource(service, CLOCK);
        assertTrue(service.addSource(ADMIN, "cp-src-alpha", "192.0.2.55", null, REASON).ok());
    }

    @AfterEach
    void tearDown() {
        if (runtime != null) {
            runtime.close();
        }
    }

    private static int freePort() throws IOException {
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

    private SourceStatus onlyRow() {
        var rows = source.sources();
        assertEquals(1, rows.size());
        return rows.get(0);
    }

    private String transportCell() {
        var response = new EventTriggerStatusService(() -> null, source, new TopologyNamePseudonymizer(new byte[32]), CLOCK).status(false);
        return response.sources().get(0).transport();
    }

    @Test
    void aTcpListenerIsShownAsTcpNotAsTheRetiredUdpToken() throws Exception {
        start();
        assertTrue(service.setListener(ADMIN, "TCP", freePort(), REASON).ok());

        assertEquals("TCP", onlyRow().transportWord());
        assertEquals("TCP", transportCell());
    }

    @Test
    void aUdpListenerIsShownAsUdp() throws Exception {
        start();
        assertTrue(service.setListener(ADMIN, "UDP", freePort(), REASON).ok());

        assertEquals("UDP", onlyRow().transportWord());
        assertEquals("UDP", transportCell());
    }

    @Test
    void aListenerThatIsNotListeningIsUnknownNeverAGuessedUdp() {
        start();
        assertTrue(service.setListener(ADMIN, "NONE", null, REASON).ok());

        assertFalse(service.liveStatus().orElseThrow().listening());
        assertEquals("UNKNOWN", onlyRow().transportWord());
        assertEquals("UNKNOWN", transportCell());
    }

    @Test
    void aReceiverStateThatCannotBeReadIsUnknown() {
        start();
        store.readFailure = new IllegalStateException("store down");
        assertFalse(service.sync());
        store.readFailure = null;

        assertTrue(service.liveStatus().isEmpty());
        assertEquals("UNKNOWN", onlyRow().transportWord());
        assertEquals("UNKNOWN", transportCell());
    }

    @Test
    void aRowWithoutTheDisplayWordKeepsItsEnrolledTransportToken() {
        var row = new SourceStatus("src-passive", "paloalto",
                com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport.UDP_LEGACY,
                null, null, false, null, EventTriggerStatusSource.ExporterHealth.NOT_MONITORED, null, null);
        EventTriggerStatusSource other = new EventTriggerStatusSource() {
            @Override
            public java.util.List<SourceStatus> sources() {
                return java.util.List.of(row);
            }

            @Override
            public java.util.List<EventTriggerOperatorProjection.UnitActivity> units() {
                return java.util.List.of();
            }

            @Override
            public java.util.Optional<TrafficCounters> traffic() {
                return java.util.Optional.empty();
            }
        };
        var response = new EventTriggerStatusService(() -> null, other, new TopologyNamePseudonymizer(new byte[32]), CLOCK).status(false);
        assertEquals("UDP_LEGACY", response.sources().get(0).transport());
    }
}
