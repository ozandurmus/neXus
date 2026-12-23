package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.ListenerRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime.Problem;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService.Refusal;

/**
 * The receiver service on an in-memory store and a live loopback receiver: refusals are closed words that never echo the input,
 * a write applies to the listener of this pod at once, a convergence pass applies a change another pod stored, and a missing
 * dedupe key or a port in use is a problem word, not an exception.
 */
class EventIntakeReceiverServiceTest {

    private static final String ADMIN = "synthetic-security-admin";
    private static final String REASON = "enroll the pilot gateway";
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);

    private final InMemoryEventIntakeReceiverStore store = new InMemoryEventIntakeReceiverStore();
    private final List<DirectSyslogReceiverRuntime> runtimes = new java.util.ArrayList<>();

    @AfterEach
    void closeRuntimes() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private static byte[] key() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    private EventIntakeReceiverService service(byte[] installationKey) {
        DirectSyslogReceiverRuntime runtime = DirectSyslogReceiverRuntime.create(
                CLOCK, installationKey, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        return new EventIntakeReceiverService(store, runtime);
    }

    private static int freePort() throws IOException {
        for (int attempt = 0; attempt < 50; attempt++) {
            try (ServerSocket tcp = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                int port = tcp.getLocalPort();
                try (DatagramSocket udp = new DatagramSocket(port, InetAddress.getLoopbackAddress())) {
                    return port;
                } catch (IOException busy) {
                    // try another
                }
            }
        }
        throw new IOException("no free port");
    }

    @Test
    void withNothingStoredNothingListensAndTheStateIsKnown() {
        EventIntakeReceiverService service = service(key());
        assertTrue(service.liveStatus().isEmpty(), "before the first pass the state is unknown, not 'not listening'");
        assertTrue(service.sync());
        var status = service.liveStatus().orElseThrow();
        assertFalse(status.listening());
        assertEquals(Problem.NOT_CONFIGURED, status.problem());
        assertFalse(status.configured().listens());
    }

    @Test
    void aWriteStoresAuditedAndBindsAtOnceThenNoneUnbinds() throws Exception {
        EventIntakeReceiverService service = service(key());
        int port = freePort();
        var result = service.setListener(ADMIN, "udp", port, REASON);
        assertTrue(result.ok(), String.valueOf(result.refusal()));
        assertEquals(new EventIntakeReceiverService.StoredListener("UDP", port), result.value());
        assertEquals(List.of("event_intake_listener_set|" + ADMIN + "|UDP|" + port + "|" + REASON), store.calls);
        var live = service.liveStatus().orElseThrow();
        assertTrue(live.listening());
        assertEquals(Problem.NONE, live.problem());
        assertEquals(port, live.effective().port());

        var off = service.setListener(ADMIN, "NONE", null, REASON);
        assertTrue(off.ok());
        assertNull(off.value().transport());
        assertFalse(service.liveStatus().orElseThrow().listening());
        assertEquals(Problem.NOT_CONFIGURED, service.liveStatus().orElseThrow().problem());
        // The listener port is free again. Another test JVM on a shared host may take an ephemeral port in the
        // moment between our close and this probe, so a bind failure is retried a few times; a socket the service
        // still held would fail every attempt.
        assertTrue(canBindUdpWithRetry(port), "the closed listener must have released its port");
    }

    private static boolean canBindUdpWithRetry(int port) throws InterruptedException {
        for (int attempt = 0; attempt < 20; attempt++) {
            try (DatagramSocket reuse = new DatagramSocket(port, InetAddress.getLoopbackAddress())) {
                return reuse.isBound();
            } catch (IOException busy) {
                Thread.sleep(50);
            }
        }
        return false;
    }

    @Test
    void aPrivilegedPortIsAWarningNeverARefusal() {
        EventIntakeReceiverService service = service(key());
        var result = service.setListener(ADMIN, "TCP", 514, REASON);
        assertTrue(result.ok(), "PO 2026-11-18: warn, do not refuse");
        assertEquals(List.of("PRIVILEGED_PORT"), result.warnings());
        assertEquals(514, result.value().port());
        assertEquals(514, store.listener.port());
    }

    @Test
    void everyRefusalIsAClosedWordThatNeverEchoesTheInputAndWritesNothing() {
        EventIntakeReceiverService service = service(key());
        String marker = "SECRET-MARKER-91";
        assertEquals(Refusal.TRANSPORT_MISSING, service.setListener(ADMIN, null, 5514, REASON).refusal());
        assertEquals(Refusal.TRANSPORT_NOT_ALLOWED, service.setListener(ADMIN, marker, 5514, REASON).refusal());
        assertEquals(Refusal.PORT_MISSING, service.setListener(ADMIN, "UDP", null, REASON).refusal());
        assertEquals(Refusal.PORT_NOT_A_NUMBER, service.setListener(ADMIN, "UDP", marker, REASON).refusal());
        assertEquals(Refusal.PORT_NOT_A_NUMBER, service.setListener(ADMIN, "UDP", 5514.5d, REASON).refusal());
        assertEquals(Refusal.PORT_NOT_A_NUMBER, service.setListener(ADMIN, "UDP", Boolean.TRUE, REASON).refusal());
        assertEquals(Refusal.PORT_OUT_OF_RANGE, service.setListener(ADMIN, "UDP", 70000, REASON).refusal());
        assertEquals(Refusal.PORT_OUT_OF_RANGE, service.setListener(ADMIN, "UDP", 0, REASON).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.setListener(ADMIN, "UDP", 5514, "short").refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.setListener(ADMIN, "UDP", 5514, null).refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.setListener(ADMIN, "UDP", 5514, "x".repeat(501)).refusal());
        assertTrue(store.calls.isEmpty());
        assertNull(store.listener);
    }

    @Test
    void aBindFailureIsAProblemWordAndTheSettingStaysStored() throws Exception {
        EventIntakeReceiverService service = service(key());
        try (DatagramSocket occupier = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            int port = occupier.getLocalPort();
            var result = service.setListener(ADMIN, "UDP", port, REASON);
            assertTrue(result.ok());
            var live = service.liveStatus().orElseThrow();
            assertFalse(live.listening());
            assertEquals(Problem.BIND_FAILED, live.problem());
            assertEquals(port, live.configured().port());
            assertFalse(live.effective().listens());
        }
        // The port is free now: the next convergence pass binds it.
        assertTrue(service.sync());
        assertEquals(Problem.NONE, service.liveStatus().orElseThrow().problem());
    }

    @Test
    void withoutADedupeKeyNothingBindsAndTheProblemWordSaysSo() throws Exception {
        for (byte[] noKey : new byte[][] {null, new byte[16]}) {
            EventIntakeReceiverService service = service(noKey);
            assertFalse(service.runtime().hasReceiver());
            assertTrue(service.setListener(ADMIN, "UDP", freePort(), REASON).ok());
            var live = service.liveStatus().orElseThrow();
            assertFalse(live.listening());
            assertEquals(Problem.DEDUPE_KEY_MISSING, live.problem());
            assertTrue(live.configured().listens());
            assertTrue(service.setListener(ADMIN, "NONE", null, REASON).ok());
            assertEquals(Problem.NOT_CONFIGURED, service.liveStatus().orElseThrow().problem());
            assertFalse(service.runtime().measuresCounters());
        }
    }

    @Test
    void aConvergencePassFollowsWhatAnotherPodStored() throws Exception {
        EventIntakeReceiverService service = service(key());
        int port = freePort();
        store.listener = new ListenerRow("TCP", port, REASON, "other-pod-actor", InMemoryEventIntakeReceiverStore.AT);
        assertTrue(service.sync());
        var live = service.liveStatus().orElseThrow();
        assertTrue(live.listening());
        assertEquals("TCP", live.effective().transport().name());

        store.listener = null;
        assertTrue(service.sync());
        assertFalse(service.liveStatus().orElseThrow().listening());
    }

    @Test
    void anUnreadableStoreLeavesTheLiveStateAndMakesItUnknown() throws Exception {
        EventIntakeReceiverService service = service(key());
        int port = freePort();
        assertTrue(service.setListener(ADMIN, "UDP", port, REASON).ok());
        store.readFailure = new IllegalStateException("db down: SECRET-MARKER-91");
        assertFalse(service.sync());
        assertTrue(service.liveStatus().isEmpty(), "UNKNOWN, never 'not listening'");
        assertTrue(service.runtime().status().listening(), "the listener itself is left as it was");
        store.readFailure = null;
        assertTrue(service.sync());
        assertTrue(service.liveStatus().isPresent());
    }

    @Test
    void aWriteThatTheStoreRefusesIsStoreUnavailableAndChangesNothingLive() throws Exception {
        EventIntakeReceiverService service = service(key());
        store.writeFailure = new IllegalStateException("db down");
        assertEquals(Refusal.STORE_UNAVAILABLE, service.setListener(ADMIN, "UDP", freePort(), REASON).refusal());
        assertEquals(Refusal.STORE_UNAVAILABLE, service.addSource(ADMIN, "cp-src-1", "192.0.2.10", null, REASON).refusal());
        assertEquals(Refusal.STORE_UNAVAILABLE, service.removeSource(ADMIN, "cp-src-1", REASON).refusal());
    }

    @Test
    void sourcesAreEnrolledOnlyAsOpaqueIdsWithOneLiteralHostAddress() {
        EventIntakeReceiverService service = service(key());
        assertTrue(service.addSource(ADMIN, "cp-src-1", "192.0.2.10", "Domain-TANGO", REASON).ok());
        assertEquals("192.0.2.10", store.sources.get(0).sourceAddress());
        assertEquals("Domain-TANGO", store.sources.get(0).domainLabel());

        String marker = "SECRET-MARKER-91";
        assertEquals(Refusal.SOURCE_ID_INVALID, service.addSource(ADMIN, "192.0.2.11", "192.0.2.11", null, REASON).refusal());
        assertEquals(Refusal.SOURCE_ID_INVALID, service.addSource(ADMIN, marker + " bad id", "192.0.2.11", null, REASON).refusal());
        assertEquals(Refusal.SOURCE_ID_INVALID, service.addSource(ADMIN, null, "192.0.2.11", null, REASON).refusal());
        for (String address : new String[] {null, "", "fw-tango-04.example.test", "300.1.1.1", "192.0.2", "192.0.2.1/32", "224.0.0.1",
                "0.0.0.0", "::", marker, "fe80::1%eth0", "192.0.2.1 "
                        + marker}) {
            assertEquals(Refusal.SOURCE_ADDRESS_INVALID, service.addSource(ADMIN, "cp-src-2", address, null, REASON).refusal(),
                    String.valueOf(address));
        }
        assertEquals(Refusal.DOMAIN_LABEL_INVALID, service.addSource(ADMIN, "cp-src-2", "192.0.2.12", "x".repeat(129), REASON).refusal());
        assertEquals(Refusal.DOMAIN_LABEL_INVALID, service.addSource(ADMIN, "cp-src-2", "192.0.2.12", "a\nb", REASON).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.addSource(ADMIN, "cp-src-2", "192.0.2.12", null, "short").refusal());
        assertEquals(Refusal.SOURCE_ID_DUPLICATE, service.addSource(ADMIN, "cp-src-1", "192.0.2.12", null, REASON).refusal());
        assertEquals(Refusal.SOURCE_ADDRESS_DUPLICATE, service.addSource(ADMIN, "cp-src-2", "192.0.2.10", null, REASON).refusal());
        assertEquals(1, store.sources.size());
        // An IPv6 literal is one host address too, and a mapped IPv4 literal is stored as IPv4.
        assertTrue(service.addSource(ADMIN, "cp-src-6", "2001:db8::10", null, REASON).ok());
        assertTrue(service.addSource(ADMIN, "cp-src-7", "::ffff:198.51.100.7", "", REASON).ok());
        assertEquals("198.51.100.7", store.sources.get(2).sourceAddress());
        assertNull(store.sources.get(2).domainLabel());
    }

    @Test
    void aSourceOfEveryVendorIsEnrolledWithItsVendorWordAndAnUnknownWordIsRefused() {
        EventIntakeReceiverService service = service(key());
        String[] vendors = {"CHECK_POINT", "PALO_ALTO", "PANORAMA", "FORTIGATE", "FORTIMANAGER", "CISCO_ASA"};
        for (int i = 0; i < vendors.length; i++) {
            assertTrue(service.addSource(ADMIN, "src-" + i, vendors[i].toLowerCase(java.util.Locale.ROOT),
                    "192.0.2." + (20 + i), null, REASON).ok(), vendors[i]);
            assertEquals(vendors[i], store.sources.get(i).vendor());
        }
        assertTrue(service.addSource(ADMIN, "src-default", "  ", "192.0.2.40", null, REASON).ok());
        assertEquals("CHECK_POINT", store.sources.get(vendors.length).vendor(), "a blank vendor stays Check Point");
        for (String vendor : new String[] {"FORTINET", "RELAY", "JUNOS", "SECRET-MARKER-91"}) {
            assertEquals(Refusal.VENDOR_INVALID,
                    service.addSource(ADMIN, "src-x", vendor, "192.0.2.41", null, REASON).refusal(), vendor);
        }
        assertEquals(vendors.length + 1, store.sources.size());
    }

    @Test
    void removingASourceIsAuditedAndAnUnknownIdIsNotFound() {
        EventIntakeReceiverService service = service(key());
        assertTrue(service.addSource(ADMIN, "cp-src-1", "192.0.2.10", null, REASON).ok());
        assertEquals(Refusal.SOURCE_NOT_FOUND, service.removeSource(ADMIN, "cp-src-9", REASON).refusal());
        assertEquals(Refusal.SOURCE_NOT_FOUND, service.removeSource(ADMIN, " ", REASON).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.removeSource(ADMIN, "cp-src-1", "no").refusal());
        assertTrue(service.removeSource(ADMIN, "cp-src-1", "gateway retired").ok());
        assertTrue(store.sources.isEmpty());
        assertTrue(store.calls.contains("event_intake_source_remove|" + ADMIN + "|cp-src-1|gateway retired"));
    }
}
