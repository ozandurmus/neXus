package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The status mapping of the receiver and the enrolled sources: {@code receiver} is null when the server cannot read it (UNKNOWN),
 * a real "not listening" says NOT_CONFIGURED, a port in use says BIND_FAILED, a missing key says DEDUPE_KEY_MISSING; the domain
 * label is masked for aiview and the sender address is in no field at all.
 */
class EventTriggerReceiverStatusTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String ADMIN = "synthetic-security-admin";
    private static final String REASON = "pilot gateway intake";
    private static final String ADDRESS = "192.0.2.10";
    private static final String LABEL = "corp-edge-cma-prod";

    private final InMemoryEventIntakeReceiverStore store = new InMemoryEventIntakeReceiverStore();
    private final List<DirectSyslogReceiverRuntime> runtimes = new java.util.ArrayList<>();

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private EventTriggerStatusService status(boolean withKey) {
        byte[] key = null;
        if (withKey) {
            key = new byte[32];
            new SecureRandom().nextBytes(key);
        }
        DirectSyslogReceiverRuntime runtime = DirectSyslogReceiverRuntime.create(
                CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        EventIntakeReceiverService service = new EventIntakeReceiverService(store, runtime);
        service.sync();
        return new EventTriggerStatusService(() -> new SettingsSnapshot(false, Map.of(), Map.of()),
                new DirectSyslogEventTriggerStatusSource(service, CLOCK), new TopologyNamePseudonymizer(new byte[32]), CLOCK);
    }

    @Test
    void nothingStoredIsNotListeningAndNotConfiguredNeverUnknown() {
        var body = status(true).status(false, true);
        var receiver = body.receiver();
        assertNotNull(receiver);
        assertFalse(receiver.listening());
        assertEquals("NOT_CONFIGURED", receiver.problem());
        assertNull(receiver.configured().transport());
        assertNull(receiver.configured().port());
        assertNull(receiver.effective().transport());
        assertTrue(receiver.warnings().isEmpty());
        assertTrue(receiver.mayWrite());
        assertTrue(body.sources().isEmpty());
    }

    @Test
    void anUnreadableStoreMakesTheReceiverNullNotNotListening() {
        store.readFailure = new IllegalStateException("db down");
        var body = status(true).status(false, true);
        assertNull(body.receiver(), "UNKNOWN is null, never 'not listening'");
    }

    @Test
    void aSourceProviderThatCannotAnswerLeavesTheReceiverUnknown() {
        var service = new EventTriggerStatusService(() -> null, EventTriggerStatusSource.none(),
                new TopologyNamePseudonymizer(new byte[32]), CLOCK);
        assertNull(service.status(false).receiver());
    }

    @Test
    void aPortInUseIsBindFailedAndAPrivilegedPortWarns() throws Exception {
        try (DatagramSocket occupier = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            store.listener = new com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.ListenerRow(
                    "UDP", occupier.getLocalPort(), REASON, ADMIN, InMemoryEventIntakeReceiverStore.AT);
            var receiver = status(true).status(false, true).receiver();
            assertFalse(receiver.listening());
            assertEquals("BIND_FAILED", receiver.problem());
            assertEquals(occupier.getLocalPort(), receiver.configured().port());
            assertNull(receiver.effective().port());
        }
        store.listener = new com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.ListenerRow(
                "TCP", 514, REASON, ADMIN, InMemoryEventIntakeReceiverStore.AT);
        assertEquals(List.of("PRIVILEGED_PORT"), status(true).status(false, true).receiver().warnings());
    }

    @Test
    void aMissingDedupeKeyIsItsOwnProblemWord() throws Exception {
        try (DatagramSocket probe = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            store.listener = new com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.ListenerRow(
                    "UDP", probe.getLocalPort(), REASON, ADMIN, InMemoryEventIntakeReceiverStore.AT);
        }
        var receiver = status(false).status(false, true).receiver();
        assertFalse(receiver.listening());
        assertEquals("DEDUPE_KEY_MISSING", receiver.problem());
        assertEquals("UDP", receiver.configured().transport());
    }

    @Test
    void sourceRowsCarryTheLabelMaskedForAiviewNoAddressAndCountsOnlyWhenMeasured() {
        store.sources.add(new com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.SourceRow(
                "cp-src-1", "CHECK_POINT", ADDRESS, LABEL, ADMIN, InMemoryEventIntakeReceiverStore.AT));
        var operator = status(true).status(false, true);
        var row = operator.sources().get(0);
        assertEquals("cp-src-1", row.sourceRef());
        assertEquals(LABEL, row.domainLabel());
        assertEquals(0L, row.countsSinceStart().get("ACCEPTED"));
        assertNull(row.lastEventAt());
        assertTrue(operator.eventSourceConfigured());
        assertEquals(0, operator.sourcesMore());

        var masked = status(true).status(true, true);
        assertTrue(masked.sources().get(0).sourceRef().startsWith("EVSRC-"));
        assertFalse(LABEL.equals(masked.sources().get(0).domainLabel()));
        assertNotNull(masked.sources().get(0).domainLabel());
        assertFalse(masked.receiver().mayWrite(), "aiview never writes, whatever the caller said");

        // No receiver (no key): the counters are not measured, which is null, not zero.
        var noKey = status(false).status(false, false);
        assertNull(noKey.sources().get(0).countsSinceStart());
        assertFalse(noKey.receiver().mayWrite());
        String json = noKey.sources().get(0).toString() + operator.sources().get(0) + masked.sources().get(0);
        assertFalse(json.contains(ADDRESS), "the sender address is in no status field");
    }

    @Test
    void anUnreadableSourceStoreIsSourceStatusUnavailableNotAnEmptyList() {
        var body = status(true);
        store.readFailure = new IllegalStateException("db down");
        var response = body.status(false, false);
        assertFalse(response.sourceStatusAvailable());
        assertNull(response.emptyStateMessage());
        assertTrue(response.sources().isEmpty());
    }
}
