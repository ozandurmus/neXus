package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.SourceRow;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The durable keys of a status source row: stored counts and the newest event time from the durable store, the debounce scope
 * (IDLE or DEBOUNCING) and UNKNOWN, never zero, when the store cannot be read. No address and no label text is in any field.
 */
class DirectSyslogDurableStatusTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String ADDRESS = "192.0.2.10";
    private static final String LABEL = "corp-edge-cma-prod";

    private final InMemoryEventIntakeReceiverStore receiverStore = new InMemoryEventIntakeReceiverStore();
    private final java.util.List<DirectSyslogReceiverRuntime> runtimes = new java.util.ArrayList<>();
    private Map<String, EventIntakeEventStore.SourceSummary> summaries = Map.of();
    private RuntimeException failure;

    private final EventIntakeEventStore events = new EventIntakeEventStore() {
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
        public Map<String, SourceSummary> summaries(Instant now) {
            if (failure != null) {
                throw failure;
            }
            return summaries;
        }

        @Override
        public int deleteEventsBefore(Instant cutoff, int limit) {
            return 0;
        }

        @Override
        public int deleteIdleScopesBefore(Instant cutoff, int limit) {
            return 0;
        }
    };

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private EventTriggerStatusService status(EventIntakeEventStore store) {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        DirectSyslogReceiverRuntime runtime = DirectSyslogReceiverRuntime.create(
                CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        EventIntakeReceiverService service = new EventIntakeReceiverService(receiverStore, runtime);
        service.sync();
        return new EventTriggerStatusService(() -> new SettingsSnapshot(false, Map.of(), Map.of()),
                new DirectSyslogEventTriggerStatusSource(service, CLOCK, store), new TopologyNamePseudonymizer(new byte[32]), CLOCK);
    }

    private void enroll(String id) {
        receiverStore.sources.add(new SourceRow(id, "CHECK_POINT", ADDRESS, LABEL, "synthetic-admin", InMemoryEventIntakeReceiverStore.AT));
    }

    @Test
    void storedCountsLastEventAndAnIdleScopeAreReadFromTheDurableStore() {
        enroll("cp-src-1");
        Instant newest = Instant.parse("2026-12-05T09:30:00Z");
        summaries = Map.of("cp-src-1", new EventIntakeEventStore.SourceSummary("cp-src-1", 3L, newest,
                new EventIntakeEventStore.ScopeRow(false, null, newest, null, null, null)));
        var row = status(events).status(false, false).sources().get(0);
        assertEquals(3L, row.eventsStoredTotal24h());
        assertEquals(newest, row.lastEventAt(), "the durable time, not the empty in-memory one");
        assertEquals("IDLE", row.scope().state());
        assertNull(row.scope().triggerDueAt());
        assertEquals(EventTriggerStatusService.SCOPE_NOTE, row.scope().note());
        assertNull(row.scope().reason());
    }

    @Test
    void aRunningDebounceShowsItsDueTimes() {
        enroll("cp-src-1");
        Instant first = Instant.parse("2026-12-05T09:58:00Z");
        Instant due = Instant.parse("2026-12-05T09:59:30Z");
        Instant max = Instant.parse("2026-12-05T10:08:00Z");
        summaries = Map.of("cp-src-1", new EventIntakeEventStore.SourceSummary("cp-src-1", 1L, first,
                new EventIntakeEventStore.ScopeRow(true, first, first, due, max, null)));
        var scope = status(events).status(false, false).sources().get(0).scope();
        assertEquals("DEBOUNCING", scope.state());
        assertEquals(due, scope.triggerDueAt());
        assertEquals(max, scope.maxDueAt());
    }

    @Test
    void aSourceWithNothingStoredReadsAsZeroAndIdleBecauseTheStoreAnswered() {
        enroll("cp-src-1");
        var row = status(events).status(false, false).sources().get(0);
        assertEquals(0L, row.eventsStoredTotal24h());
        assertNull(row.lastEventAt());
        assertEquals("IDLE", row.scope().state());
    }

    @Test
    void anUnreadableStoreIsUnknownWithItsReasonAndNullCountsNeverZero() {
        enroll("cp-src-1");
        failure = new IllegalStateException("db down " + ADDRESS);
        var response = status(events).status(false, false);
        var row = response.sources().get(0);
        assertNull(row.eventsStoredTotal24h());
        assertEquals("UNKNOWN", row.scope().state());
        assertEquals("STORE_UNREADABLE", row.scope().reason());
        assertNull(row.scope().triggerDueAt());
        assertTrue(response.sourceStatusAvailable(), "the enrolled sources are still readable");
        assertFalse(row.toString().contains(ADDRESS), "the exception text never reaches the answer");
    }

    @Test
    void withoutADurableStoreTheDurableKeysAreNotReported() {
        enroll("cp-src-1");
        var row = status(null).status(false, false).sources().get(0);
        assertNull(row.eventsStoredTotal24h());
        assertNull(row.scope());
    }

    @Test
    void noFieldCarriesAnAddressOrTheLabelTextForAiview() {
        enroll("cp-src-1");
        summaries = Map.of("cp-src-1", new EventIntakeEventStore.SourceSummary("cp-src-1", 2L, Instant.parse("2026-12-05T09:30:00Z"),
                new EventIntakeEventStore.ScopeRow(true, Instant.parse("2026-12-05T09:30:00Z"), Instant.parse("2026-12-05T09:30:00Z"),
                        Instant.parse("2026-12-05T09:31:30Z"), Instant.parse("2026-12-05T09:40:00Z"), null)));
        var masked = status(events).status(true, false);
        var row = masked.sources().get(0);
        assertTrue(row.sourceRef().startsWith("EVSRC-"));
        assertNotNull(row.scope());
        String everything = masked.toString();
        assertFalse(everything.contains(ADDRESS), "no address in any field");
        assertFalse(everything.contains(LABEL), "no label text in any field");
        assertFalse(everything.contains("cp-src-1"), "the raw source id leaves as a keyed token for aiview");
    }
}
