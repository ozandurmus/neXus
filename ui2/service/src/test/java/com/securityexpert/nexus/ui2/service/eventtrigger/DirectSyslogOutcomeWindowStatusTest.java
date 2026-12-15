package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.SourceRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.OutcomeWindow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The per-source outcome window of the stored hourly counters of the DEGRADED lookback (design 7.1, 4.7): every closed outcome word
 * summed per source, a real 0 when a flush heartbeat was stored and nothing was counted, null when the store cannot be read; and
 * the identity problem ({@code VENDOR_MISMATCH}, {@code NOT_EVALUABLE}) that degrades a source. Time is the fixed clock; the rows are
 * built relative to it.
 */
class DirectSyslogOutcomeWindowStatusTest {

    private static final Instant NOW = Instant.parse("2026-12-12T10:20:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final Instant HOUR = Instant.parse("2026-12-12T10:00:00Z");
    private static final String SOURCE = "cp-src-1";
    private static final String OTHER = "cp-src-2";

    /** A counter store for tests: fixed rows and an optional failure. */
    private static final class FakeCounterStore implements EventIntakeCounterStore {
        final List<HourRow> rows = new ArrayList<>();
        RuntimeException failure;

        @Override
        public void addHourCounts(Instant hourBucket, List<Delta> deltas) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<HourRow> readRange(Instant fromInclusive, Instant toExclusive) {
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
    private final ObjectMapper json = new ObjectMapper().registerModule(new JavaTimeModule());

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private DirectSyslogEventTriggerStatusSource source(EventIntakeCounterStore store, String... sourceIds) {
        return source(store, () -> EffectiveDegradedLookback.SHIPPED, sourceIds);
    }

    private DirectSyslogEventTriggerStatusSource source(
            EventIntakeCounterStore store, Supplier<EffectiveDegradedLookback> lookback, String... sourceIds) {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        DirectSyslogReceiverRuntime runtime = DirectSyslogReceiverRuntime.create(
                CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        EventIntakeReceiverService service = new EventIntakeReceiverService(receiverStore, runtime);
        int n = 10;
        for (String id : sourceIds) {
            receiverStore.sources.add(new SourceRow(id, "CHECK_POINT", "192.0.2." + n, "FW-TANGO-04", "synthetic-admin",
                    InMemoryEventIntakeReceiverStore.AT));
            n++;
        }
        service.sync();
        return new DirectSyslogEventTriggerStatusSource(service, CLOCK, null, store, lookback);
    }

    private static EventIntakeCounterStore.HourRow row(Instant hour, String sourceId, String outcome, long count) {
        return new EventIntakeCounterStore.HourRow(hour, sourceId, outcome, count);
    }

    private void tick(Instant hour) {
        counters.rows.add(row(hour, EventIntakeCounterStore.UNENROLLED_SOURCE_ID, EventIntakeCounterStore.FLUSH_TICK, 120));
    }

    private static SourceStatus of(List<SourceStatus> all, String sourceId) {
        return all.stream().filter(s -> s.sourceId().equals(sourceId)).findFirst().orElseThrow();
    }

    @Test
    void storedRowsOverThreeDaysSumPerSourceAndWordAndEveryClosedWordIsPresent() {
        tick(HOUR);
        counters.rows.add(row(HOUR.minus(Duration.ofDays(3)), SOURCE, "ACCEPTED", 2));
        counters.rows.add(row(HOUR.minus(Duration.ofDays(2)), SOURCE, "ACCEPTED", 3));
        counters.rows.add(row(HOUR.minus(Duration.ofDays(1)), SOURCE, "NOT_ALLOWLISTED", 4));
        counters.rows.add(row(HOUR, SOURCE, "NOT_ALLOWLISTED", 5));
        counters.rows.add(row(HOUR, SOURCE, "DUPLICATE", 1));

        OutcomeWindow window = of(source(counters, SOURCE, OTHER).sources(), SOURCE).outcomeWindow();

        assertNotNull(window);
        assertEquals(7, window.days());
        assertEquals(5L, window.count("ACCEPTED"));
        assertEquals(9L, window.count("NOT_ALLOWLISTED"));
        assertEquals(1L, window.count("DUPLICATE"));
        assertEquals(0L, window.count("OVERSIZE"));
        for (ReceiveOutcome outcome : ReceiveOutcome.values()) {
            assertTrue(window.counts().containsKey(outcome.name()), outcome.name());
        }
        assertEquals(ReceiveOutcome.values().length, window.counts().size(), "no word beyond the closed list");
        assertTrue(window.measured());
        assertEquals(HOUR, window.newestHourCounted());
    }

    @Test
    void aSourceWithAcceptedRowsOnlyGivesTheEventsRecordedShapeAndStaysNotDegraded() {
        tick(HOUR);
        counters.rows.add(row(HOUR.minus(Duration.ofHours(5)), SOURCE, "ACCEPTED", 12));
        SourceStatus status = of(source(counters, SOURCE).sources(), SOURCE);
        assertEquals(12L, status.outcomeWindow().count("ACCEPTED"));
        assertEquals(0L, status.outcomeWindow().count("NOT_ALLOWLISTED"));
        assertNull(status.degradedLast7d());
        assertFalse(status.outcomeWindow().identityOnly());
    }

    @Test
    void aSourceWithOnlyNotAllowlistedRowsGivesTheFramesButNoEventShape() {
        tick(HOUR);
        counters.rows.add(row(HOUR.minus(Duration.ofHours(30)), SOURCE, "NOT_ALLOWLISTED", 40));
        SourceStatus status = of(source(counters, SOURCE).sources(), SOURCE);
        assertEquals(0L, status.outcomeWindow().count("ACCEPTED"));
        assertEquals(40L, status.outcomeWindow().count("NOT_ALLOWLISTED"));
        assertNull(status.degradedLast7d(), "an operation the pilot does not accept is not a degradation");
    }

    @Test
    void aSourceWithNoRowsIsMeasuredAllZeroWhenTheReceiverWasUp() {
        tick(HOUR.minus(Duration.ofDays(1)));
        counters.rows.add(row(HOUR, OTHER, "ACCEPTED", 3));
        OutcomeWindow window = of(source(counters, SOURCE, OTHER).sources(), SOURCE).outcomeWindow();
        assertTrue(window.measured());
        assertEquals(HOUR.minus(Duration.ofDays(1)), window.newestHourCounted());
        assertTrue(window.counts().values().stream().allMatch(v -> v == 0L));
    }

    @Test
    void aWindowWithoutAnyFlushHeartbeatIsNotMeasuredEvenWhenTheStoreAnswered() {
        OutcomeWindow window = of(source(counters, SOURCE).sources(), SOURCE).outcomeWindow();
        assertNotNull(window);
        assertFalse(window.measured(), "nothing was recorded: the zeros are not counted zeros");
        assertNull(window.newestHourCounted());
    }

    @Test
    void anUnreadableStoreGivesANullWindowNeverZeros() {
        counters.failure = new IllegalStateException("db down 192.0.2.99");
        assertNull(of(source(counters, SOURCE).sources(), SOURCE).outcomeWindow());
        assertNull(of(source(null, SOURCE).sources(), SOURCE).outcomeWindow(), "no store wired is not measured either");
    }

    @Test
    void anotherSourcesRowsTheUnenrolledIdAndRowsOutsideTheLookbackAreNeverCounted() {
        tick(HOUR);
        counters.rows.add(row(HOUR, OTHER, "ACCEPTED", 50));
        counters.rows.add(row(HOUR, EventIntakeCounterStore.UNENROLLED_SOURCE_ID, "UNKNOWN_SOURCE", 60));
        counters.rows.add(row(HOUR.minus(Duration.ofDays(8)), SOURCE, "ACCEPTED", 70));
        counters.rows.add(row(HOUR.minus(Duration.ofDays(7)), SOURCE, "ACCEPTED", 1));
        OutcomeWindow window = of(source(counters, SOURCE, OTHER).sources(), SOURCE).outcomeWindow();
        assertEquals(1L, window.count("ACCEPTED"), "only this source, only the first hour of the lookback onward");
        assertEquals(0L, window.count("UNKNOWN_SOURCE"));
    }

    @Test
    void theWindowFollowsTheLookbackInForce() {
        tick(HOUR);
        counters.rows.add(row(HOUR.minus(Duration.ofDays(5)), SOURCE, "ACCEPTED", 4));
        Supplier<EffectiveDegradedLookback> three = () -> EffectiveDegradedLookback.of(3, 90, false);
        Supplier<EffectiveDegradedLookback> fourteen = () -> EffectiveDegradedLookback.of(14, 90, false);
        OutcomeWindow short3 = of(source(counters, three, SOURCE).sources(), SOURCE).outcomeWindow();
        OutcomeWindow long14 = of(source(counters, fourteen, SOURCE).sources(), SOURCE).outcomeWindow();
        assertEquals(3, short3.days());
        assertEquals(0L, short3.count("ACCEPTED"));
        assertEquals(14, long14.days());
        assertEquals(4L, long14.count("ACCEPTED"));
    }

    @Test
    void aSourceWithOnlyVendorMismatchInTheLookbackReadsDegraded() {
        tick(HOUR);
        counters.rows.add(row(HOUR.minus(Duration.ofDays(2)), SOURCE, "VENDOR_MISMATCH", 1));
        var all = source(counters, SOURCE, OTHER).sources();
        assertEquals(Boolean.TRUE, of(all, SOURCE).degradedLast7d());
        assertNull(of(all, OTHER).degradedLast7d(), "a clean source is not degraded");
        assertEquals("DEGRADED", EventSourceLiveness.derive(of(all, SOURCE), NOW));
        assertTrue(of(all, SOURCE).outcomeWindow().identityOnly());
    }

    @Test
    void aSourceWithOnlyNotEvaluableInTheLookbackReadsDegraded() {
        tick(HOUR);
        counters.rows.add(row(HOUR, SOURCE, "NOT_EVALUABLE", 2));
        var status = of(source(counters, SOURCE).sources(), SOURCE);
        assertEquals(Boolean.TRUE, status.degradedLast7d());
        assertTrue(status.outcomeWindow().identityOnly());
    }

    @Test
    void anIdentityProblemWithADroppedFrameIsNotIdentityOnly() {
        tick(HOUR);
        counters.rows.add(row(HOUR, SOURCE, "NOT_EVALUABLE", 2));
        counters.rows.add(row(HOUR, SOURCE, "QUEUE_FULL", 1));
        var status = of(source(counters, SOURCE).sources(), SOURCE);
        assertEquals(Boolean.TRUE, status.degradedLast7d());
        assertFalse(status.outcomeWindow().identityOnly());
    }

    @Test
    void theDegradedSentenceOfAnIdentityOnlySourceNamesIdentityAndAnyOtherKeepsTheGeneralSentence() {
        tick(HOUR);
        counters.rows.add(row(HOUR, SOURCE, "VENDOR_MISMATCH", 1));
        counters.rows.add(row(HOUR, OTHER, "OVERSIZE", 1));
        var statusSource = source(counters, SOURCE, OTHER);
        var service = new EventTriggerStatusService(() -> new SettingsSnapshot(false, Map.of(), Map.of()), statusSource,
                new TopologyNamePseudonymizer("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8)), CLOCK);
        var rows = service.status(false).sources();
        var identity = rows.stream().filter(r -> r.sourceRef().equals(SOURCE)).findFirst().orElseThrow();
        var dropped = rows.stream().filter(r -> r.sourceRef().equals(OTHER)).findFirst().orElseThrow();
        assertEquals("DEGRADED", identity.livenessState());
        assertTrue(identity.livenessWindowNote().contains("Frames that did not match the enrolled vendor or could not be evaluated in the last 7 days"),
                identity.livenessWindowNote());
        assertTrue(dropped.livenessWindowNote().contains("Dropped or unmatched frames in the last 7 days"), dropped.livenessWindowNote());
    }

    @Test
    void theMaskedAndTheUnmaskedAnswerCarryTheSameCountsAndNoAddress() throws Exception {
        tick(HOUR);
        counters.rows.add(row(HOUR, SOURCE, "ACCEPTED", 6));
        counters.rows.add(row(HOUR, SOURCE, "NOT_ALLOWLISTED", 2));
        var statusSource = source(counters, SOURCE);
        var service = new EventTriggerStatusService(() -> new SettingsSnapshot(false, Map.of(), Map.of()), statusSource,
                new TopologyNamePseudonymizer("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8)), CLOCK);
        var open = service.status(false).sources().get(0).outcomeWindow();
        var masked = service.status(true).sources().get(0).outcomeWindow();
        assertEquals(open, masked);
        assertEquals(6L, masked.count("ACCEPTED"));
        String body = json.writeValueAsString(service.status(true).sources().get(0));
        assertTrue(body.contains("\"outcomeWindow\""), body);
        assertFalse(body.contains("192.0.2."), "no address in the body");
    }
}
