package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;

import java.time.Instant;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The default {@link IntakeSink}: it keeps nothing durable. An accepted event is counted in memory by its enrolled source and
 * its closed event class, the newest receive time is kept per source, and the result is always
 * {@link IntakeSink.RecordResult#RECORDED}. Receiving an event starts nothing: no job, no collection, no device access
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md}; the trigger lane comes later).
 *
 * <p>The counters restart with the process. A durable sink bean, once it exists, replaces this one (see the runtime
 * configuration, which takes any {@link IntakeSink} bean before this default). Memory is bounded by the number of sources
 * ever enrolled in this process times the number of event classes.</p>
 */
public final class InMemoryCountingIntakeSink implements IntakeSink {

    /** Point-in-time counts of one source. */
    public record SourceTotals(String sourceId, long recorded, Instant lastReceivedAt, Map<EventClass, Long> byEventClass) {
        public SourceTotals {
            byEventClass = Map.copyOf(byEventClass);
        }
    }

    private final Map<String, MutableTotals> totals = new HashMap<>();

    @Override
    public synchronized RecordResult record(DirectSyslogIntakeRecord intakeRecord) {
        Objects.requireNonNull(intakeRecord, "intakeRecord");
        MutableTotals source = totals.computeIfAbsent(intakeRecord.sourceId(), k -> new MutableTotals());
        source.recorded++;
        source.byEventClass.merge(intakeRecord.eventClass(), 1L, Long::sum);
        if (source.lastReceivedAt == null || intakeRecord.receivedAt().isAfter(source.lastReceivedAt)) {
            source.lastReceivedAt = intakeRecord.receivedAt();
        }
        return RecordResult.RECORDED;
    }

    /** What was counted for one source; zero and no time when nothing was recorded. */
    public synchronized SourceTotals totalsFor(String sourceId) {
        MutableTotals source = totals.get(sourceId);
        if (source == null) {
            return new SourceTotals(sourceId, 0L, null, Map.of());
        }
        return new SourceTotals(sourceId, source.recorded, source.lastReceivedAt, new EnumMap<>(source.byEventClass));
    }

    private static final class MutableTotals {
        private long recorded;
        private Instant lastReceivedAt;
        private final EnumMap<EventClass, Long> byEventClass = new EnumMap<>(EventClass.class);
    }
}
