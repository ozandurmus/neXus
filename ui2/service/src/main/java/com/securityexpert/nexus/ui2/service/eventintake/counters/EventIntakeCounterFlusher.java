package com.securityexpert.nexus.ui2.service.eventintake.counters;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.Delta;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.SourceCounters;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.springframework.scheduling.annotation.Scheduled;

/**
 * Stores the direct syslog receiver's accept and drop counts per UTC hour, so a pod restart no longer erases the 14-day pilot's
 * evidence ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} sections 4.6 and 8 step 2; PO record 2026-12-02 section 2).
 *
 * <p>The receiver's counters are cumulative since it started. Every {@value #FLUSH_INTERVAL_MS} ms this class reads them,
 * remembers the last value it saw per {@code (source, outcome)} and stores the <em>difference</em> in the hour of the pass (the
 * clock is injected). A current value lower than the remembered one means the receiver restarted, so the difference is the
 * current value; a negative or double-counted difference is never stored. A failed store write leaves the remembered values
 * unchanged, so the next pass stores the whole difference once. Frames are attributed to the hour of the pass that stored them
 * (at most one interval after they were counted).</p>
 *
 * <p>Each pass that runs while the receiver exists and listens also adds one {@code FLUSH_TICK} to the hour: the read then tells
 * "the receiver was up and counted zero" from "nothing was recorded". With no receiver (or one that is not listening and counted
 * nothing new) nothing is written, so an hour without a tick stays UNKNOWN. Only closed words, integers and opaque source ids
 * are read, kept and logged: never an address, a label or a frame.</p>
 */
public final class EventIntakeCounterFlusher {

    /** Pass interval of the scheduled flush. */
    public static final long FLUSH_INTERVAL_MS = 30_000;

    private static final Logger LOG = Logger.getLogger(EventIntakeCounterFlusher.class.getName());

    /** What the receiver counted since it started; {@code listening} is whether its socket is bound now. */
    public record Reading(boolean listening, Map<String, Map<ReceiveOutcome, Long>> bySource, Map<ReceiveOutcome, Long> unenrolled) {
        public Reading {
            bySource = bySource == null ? Map.of() : bySource;
            unenrolled = unenrolled == null ? Map.of() : unenrolled;
        }
    }

    /** Closed result of one pass. */
    public enum PassResult {
        /** No receiver exists, or it is not listening and counted nothing new: nothing was written. */
        NOT_MEASURED,
        /** The counts (possibly none) and the tick were stored. */
        STORED,
        /** The store failed; nothing was stored and the next pass stores the whole difference. */
        STORE_FAILED
    }

    private record Key(String sourceId, ReceiveOutcome outcome) {
    }

    private final Supplier<Optional<Reading>> view;
    private final EventIntakeCounterStore store;
    private final Clock clock;
    private Map<Key, Long> remembered = Map.of();

    public EventIntakeCounterFlusher(Supplier<Optional<Reading>> view, EventIntakeCounterStore store, Clock clock) {
        this.view = Objects.requireNonNull(view, "view");
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** A view of the live receiver runtime: empty when the runtime has no receiver. */
    public static Supplier<Optional<Reading>> viewOf(DirectSyslogReceiverRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime");
        return () -> {
            if (!runtime.measuresCounters()) {
                return Optional.empty();
            }
            Map<String, Map<ReceiveOutcome, Long>> bySource = new HashMap<>();
            for (Map.Entry<String, SourceCounters> entry : runtime.allSourceCounters().entrySet()) {
                bySource.put(entry.getKey(), entry.getValue().countsByOutcome());
            }
            return Optional.of(new Reading(runtime.status().listening(), bySource, runtime.unenrolledCounts()));
        };
    }

    @Scheduled(fixedDelay = FLUSH_INTERVAL_MS, initialDelay = FLUSH_INTERVAL_MS)
    public void tick() {
        flush();
    }

    /** One pass; also called once at shutdown. Never throws. */
    public synchronized PassResult flush() {
        Reading reading;
        try {
            reading = view.get().orElse(null);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_COUNTERS] the receiver counters could not be read ({0}); nothing stored this pass",
                    e.getClass().getSimpleName());
            return PassResult.NOT_MEASURED;
        }
        if (reading == null) {
            return PassResult.NOT_MEASURED;
        }
        Map<Key, Long> current = new HashMap<>();
        reading.bySource().forEach((sourceId, counts) -> collect(current, sourceId, counts));
        collect(current, EventIntakeCounterStore.UNENROLLED_SOURCE_ID, reading.unenrolled());

        List<Delta> deltas = new ArrayList<>();
        for (Map.Entry<Key, Long> entry : current.entrySet()) {
            long now = entry.getValue();
            long before = remembered.getOrDefault(entry.getKey(), 0L);
            // A lower value means the receiver restarted since the last pass: everything counted so far is new.
            long difference = now >= before ? now - before : now;
            if (difference > 0) {
                deltas.add(new Delta(entry.getKey().sourceId(), entry.getKey().outcome().name(), difference));
            }
        }
        if (!reading.listening() && deltas.isEmpty()) {
            remembered = current;
            return PassResult.NOT_MEASURED;
        }
        deltas.sort((a, b) -> {
            int bySource = a.sourceId().compareTo(b.sourceId());
            return bySource != 0 ? bySource : a.outcome().compareTo(b.outcome());
        });
        Instant hour = clock.instant().truncatedTo(ChronoUnit.HOURS);
        try {
            store.addHourCounts(hour, deltas);
        } catch (RuntimeException e) {
            // Closed words only: the exception text could carry stored values. The remembered values stay as they were.
            LOG.log(Level.WARNING, "[EVENT_INTAKE_COUNTERS] the hourly counters could not be stored ({0}); the next pass stores the whole difference",
                    e.getClass().getSimpleName());
            return PassResult.STORE_FAILED;
        }
        remembered = current;
        return PassResult.STORED;
    }

    /** Flushes once so the counts of the last seconds survive an orderly shutdown. */
    public void close() {
        flush();
    }

    private static void collect(Map<Key, Long> into, String sourceId, Map<ReceiveOutcome, Long> counts) {
        if (counts == null) {
            return;
        }
        for (Map.Entry<ReceiveOutcome, Long> entry : counts.entrySet()) {
            Long value = entry.getValue();
            if (entry.getKey() != null && value != null && value > 0) {
                into.put(new Key(sourceId, entry.getKey()), value);
            }
        }
    }
}
