package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.DegradationSignals;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.LivenessInput;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.LivenessState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.MdsExporterHealth;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.SourceMode;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.ScopeRow;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.SourceSummary;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.SourceCounters;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService.StoredSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;

/**
 * The operator status of the direct Check Point syslog feed: the live receiver state and each enrolled source with when it last
 * sent an accepted event and what was counted since this pod started
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md}).
 *
 * <p>Read-only. A plain syslog source has no heartbeat, so its liveness is at best {@code PASSIVE_NO_HEARTBEAT} (never green);
 * the existing {@link EventSourceLivenessClassifier} turns observed drops into {@code DEGRADED}. Counts are frames since the pod
 * started, kept in memory; with no receiver (no dedupe key) they are {@code null}, not zero. No units are tracked here (the unit
 * scope store is a later lane). Traffic counters are published from the receiver: frames of unenrolled senders by address
 * class and the frames the rate cap, the queue and the flood fuse refused, since the receiver started; no address is kept. An unreadable store throws, which the status service
 * reports as UNKNOWN.</p>
 */
public final class DirectSyslogEventTriggerStatusSource implements EventTriggerStatusSource {

    /** The Transport cell word when the effective transport cannot be named. */
    public static final String UNKNOWN_TRANSPORT = "UNKNOWN";

    private static final Logger LOG = Logger.getLogger(DirectSyslogEventTriggerStatusSource.class.getName());

    /** The reason word of a durable store that could not be read. */
    public static final String STORE_UNREADABLE = "STORE_UNREADABLE";

    private final EventIntakeReceiverService service;
    private final Clock clock;
    private final EventIntakeEventStore events;

    /** A status source with no durable event store: the durable keys are not reported. */
    public DirectSyslogEventTriggerStatusSource(EventIntakeReceiverService service, Clock clock) {
        this(service, clock, null);
    }

    /** @param events the durable event store; {@code null} = none behind this pod (the durable keys are not reported) */
    public DirectSyslogEventTriggerStatusSource(EventIntakeReceiverService service, Clock clock, EventIntakeEventStore events) {
        this.service = Objects.requireNonNull(service, "service");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.events = events;
    }

    @Override
    public List<SourceStatus> sources() {
        DirectSyslogReceiverRuntime runtime = service.runtime();
        List<SourceStatus> rows = new ArrayList<>();
        List<StoredSource> storedSources = service.readSources();
        Map<String, SourceSummary> summaries = readSummaries();
        String transportWord = effectiveTransportWord();
        for (StoredSource stored : storedSources) {
            SourceCounters counters = runtime.measuresCounters() ? runtime.countersFor(stored.sourceId()) : null;
            Map<String, Long> counts = counters == null ? null : countsByWord(counters);
            boolean degraded = counters != null && classify(counters) == LivenessState.DEGRADED;
            rows.add(new SourceStatus(
                    stored.sourceId(),
                    stored.vendor(),
                    Transport.UDP_LEGACY,
                    null,
                    null,
                    false,
                    null,
                    ExporterHealth.NOT_MONITORED,
                    // Counts cover this pod since it started, not seven days: a clean count proves nothing, so it stays null.
                    degraded ? Boolean.TRUE : null,
                    newest(durable(summaries, stored.sourceId()), counters == null ? null : counters.lastAcceptedAt()),
                    stored.domainLabel(),
                    counts,
                    durable(summaries, stored.sourceId()),
                    transportWord));
        }
        return rows;
    }

    /**
     * The transport the listener really uses, for the Transport cell of every direct-feed row ({@code UDP} or {@code TCP}); UNKNOWN
     * when the listener is not listening or its status cannot be read, never a guessed {@code UDP}. The enrolled-source liveness
     * keeps reading the retired transport token and never this word.
     */
    private String effectiveTransportWord() {
        try {
            return service.liveStatus()
                    .filter(live -> live.listening() && live.effective().listens())
                    .map(live -> live.effective().transport().name())
                    .orElse(UNKNOWN_TRANSPORT);
        } catch (RuntimeException unreadable) {
            return UNKNOWN_TRANSPORT;
        }
    }

    /** The stored summaries per source; {@code null} when the store cannot be read (never an empty map, which would read as zero). */
    private Map<String, SourceSummary> readSummaries() {
        if (events == null) {
            return Map.of();
        }
        try {
            return events.summaries(clock.instant());
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] durable event store unreadable ({0}); reporting UNKNOWN",
                    unreadable.getClass().getSimpleName());
            return null;
        }
    }

    /** The durable evidence of one source; {@code null} when no store is wired, UNKNOWN when it could not be read. */
    private DurableEvidence durable(Map<String, SourceSummary> summaries, String sourceId) {
        if (events == null) {
            return null;
        }
        if (summaries == null) {
            return DurableEvidence.unreadable(STORE_UNREADABLE);
        }
        SourceSummary summary = summaries.get(sourceId);
        if (summary == null) {
            return new DurableEvidence(0L, null, new ScopeView("IDLE", null, null), null);
        }
        ScopeRow scope = summary.scope();
        ScopeView view = scope != null && scope.dirty()
                ? new ScopeView("DEBOUNCING", scope.triggerDueAt(), scope.maxDueAt())
                : new ScopeView("IDLE", null, null);
        return new DurableEvidence(summary.eventsStored24h(), summary.lastEventAt(), view, null);
    }

    /** The durable newest receive time wins over the in-memory one (it survives a restart); the in-memory one is the fallback. */
    private static Instant newest(DurableEvidence durable, Instant inMemory) {
        Instant stored = durable == null ? null : durable.lastEventAt();
        if (stored == null) {
            return inMemory;
        }
        return inMemory != null && inMemory.isAfter(stored) ? inMemory : stored;
    }

    @Override
    public List<UnitActivity> units() {
        return List.of();
    }

    @Override
    public Optional<TrafficCounters> traffic() {
        // No receiver (no dedupe key) = not measured: empty, never a zero count.
        return service.runtime().trafficTotals().map(totals -> new TrafficCounters(
                totals.countedSince(),
                totals.unenrolledRfc1918(),
                totals.unenrolledOtherIpv4(),
                totals.unenrolledIpv6(),
                totals.refusedRateLimited(),
                totals.refusedQueueFull(),
                totals.refusedFloodFuse()));
    }

    @Override
    public ReceiverState receiver() {
        return service.liveStatus().map(live -> new ReceiverState(
                live.configured().listens() ? live.configured().transport().name() : null,
                live.configured().listens() ? live.configured().port() : null,
                live.effective().listens() ? live.effective().transport().name() : null,
                live.effective().listens() ? live.effective().port() : null,
                live.listening(),
                live.problem().name())).orElse(null);
    }

    /** The closed words of the receiver's outcome counter, every word present (zero when not seen). */
    private static Map<String, Long> countsByWord(SourceCounters counters) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (ReceiveOutcome outcome : ReceiveOutcome.values()) {
            counts.put(outcome.name(), counters.count(outcome));
        }
        return counts;
    }

    private LivenessState classify(SourceCounters counters) {
        DegradationSignals signals = new DegradationSignals(
                counters.count(ReceiveOutcome.FLOOD_FUSE) > 0,
                counters.count(ReceiveOutcome.RATE_LIMITED_SOURCE) + counters.count(ReceiveOutcome.RATE_LIMITED_GLOBAL)
                        + counters.count(ReceiveOutcome.QUEUE_FULL) + counters.count(ReceiveOutcome.CONNECTION_LIMIT) > 0,
                false,
                // A frame lost to oversize, broken framing or a failed record is a missed event the pipeline saw.
                counters.count(ReceiveOutcome.OVERSIZE) + counters.count(ReceiveOutcome.FRAMING_ERROR)
                        + counters.count(ReceiveOutcome.RECORD_FAILED) > 0);
        return EventSourceLivenessClassifier.classify(
                new LivenessInput(true, SourceMode.PASSIVE_NO_HEARTBEAT, 0, null, null, MdsExporterHealth.NOT_APPLICABLE, signals),
                clock.instant());
    }
}
