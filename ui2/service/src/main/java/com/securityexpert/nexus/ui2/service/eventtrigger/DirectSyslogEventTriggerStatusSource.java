package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.function.ToLongFunction;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.DegradationSignals;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.LivenessInput;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.LivenessState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.MdsExporterHealth;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.SourceMode;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.HourRow;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.ScopeRow;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.SourceSummary;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.SourceCounters;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService.StoredSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.OutcomeWindow;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;

/**
 * The operator status of the direct syslog feed: the live receiver state and each enrolled source with when it last
 * sent an accepted event and what was counted since this pod started
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md}).
 *
 * <p>Read-only. A plain syslog source has no heartbeat, so its liveness is at best {@code PASSIVE_NO_HEARTBEAT} (never green);
 * the existing {@link EventSourceLivenessClassifier} turns observed drops into {@code DEGRADED}. Each row also carries the {@code outcomeWindow}: the stored hourly counters of the whole lookback summed per closed
 * outcome word (null = not measured). The per-source counts are frames
 * since the pod started, kept in memory ({@code countsSinceStart}); the degraded flag covers the operator's DEGRADED lookback (7
 * days shipped, 1 to 14, V389; read per call through the supplier given at construction): it is set when the
 * pod's own counters or the stored hourly counters ({@link EventIntakeCounterStore}) of the window carry a degrading outcome (OR,
 * never a sum: the flusher stores what memory also holds). A store that cannot be read falls back to the in-memory classification
 * and is never read as clean; with no receiver (no dedupe key) they are {@code null}, not zero. No units are tracked here (the unit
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
    private final EventIntakeCounterStore counterStore;
    private final Supplier<EffectiveDegradedLookback> degradedLookback;
    private PolicyEventTriggerFacts policyFacts;

    /** A status source with no durable event store: the durable keys are not reported. */
    public DirectSyslogEventTriggerStatusSource(EventIntakeReceiverService service, Clock clock) {
        this(service, clock, null, null);
    }

    /** @param events the durable event store; {@code null} = none behind this pod (the durable keys are not reported) */
    public DirectSyslogEventTriggerStatusSource(EventIntakeReceiverService service, Clock clock, EventIntakeEventStore events) {
        this(service, clock, events, null);
    }

    /**
     * @param events the durable event store; {@code null} = none behind this pod (the durable keys are not reported)
     * @param counterStore the stored hourly receiver counters; {@code null} = the degraded flag reads this pod's memory only
     */
    public DirectSyslogEventTriggerStatusSource(
            EventIntakeReceiverService service, Clock clock, EventIntakeEventStore events, EventIntakeCounterStore counterStore) {
        this(service, clock, events, counterStore, () -> EffectiveDegradedLookback.SHIPPED);
    }

    /**
     * @param degradedLookback the DEGRADED lookback of this read ({@code EventTriggerSilenceSettingsService::effectiveDegradedLookback}):
     *                         the days of stored hourly counters the degraded flag covers; it is asked once per read, so the clock is
     *                         the only time input of the evaluation. It never throws; when it does anyway the shipped 7 days apply
     */
    public DirectSyslogEventTriggerStatusSource(
            EventIntakeReceiverService service, Clock clock, EventIntakeEventStore events, EventIntakeCounterStore counterStore,
            Supplier<EffectiveDegradedLookback> degradedLookback) {
        this.degradedLookback = Objects.requireNonNull(degradedLookback, "degradedLookback");
        this.service = Objects.requireNonNull(service, "service");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.events = events;
        this.counterStore = counterStore;
    }

    /** Adds the policy side (binding, stored reason, newest triggered read); without it those are not known. */
    public DirectSyslogEventTriggerStatusSource withPolicyFacts(PolicyEventTriggerFacts facts) {
        this.policyFacts = facts;
        return this;
    }

    private Supplier<PolicyPublishTrialRepository.Summary> silentTrial;

    public DirectSyslogEventTriggerStatusSource withSilentTrial(Supplier<PolicyPublishTrialRepository.Summary> summary) {
        this.silentTrial = summary;
        return this;
    }

    @Override
    public PolicyPublishTrialRepository.Summary silentTrial() {
        return silentTrial == null ? null : silentTrial.get();
    }

    @Override
    public Map<String, TriggerFacts> triggerFacts() {
        return policyFacts == null ? null : policyFacts.facts(service.readSources());
    }

    @Override
    public List<ManagerOption> managerOptions() {
        return policyFacts == null ? List.of() : policyFacts.managers();
    }

    @Override
    public List<SourceStatus> sources() {
        DirectSyslogReceiverRuntime runtime = service.runtime();
        List<SourceStatus> rows = new ArrayList<>();
        List<StoredSource> storedSources = service.readSources();
        Map<String, SourceSummary> summaries = readSummaries();
        String transportWord = effectiveTransportWord();
        StoredWindow window = readStoredCounts();
        Map<String, Map<String, Long>> storedWindow = window == null ? null : window.bySource();
        for (StoredSource stored : storedSources) {
            SourceCounters counters = runtime.measuresCounters() ? runtime.countersFor(stored.sourceId()) : null;
            Map<String, Long> counts = counters == null ? null : countsByWord(counters);
            boolean degraded = (counters != null && classify(counters::count) == LivenessState.DEGRADED)
                    || (storedWindow != null && storedDegraded(storedWindow.get(stored.sourceId())));
            rows.add(new SourceStatus(
                    stored.sourceId(),
                    stored.vendor(),
                    Transport.UDP_LEGACY,
                    null,
                    null,
                    false,
                    null,
                    ExporterHealth.NOT_MONITORED,
                    // Degraded covers this pod's memory and the stored hourly counters of the lookback (the counts map stays
                    // since-start). A clean window proves nothing for a passive source, so it stays null, never FALSE.
                    degraded ? Boolean.TRUE : null,
                    newest(durable(summaries, stored.sourceId()), counters == null ? null : counters.lastAcceptedAt()),
                    stored.domainLabel(),
                    counts,
                    durable(summaries, stored.sourceId()),
                    transportWord,
                    window == null ? null : window.outcomesOf(stored.sourceId()),
                    counters == null ? null : counters.lastFrameAt()));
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

    /**
     * The stored hourly counts of the DEGRADED lookback per source id and outcome word, read once per call; {@code null} when no store is
     * wired or it cannot be read (the caller then keeps the in-memory classification, which is never "clean" evidence, and the outcome
     * window of every source is null = not measured).
     */
    private StoredWindow readStoredCounts() {
        if (counterStore == null) {
            return null;
        }
        try {
            int days = lookbackDays();
            Instant hour = clock.instant().truncatedTo(ChronoUnit.HOURS);
            List<HourRow> rows = counterStore.readRange(hour.minus(Duration.ofDays(days)), hour.plus(1, ChronoUnit.HOURS));
            Map<String, Map<String, Long>> bySource = new LinkedHashMap<>();
            Instant newestTick = null;
            for (HourRow row : rows) {
                if (row.outcome() != null && row.outcome().equals(EventIntakeCounterStore.FLUSH_TICK)) {
                    // The heartbeat of a flush pass: the receiver was up and recording that hour (it names no source).
                    if (row.hourBucket() != null && (newestTick == null || row.hourBucket().isAfter(newestTick))) {
                        newestTick = row.hourBucket();
                    }
                    continue;
                }
                // The unenrolled id never degrades an enrolled source.
                if (row.sourceId() == null || row.sourceId().equals(EventIntakeCounterStore.UNENROLLED_SOURCE_ID) || row.outcome() == null) {
                    continue;
                }
                bySource.computeIfAbsent(row.sourceId(), id -> new LinkedHashMap<>()).merge(row.outcome(), row.count(), Long::sum);
            }
            return new StoredWindow(days, bySource, newestTick);
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] stored receiver counters unreadable ({0}); degraded flag from memory only",
                    unreadable.getClass().getSimpleName());
            return null;
        }
    }

    /** The stored counters of one read: the lookback, the per-source word sums and the newest hour that carries a flush heartbeat. */
    private record StoredWindow(int days, Map<String, Map<String, Long>> bySource, Instant newestTick) {

        /** The outcome window of one source: every closed word, 0 being a real 0; measured only when a flush heartbeat was stored. */
        OutcomeWindow outcomesOf(String sourceId) {
            Map<String, Long> stored = bySource.getOrDefault(sourceId, Map.of());
            Map<String, Long> counts = new LinkedHashMap<>();
            for (ReceiveOutcome outcome : ReceiveOutcome.values()) {
                counts.put(outcome.name(), Math.max(0L, stored.getOrDefault(outcome.name(), 0L)));
            }
            return new OutcomeWindow(days, counts, newestTick != null, newestTick);
        }
    }

    /** The days of stored counters this read covers; the shipped 7 when the supplier fails or answers a nonsense number. */
    private int lookbackDays() {
        try {
            EffectiveDegradedLookback lookback = degradedLookback.get();
            if (lookback != null && lookback.days() >= 1) {
                return lookback.days();
            }
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_STATUS] degraded lookback unreadable ({0}); the shipped value applies",
                    unreadable.getClass().getSimpleName());
        }
        return EffectiveDegradedLookback.SHIPPED.days();
    }

    private boolean storedDegraded(Map<String, Long> stored) {
        if (stored == null) {
            return false;
        }
        return classify(outcome -> stored.getOrDefault(outcome.name(), 0L)) == LivenessState.DEGRADED;
    }

    private LivenessState classify(ToLongFunction<ReceiveOutcome> count) {
        DegradationSignals signals = new DegradationSignals(
                count.applyAsLong(ReceiveOutcome.FLOOD_FUSE) > 0,
                count.applyAsLong(ReceiveOutcome.RATE_LIMITED_SOURCE) + count.applyAsLong(ReceiveOutcome.RATE_LIMITED_GLOBAL)
                        + count.applyAsLong(ReceiveOutcome.QUEUE_FULL) + count.applyAsLong(ReceiveOutcome.CONNECTION_LIMIT) > 0,
                // An identity problem: a parsed frame whose vendor is not the enrolled one, or an allowlisted frame the parser could not
                // evaluate (design 7.1 IDENTITY_PROBLEM). AMBIGUOUS has no receiver outcome and is not an input.
                count.applyAsLong(ReceiveOutcome.VENDOR_MISMATCH) + count.applyAsLong(ReceiveOutcome.NOT_EVALUABLE) > 0,
                // A frame lost to oversize, broken framing or a failed record is a missed event the pipeline saw.
                count.applyAsLong(ReceiveOutcome.OVERSIZE) + count.applyAsLong(ReceiveOutcome.FRAMING_ERROR)
                        + count.applyAsLong(ReceiveOutcome.RECORD_FAILED) > 0);
        return EventSourceLivenessClassifier.classify(
                new LivenessInput(true, SourceMode.PASSIVE_NO_HEARTBEAT, 0, null, null, MdsExporterHealth.NOT_APPLICABLE, signals),
                clock.instant());
    }
}
