package com.securityexpert.nexus.ui2.service.eventintake.liveness;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSilenceDays;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Pure, clock-injected classifier for policy-change event pipeline liveness, decoupled
 * change-event activity wording, and per-vendor fleet coverage summaries.
 *
 * <p>Implements {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7.1–§7.2 and
 * {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q4 (Phase 1 relies on
 * real-time transport/relay heartbeat liveness, CP MDS Log Exporter health, and 6h scheduled
 * collection without an hourly device safety poll).
 */
public final class EventPipelineLivenessEvaluator {

    /** Shipped reconnect grace for persistent {@code TLS_MUTUAL} sessions before marking {@code DISCONNECTED}; the default of the operator setting. */
    public static final Duration RECONNECT_GRACE = EventLivenessWindows.SHIPPED.reconnectGrace();

    /** Shipped maximum age of a relay canary heartbeat to still qualify as {@code HEARTBEAT_OK}; the default of the operator setting. */
    public static final Duration HEARTBEAT_FRESHNESS_THRESHOLD = EventLivenessWindows.SHIPPED.heartbeat();

    /** Default quiet-period window (days) for the informational {@code NO_CHANGE_EVENTS_N_DAYS} notice. */
    public static final int DEFAULT_NO_CHANGE_EVENTS_DAYS = EventSilenceDays.SHIPPED_DAYS;

    /** Enrolled transport profile for an {@code event_source}. */
    public enum TransportKind {
        TLS_MUTUAL,
        RELAY_HTTPS,
        SYSLOG_RELAY,
        ONE_SHOT_WEBHOOK,
        UDP_LEGACY
    }

    /** Health state reported by Check Point MDS Log Exporter monitoring when linked. */
    public enum MdsExporterHealth {
        NOT_APPLICABLE,
        HEALTHY,
        STOPPED,
        STALE,
        UNREADABLE;

        public boolean isUnhealthy() {
            return this == STOPPED || this == STALE || this == UNREADABLE;
        }
    }

    /** 7-day rolling degradation counters for an {@code event_source}. */
    public record DegradationCounters(
            long floodFuseTrips,
            long rateDropped,
            long oversize,
            long queueFull,
            long identityProblems,
            long confirmedMissedEvents
    ) {
        public static final DegradationCounters ZERO = new DegradationCounters(0, 0, 0, 0, 0, 0);

        public DegradationCounters {
            if (floodFuseTrips < 0
                    || rateDropped < 0
                    || oversize < 0
                    || queueFull < 0
                    || identityProblems < 0
                    || confirmedMissedEvents < 0) {
                throw new IllegalArgumentException("Degradation counters must be non-negative");
            }
        }

        public boolean hasAny() {
            return floodFuseTrips > 0
                    || rateDropped > 0
                    || oversize > 0
                    || queueFull > 0
                    || identityProblems > 0
                    || confirmedMissedEvents > 0;
        }
    }

    /** Immutable point-in-time observation of an {@code event_source}. */
    public record SourceSnapshot(
            boolean enrolled,
            TransportKind transport,
            boolean heartbeatConfigured,
            int openSessions,
            Instant disconnectedSince,
            Instant lastHeartbeatAt,
            MdsExporterHealth mdsExporterHealth,
            DegradationCounters degradation7d
    ) {
        public SourceSnapshot {
            if (openSessions < 0) {
                throw new IllegalArgumentException("openSessions must be non-negative");
            }
            // Missing health/counter evidence is never coerced to healthy/zero.
            Objects.requireNonNull(mdsExporterHealth, "mdsExporterHealth must not be null");
            Objects.requireNonNull(degradation7d, "degradation7d must not be null");
            if (enrolled && transport == null) {
                throw new IllegalArgumentException("Enrolled source requires non-null transport");
            }
        }

        public static SourceSnapshot notEnrolled() {
            return new SourceSnapshot(
                    false,
                    null,
                    false,
                    0,
                    null,
                    null,
                    MdsExporterHealth.NOT_APPLICABLE,
                    DegradationCounters.ZERO
            );
        }
    }

    /** Activity silence classification decoupled from transport liveness (§7.2). */
    public enum ActivityStatus {
        RECENT_EVENTS,
        NO_CHANGE_EVENTS_N_DAYS,
        LIVENESS_UNVERIFIED,
        /** No usable last-change-event timestamp (absent or in the future); no silence claim is made. */
        EVENT_TIME_UNKNOWN
    }

    /**
     * Decoupled change-event activity summary.
     *
     * <p>{@link ActivityStatus#NO_CHANGE_EVENTS_N_DAYS} is emitted as informational only when
     * {@code livenessState} is {@link EventPipelineLivenessState#CONNECTED} or
     * {@link EventPipelineLivenessState#HEARTBEAT_OK}.
     */
    public record ActivitySummary(
            EventPipelineLivenessState livenessState,
            ActivityStatus status,
            boolean informationalOnly,
            int thresholdDays,
            Long daysSinceLastEvent,
            String operatorMessage
    ) {
        public ActivitySummary {
            Objects.requireNonNull(livenessState, "livenessState must not be null");
            Objects.requireNonNull(status, "status must not be null");
            Objects.requireNonNull(operatorMessage, "operatorMessage must not be null");
            if (thresholdDays < 1) {
                throw new IllegalArgumentException("thresholdDays must be >= 1");
            }
        }
    }

    /** Single policy unit's vendor and evaluated liveness state for fleet coverage aggregation. */
    public record UnitLiveness(String vendor, EventPipelineLivenessState livenessState) {
        public UnitLiveness {
            Objects.requireNonNull(vendor, "vendor must not be null");
            if (vendor.isBlank()) {
                throw new IllegalArgumentException("vendor must not be blank");
            }
            Objects.requireNonNull(livenessState, "livenessState must not be null");
        }
    }

    /** Per-vendor fleet coverage counts where healthy means {@code CONNECTED} or {@code HEARTBEAT_OK}. */
    public record VendorCoverage(String vendor, int healthyUnits, int totalUnits) {
        public VendorCoverage {
            Objects.requireNonNull(vendor, "vendor must not be null");
            if (healthyUnits < 0 || totalUnits < 0 || healthyUnits > totalUnits) {
                throw new IllegalArgumentException("Invalid fleet coverage counts");
            }
        }
    }

    /**
     * Classifies the real-time pipeline liveness of an {@code event_source} at {@code now}.
     */
    public EventPipelineLivenessState evaluate(SourceSnapshot snapshot, Instant now) {
        return evaluate(snapshot, now, EventLivenessWindows.SHIPPED);
    }

    /**
     * Classifies the real-time pipeline liveness of an {@code event_source} at {@code now} with the operator's liveness windows
     * ({@code event_trigger_silence_setting}); {@link #evaluate(SourceSnapshot, Instant)} uses the shipped 15 and 5 minutes.
     */
    public EventPipelineLivenessState evaluate(SourceSnapshot snapshot, Instant now, EventLivenessWindows windows) {
        Objects.requireNonNull(snapshot, "snapshot must not be null");
        Objects.requireNonNull(now, "now must not be null");
        Objects.requireNonNull(windows, "windows must not be null");

        if (!snapshot.enrolled()) {
            return EventPipelineLivenessState.NOT_ENROLLED;
        }
        // An observed unhealthy MDS Log Exporter is reported on every transport.
        EventPipelineLivenessState base;
        if (snapshot.mdsExporterHealth().isUnhealthy()) {
            base = EventPipelineLivenessState.HEARTBEAT_STALE;
        } else {
            base = switch (snapshot.transport()) {
                case TLS_MUTUAL -> evaluateTlsMutual(snapshot, now, windows);
                case RELAY_HTTPS, SYSLOG_RELAY -> evaluateRelay(snapshot, now, windows);
                case ONE_SHOT_WEBHOOK, UDP_LEGACY -> EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT;
            };
        }
        // 7-day degradation never masks a live outage (DISCONNECTED / HEARTBEAT_STALE).
        if (snapshot.degradation7d().hasAny()
                && (base.isHealthy() || base == EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT)) {
            return EventPipelineLivenessState.DEGRADED;
        }
        return base;
    }

    private EventPipelineLivenessState evaluateTlsMutual(SourceSnapshot snapshot, Instant now, EventLivenessWindows windows) {
        if (snapshot.openSessions() >= 1) {
            return EventPipelineLivenessState.CONNECTED;
        }
        if (snapshot.disconnectedSince() == null) {
            return EventPipelineLivenessState.DISCONNECTED;
        }
        Duration disconnectedFor = Duration.between(snapshot.disconnectedSince(), now);
        if (disconnectedFor.isNegative() || disconnectedFor.compareTo(windows.reconnectGrace()) > 0) {
            return EventPipelineLivenessState.DISCONNECTED;
        }
        return EventPipelineLivenessState.CONNECTED;
    }

    private EventPipelineLivenessState evaluateRelay(SourceSnapshot snapshot, Instant now, EventLivenessWindows windows) {
        if (!snapshot.heartbeatConfigured()) {
            return EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT;
        }
        if (snapshot.lastHeartbeatAt() == null) {
            return EventPipelineLivenessState.HEARTBEAT_STALE;
        }
        Duration heartbeatAge = Duration.between(snapshot.lastHeartbeatAt(), now);
        if (!heartbeatAge.isNegative() && heartbeatAge.compareTo(windows.heartbeat()) <= 0) {
            return EventPipelineLivenessState.HEARTBEAT_OK;
        }
        return EventPipelineLivenessState.HEARTBEAT_STALE;
    }

    /**
     * Evaluates the decoupled change-event activity summary using the default 14-day window.
     */
    public ActivitySummary evaluateActivity(
            EventPipelineLivenessState livenessState,
            Instant lastChangeEventAt,
            Instant now
    ) {
        return evaluateActivity(livenessState, lastChangeEventAt, now, DEFAULT_NO_CHANGE_EVENTS_DAYS);
    }

    /**
     * Evaluates the decoupled change-event activity summary (§7.2).
     *
     * <p>{@code NO_CHANGE_EVENTS_N_DAYS} is informational only when liveness is {@code CONNECTED}
     * or {@code HEARTBEAT_OK} and is worded strictly as
     * {@code "No policy-install events received for N days"}. When liveness is any other state,
     * the summary never claims that no changes occurred.
     */
    public ActivitySummary evaluateActivity(
            EventPipelineLivenessState livenessState,
            Instant lastChangeEventAt,
            Instant now,
            int thresholdDays
    ) {
        Objects.requireNonNull(livenessState, "livenessState must not be null");
        Objects.requireNonNull(now, "now must not be null");
        if (thresholdDays < 1) {
            throw new IllegalArgumentException("thresholdDays must be >= 1");
        }

        Duration elapsed = lastChangeEventAt == null
                ? null
                : Duration.between(lastChangeEventAt, now);
        boolean timeUnknown = elapsed == null || elapsed.isNegative();
        Long daysSinceLastEvent = timeUnknown ? null : elapsed.toDays();
        boolean quietForThreshold = !timeUnknown
                && elapsed.compareTo(Duration.ofDays(thresholdDays)) >= 0;

        if (timeUnknown) {
            // UNKNOWN event time is never reported as an informational OK summary: the flag is false
            // for every transport state; only the status and message vary with transport health.
            boolean transportHealthy = livenessState.isHealthy();
            return new ActivitySummary(
                    livenessState,
                    transportHealthy ? ActivityStatus.EVENT_TIME_UNKNOWN : ActivityStatus.LIVENESS_UNVERIFIED,
                    false,
                    thresholdDays,
                    null,
                    transportHealthy
                            ? "Last policy-install event time unknown"
                            : "Pipeline state is " + livenessState.name()
                            + " (event delivery not verified; last event time unknown)"
            );
        }

        if (!livenessState.isHealthy()) {
            String message = quietForThreshold
                    ? "No policy-install events received for " + thresholdDays
                    + " days; pipeline state is " + livenessState.name()
                    + " (event delivery not verified)"
                    : "Pipeline state is " + livenessState.name()
                    + " (event delivery not verified)";
            return new ActivitySummary(
                    livenessState,
                    ActivityStatus.LIVENESS_UNVERIFIED,
                    false,
                    thresholdDays,
                    daysSinceLastEvent,
                    message
            );
        }

        if (quietForThreshold) {
            return new ActivitySummary(
                    livenessState,
                    ActivityStatus.NO_CHANGE_EVENTS_N_DAYS,
                    true,
                    thresholdDays,
                    daysSinceLastEvent,
                    "No policy-install events received for " + thresholdDays + " days"
            );
        }

        return new ActivitySummary(
                livenessState,
                ActivityStatus.RECENT_EVENTS,
                true,
                thresholdDays,
                daysSinceLastEvent,
                "Policy-install events active"
        );
    }

    /**
     * Computes per-vendor fleet coverage counts ({@code healthyUnits / totalUnits}), where healthy
     * means {@link EventPipelineLivenessState#CONNECTED} or
     * {@link EventPipelineLivenessState#HEARTBEAT_OK}.
     */
    public Map<String, VendorCoverage> summarizeFleetCoverage(Collection<UnitLiveness> units) {
        Objects.requireNonNull(units, "units must not be null");
        Map<String, int[]> countsByVendor = new TreeMap<>();
        for (UnitLiveness unit : units) {
            Objects.requireNonNull(unit, "unit must not be null");
            int[] pair = countsByVendor.computeIfAbsent(unit.vendor(), ignored -> new int[2]);
            if (unit.livenessState().isHealthy()) {
                pair[0]++;
            }
            pair[1]++;
        }
        Map<String, VendorCoverage> result = new LinkedHashMap<>(countsByVendor.size());
        for (Map.Entry<String, int[]> entry : countsByVendor.entrySet()) {
            result.put(
                    entry.getKey(),
                    new VendorCoverage(entry.getKey(), entry.getValue()[0], entry.getValue()[1])
            );
        }
        return Collections.unmodifiableMap(result);
    }
}
