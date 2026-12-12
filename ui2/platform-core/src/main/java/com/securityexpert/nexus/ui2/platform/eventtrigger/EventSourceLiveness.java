package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Pure transport and pipeline liveness classifier and policy-silence wording helper
 * (PO Decision Record 2026-11-26 §1.1 Q4; Design §7.1, §7.2).
 *
 * <p>Decouples real-time pipeline liveness from policy-install silence so a quiet domain is never
 * misreported as broken and a broken pipeline is never misreported as "no changes".</p>
 */
public final class EventSourceLiveness {

    /** Shipped reconnect grace window for persistent {@code TLS_MUTUAL} sessions (5 minutes); the default of the operator setting. */
    public static final Duration RECONNECT_GRACE = EventLivenessWindows.SHIPPED.reconnectGrace();

    /** Shipped maximum healthy age for relay canary heartbeats (15 minutes); the default of the operator setting. */
    public static final Duration HEARTBEAT_THRESHOLD = EventLivenessWindows.SHIPPED.heartbeat();

    /** Default informational silence threshold in days ({@code NO_CHANGE_EVENTS_N_DAYS}). */
    public static final int DEFAULT_SILENCE_DAYS = EventSilenceDays.SHIPPED_DAYS;

    private final Clock clock;

    public EventSourceLiveness(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Clock clock() {
        return clock;
    }

    /** Closed transport & pipeline liveness states (Design §7.1). */
    public enum LivenessState {
        CONNECTED,
        HEARTBEAT_OK,
        DISCONNECTED,
        HEARTBEAT_STALE,
        PASSIVE_NO_HEARTBEAT,
        DEGRADED,
        NOT_ENROLLED;

        /** Returns {@code true} only for actively verified healthy pipelines. */
        public boolean isHealthyLiveCoverage() {
            return this == CONNECTED || this == HEARTBEAT_OK;
        }
    }

    /** Closed transport classifications for enrolled event sources. */
    public enum TransportKind {
        TLS_MUTUAL,
        RELAY_HTTPS,
        RELAY_SYSLOG_HEARTBEAT,
        WEBHOOK_ONE_SHOT,
        UDP_LEGACY
    }

    /** Closed health states for a linked Check Point MDS Log Exporter target. */
    public enum MdsLogExporterHealth {
        NOT_APPLICABLE,
        HEALTHY,
        STOPPED,
        STALE,
        /** Health check could not be read or is missing: never treated as healthy (Design §7.1). */
        UNREADABLE;

        public boolean isUnhealthy() {
            return this == STOPPED || this == STALE || this == UNREADABLE;
        }
    }

    /**
     * Immutable input snapshot for classifying an {@code event_source}'s liveness.
     */
    public record LivenessInput(
            boolean enrolled,
            TransportKind transport,
            boolean heartbeatConfigured,
            int openAuthenticatedSessions,
            Instant disconnectedSince,
            Instant lastHeartbeatAt,
            MdsLogExporterHealth mdsLogExporterHealth,
            boolean floodFuseTripped,
            boolean rateDroppedOrOversizeOrQueueFull,
            boolean identityProblem,
            boolean confirmedMissedEventLast7d) {

        public LivenessInput {
            if (openAuthenticatedSessions < 0) {
                throw new IllegalArgumentException("openAuthenticatedSessions must be >= 0");
            }
            if (mdsLogExporterHealth == null) {
                // Missing health data fails closed; only an explicit NOT_APPLICABLE means no exporter.
                mdsLogExporterHealth = MdsLogExporterHealth.UNREADABLE;
            }
            if (enrolled && transport == null) {
                throw new IllegalArgumentException("transport must not be null when enrolled");
            }
        }

        public static LivenessInput notEnrolled() {
            return new LivenessInput(
                    false,
                    null,
                    false,
                    0,
                    null,
                    null,
                    MdsLogExporterHealth.NOT_APPLICABLE,
                    false,
                    false,
                    false,
                    false);
        }
    }

    /** Closed interpretation of policy-install silence alongside pipeline liveness. */
    public enum SilenceAssessment {
        /** Liveness is {@code CONNECTED} or {@code HEARTBEAT_OK}: silence is healthy & informational. */
        HEALTHY_QUIET,
        /** Liveness is {@code PASSIVE_NO_HEARTBEAT} or {@code NOT_ENROLLED}: silence is unmeasurable. */
        UNMEASURABLE,
        /** Liveness is {@code DISCONNECTED}, {@code HEARTBEAT_STALE}, or {@code DEGRADED}: unhealthy. */
        UNHEALTHY_PIPELINE
    }

    /**
     * Informational {@code NO_CHANGE_EVENTS_N_DAYS} status record.
     *
     * <p>{@code message} is strictly worded {@code "No policy-install events received for N days"}
     * when silent and NEVER emits {@code "no changes"}.</p>
     */
    public record SilenceStatus(
            boolean silent,
            int thresholdDays,
            long silentDays,
            LivenessState livenessState,
            SilenceAssessment assessment,
            String message) {

        public SilenceStatus {
            if (thresholdDays < 1) {
                throw new IllegalArgumentException("thresholdDays must be >= 1");
            }
            Objects.requireNonNull(livenessState, "livenessState");
            Objects.requireNonNull(assessment, "assessment");
            Objects.requireNonNull(message, "message");
        }

        public boolean isHealthySilence() {
            return silent && assessment == SilenceAssessment.HEALTHY_QUIET;
        }
    }

    /** Classifies transport & pipeline liveness at {@code clock.instant()}. */
    public LivenessState classify(LivenessInput input) {
        return classify(input, clock.instant());
    }

    /** Classifies transport & pipeline liveness at {@code now}. */
    public LivenessState classify(LivenessInput input, Instant now) {
        return classify(input, now, EventLivenessWindows.SHIPPED);
    }

    /** Classifies transport & pipeline liveness at {@code now} with the operator's liveness windows. */
    public LivenessState classify(LivenessInput input, Instant now, EventLivenessWindows windows) {
        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(windows, "windows");

        if (!input.enrolled()) {
            return LivenessState.NOT_ENROLLED;
        }

        if (input.floodFuseTripped()
                || input.rateDroppedOrOversizeOrQueueFull()
                || input.identityProblem()
                || input.confirmedMissedEventLast7d()) {
            return LivenessState.DEGRADED;
        }

        boolean mdsUnhealthy = input.mdsLogExporterHealth().isUnhealthy();

        return switch (input.transport()) {
            case TLS_MUTUAL -> classifyTlsMutual(input, now, mdsUnhealthy, windows);
            case RELAY_HTTPS, RELAY_SYSLOG_HEARTBEAT -> {
                if (!input.heartbeatConfigured()) {
                    yield mdsUnhealthy
                            ? LivenessState.HEARTBEAT_STALE
                            : LivenessState.PASSIVE_NO_HEARTBEAT;
                }
                yield classifyHeartbeatRelay(input, now, mdsUnhealthy, windows);
            }
            case WEBHOOK_ONE_SHOT, UDP_LEGACY -> {
                if (input.heartbeatConfigured()) {
                    yield classifyHeartbeatRelay(input, now, mdsUnhealthy, windows);
                }
                yield mdsUnhealthy
                        ? LivenessState.HEARTBEAT_STALE
                        : LivenessState.PASSIVE_NO_HEARTBEAT;
            }
        };
    }

    private static LivenessState classifyTlsMutual(
            LivenessInput input, Instant now, boolean mdsUnhealthy, EventLivenessWindows windows) {
        if (mdsUnhealthy) {
            return LivenessState.HEARTBEAT_STALE;
        }
        if (input.openAuthenticatedSessions() >= 1) {
            return LivenessState.CONNECTED;
        }
        if (input.disconnectedSince() != null
                && Duration.between(input.disconnectedSince(), now).compareTo(windows.reconnectGrace()) <= 0) {
            return LivenessState.CONNECTED;
        }
        return LivenessState.DISCONNECTED;
    }

    private static LivenessState classifyHeartbeatRelay(
            LivenessInput input, Instant now, boolean mdsUnhealthy, EventLivenessWindows windows) {
        if (mdsUnhealthy) {
            return LivenessState.HEARTBEAT_STALE;
        }
        if (input.lastHeartbeatAt() == null) {
            return LivenessState.HEARTBEAT_STALE;
        }
        Duration age = Duration.between(input.lastHeartbeatAt(), now);
        if (age.compareTo(windows.heartbeat()) <= 0) {
            return LivenessState.HEARTBEAT_OK;
        }
        return LivenessState.HEARTBEAT_STALE;
    }

    /**
     * Evaluates the informational {@code NO_CHANGE_EVENTS_N_DAYS} status using the default
     * {@link #DEFAULT_SILENCE_DAYS} (14 days) at {@code clock.instant()}.
     */
    public SilenceStatus evaluateSilence(LivenessState livenessState, Instant lastChangeEventAt) {
        return evaluateSilence(livenessState, lastChangeEventAt, DEFAULT_SILENCE_DAYS, clock.instant());
    }

    /**
     * Evaluates the informational {@code NO_CHANGE_EVENTS_N_DAYS} status at {@code now} using the
     * default {@link #DEFAULT_SILENCE_DAYS} (14 days).
     */
    public SilenceStatus evaluateSilence(
            LivenessState livenessState, Instant lastChangeEventAt, Instant now) {
        return evaluateSilence(livenessState, lastChangeEventAt, DEFAULT_SILENCE_DAYS, now);
    }

    /**
     * Evaluates the informational {@code NO_CHANGE_EVENTS_N_DAYS} status at {@code now} for
     * {@code thresholdDays}.
     *
     * <p>When silent, returns the exact wording
     * {@code "No policy-install events received for N days"} (never {@code "no changes"}) and
     * explicitly classifies whether silence is healthy ({@code CONNECTED}/{@code HEARTBEAT_OK}) vs
     * unmeasurable/unhealthy.</p>
     */
    public SilenceStatus evaluateSilence(
            LivenessState livenessState,
            Instant lastChangeEventAt,
            int thresholdDays,
            Instant now) {
        Objects.requireNonNull(livenessState, "livenessState");
        Objects.requireNonNull(now, "now");
        if (thresholdDays < 1) {
            throw new IllegalArgumentException("thresholdDays must be >= 1");
        }

        SilenceAssessment assessment = assessSilence(livenessState);

        if (lastChangeEventAt == null) {
            // No timestamp is unknown, not a fabricated N-day silence.
            return new SilenceStatus(
                    false,
                    thresholdDays,
                    0L,
                    livenessState,
                    SilenceAssessment.UNMEASURABLE,
                    "No policy-install event timestamp available");
        }

        long elapsedDays = Math.max(0L, Duration.between(lastChangeEventAt, now).toDays());
        boolean silent = elapsedDays >= thresholdDays;
        String message = silent
                ? "No policy-install events received for " + elapsedDays + " days"
                : "Policy-install event received within " + thresholdDays + " days";

        return new SilenceStatus(silent, thresholdDays, elapsedDays, livenessState, assessment, message);
    }

    private static SilenceAssessment assessSilence(LivenessState livenessState) {
        return switch (livenessState) {
            case CONNECTED, HEARTBEAT_OK -> SilenceAssessment.HEALTHY_QUIET;
            case PASSIVE_NO_HEARTBEAT, NOT_ENROLLED -> SilenceAssessment.UNMEASURABLE;
            case DISCONNECTED, HEARTBEAT_STALE, DEGRADED -> SilenceAssessment.UNHEALTHY_PIPELINE;
        };
    }
}
