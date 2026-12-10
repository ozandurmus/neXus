package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Pure classifier for the 7 orthogonal event-source liveness states and the informational-only
 * {@code NO_CHANGE_EVENTS_N_DAYS} ({@code N = 14}) rule (PO decision 2026-11-26, Q4; design §§7.1–7.2).
 *
 * <p>Decouples transport/pipeline liveness from policy silence so a dead stream surfaces within
 * minutes while a quiet domain with a healthy stream never raises a false alarm.
 */
public final class EventSourceLivenessClassifier {

    public static final Duration DISCONNECT_GRACE = Duration.ofMinutes(5);
    public static final Duration HEARTBEAT_STALE_THRESHOLD = Duration.ofMinutes(15);
    public static final int DEFAULT_NO_CHANGE_EVENTS_DAYS = EventSilenceDays.SHIPPED_DAYS;

    public enum LivenessState {
        CONNECTED,
        HEARTBEAT_OK,
        DISCONNECTED,
        HEARTBEAT_STALE,
        PASSIVE_NO_HEARTBEAT,
        DEGRADED,
        NOT_ENROLLED;

        /**
         * True only when live pipeline health is actively verified ({@link #CONNECTED} or {@link #HEARTBEAT_OK}).
         */
        public boolean isHealthyLiveCoverage() {
            return this == CONNECTED || this == HEARTBEAT_OK;
        }
    }

    public enum SourceMode {
        PERSISTENT_TLS_MUTUAL,
        HEARTBEAT_RELAY,
        PASSIVE_NO_HEARTBEAT
    }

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

    /**
     * Degradation signals observed within the rolling 7-day window (design §7.1).
     */
    public record DegradationSignals(
            boolean floodFuseTripped,
            boolean rateOrQueueDropped,
            boolean identityProblem,
            boolean confirmedMissedEvent) {

        public static final DegradationSignals NONE = new DegradationSignals(false, false, false, false);

        public boolean anyActive() {
            return floodFuseTripped || rateOrQueueDropped || identityProblem || confirmedMissedEvent;
        }
    }

    /**
     * Pure input snapshot for classifying one unit's event-source liveness at {@code now}.
     */
    public record LivenessInput(
            boolean enrolled,
            SourceMode sourceMode,
            int openAuthenticatedSessions,
            Instant lastDisconnectedAt,
            Instant lastHeartbeatAt,
            MdsExporterHealth mdsExporterHealth,
            DegradationSignals degradationSignals) {

        public LivenessInput {
            if (openAuthenticatedSessions < 0) {
                throw new IllegalArgumentException("openAuthenticatedSessions must be >= 0");
            }
            if (enrolled) {
                Objects.requireNonNull(sourceMode, "sourceMode");
            }
            // Fail closed: missing exporter-health / degradation inputs are never silently treated as healthy.
            Objects.requireNonNull(mdsExporterHealth, "mdsExporterHealth");
            Objects.requireNonNull(degradationSignals, "degradationSignals");
        }

        public static LivenessInput notEnrolled() {
            return new LivenessInput(false, null, 0, null, null, MdsExporterHealth.NOT_APPLICABLE, DegradationSignals.NONE);
        }
    }

    public enum ChangeActivityCode {
        RECENT_EVENTS,
        NO_CHANGE_EVENTS_N_DAYS,
        /** No event timestamp and no proof that the observation window reached the threshold: UNKNOWN. */
        NO_EVENT_HISTORY
    }

    /**
     * Informational-only change-event activity assessment (design §7.2).
     *
     * <p>When liveness is {@link LivenessState#DISCONNECTED}, {@link LivenessState#HEARTBEAT_STALE}, or
     * {@link LivenessState#PASSIVE_NO_HEARTBEAT} (or any non-healthy state), {@code operatorMessage}
     * NEVER claims "no changes" — absence of events is not evidence of absence of policy changes.
     */
    public record ChangeActivityAssessment(
            ChangeActivityCode code,
            boolean informationalOnly,
            boolean livenessVerified,
            long daysSinceLastEvent,
            String operatorMessage) {

        public ChangeActivityAssessment {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(operatorMessage, "operatorMessage");
        }
    }

    private EventSourceLivenessClassifier() { }

    /**
     * Classifies an event source into one of the 7 orthogonal {@link LivenessState} values.
     *
     * <p>Precedence:
     * <ol>
     *   <li>{@link LivenessState#NOT_ENROLLED} if no {@code event_source} covers this unit.</li>
     *   <li>{@link LivenessState#DEGRADED} if any 7-day degradation signal is active (takes precedence
     *       over transport/heartbeat states, including post-flood-fuse disconnect).</li>
     *   <li>Mode-specific transport / heartbeat / MDS Log Exporter liveness.</li>
     * </ol>
     */
    public static LivenessState classify(LivenessInput input, Instant now) {
        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(now, "now");

        if (!input.enrolled()) {
            return LivenessState.NOT_ENROLLED;
        }

        if (input.degradationSignals().anyActive()) {
            return LivenessState.DEGRADED;
        }

        if (input.mdsExporterHealth().isUnhealthy()) {
            return LivenessState.HEARTBEAT_STALE;
        }

        return switch (input.sourceMode()) {
            case PERSISTENT_TLS_MUTUAL -> classifyPersistentTls(input, now);
            case HEARTBEAT_RELAY -> classifyHeartbeatRelay(input, now);
            case PASSIVE_NO_HEARTBEAT -> LivenessState.PASSIVE_NO_HEARTBEAT;
        };
    }

    /**
     * Classifies change-event activity using the default {@code N = 14} day threshold.
     */
    public static ChangeActivityAssessment classifyChangeActivity(
            LivenessState liveness,
            Instant lastChangeEventAt,
            Instant now) {
        return classifyChangeActivity(liveness, lastChangeEventAt, now, DEFAULT_NO_CHANGE_EVENTS_DAYS);
    }

    /**
     * Classifies change-event activity for the {@code NO_CHANGE_EVENTS_N_DAYS} informational-only rule.
     */
    public static ChangeActivityAssessment classifyChangeActivity(
            LivenessState liveness,
            Instant lastChangeEventAt,
            Instant now,
            int thresholdDays) {
        return classifyChangeActivity(liveness, lastChangeEventAt, now, thresholdDays, null);
    }

    /**
     * Classifies change-event activity. When {@code lastChangeEventAt} is {@code null}, a silence claim is made
     * only if {@code observationStart} (e.g. enrolment time) proves that at least {@code thresholdDays} elapsed;
     * otherwise the result is {@link ChangeActivityCode#NO_EVENT_HISTORY} (UNKNOWN), never a fabricated silence.
     */
    public static ChangeActivityAssessment classifyChangeActivity(
            LivenessState liveness,
            Instant lastChangeEventAt,
            Instant now,
            int thresholdDays,
            Instant observationStart) {
        Objects.requireNonNull(liveness, "liveness");
        Objects.requireNonNull(now, "now");
        if (thresholdDays < 1) {
            throw new IllegalArgumentException("thresholdDays must be >= 1");
        }

        boolean verified = liveness.isHealthyLiveCoverage();
        if (lastChangeEventAt != null) {
            long days = Math.max(0L, Duration.between(lastChangeEventAt, now).toDays());
            if (days < thresholdDays) {
                return new ChangeActivityAssessment(
                        ChangeActivityCode.RECENT_EVENTS,
                        true,
                        verified,
                        days,
                        "Last policy-install event received " + days + " day(s) ago.");
            }
            return new ChangeActivityAssessment(
                    ChangeActivityCode.NO_CHANGE_EVENTS_N_DAYS,
                    true,
                    verified,
                    days,
                    buildSilenceMessage(liveness, days, false));
        }

        if (observationStart != null) {
            long observedDays = Math.max(0L, Duration.between(observationStart, now).toDays());
            if (observedDays >= thresholdDays) {
                return new ChangeActivityAssessment(
                        ChangeActivityCode.NO_CHANGE_EVENTS_N_DAYS,
                        true,
                        verified,
                        observedDays,
                        buildSilenceMessage(liveness, observedDays, true));
            }
        }

        return new ChangeActivityAssessment(
                ChangeActivityCode.NO_EVENT_HISTORY,
                true,
                verified,
                -1L,
                "No policy-install event history is available for this unit; "
                        + "change-event silence cannot be assessed (UNKNOWN).");
    }

    private static LivenessState classifyPersistentTls(LivenessInput input, Instant now) {
        if (input.openAuthenticatedSessions() >= 1) {
            return LivenessState.CONNECTED;
        }
        if (input.lastDisconnectedAt() != null
                && !now.isAfter(input.lastDisconnectedAt().plus(DISCONNECT_GRACE))) {
            return LivenessState.CONNECTED;
        }
        return LivenessState.DISCONNECTED;
    }

    private static LivenessState classifyHeartbeatRelay(LivenessInput input, Instant now) {
        if (input.lastHeartbeatAt() != null
                && !now.isAfter(input.lastHeartbeatAt().plus(HEARTBEAT_STALE_THRESHOLD))) {
            return LivenessState.HEARTBEAT_OK;
        }
        return LivenessState.HEARTBEAT_STALE;
    }

    private static String buildSilenceMessage(LivenessState liveness, long days, boolean neverObserved) {
        String base = neverObserved
                ? "No policy-install events received for at least " + days + " days"
                : "No policy-install events received for " + days + " days";
        if (liveness.isHealthyLiveCoverage()) {
            return base + ".";
        }
        return base + " (pipeline liveness is " + liveness.name()
                + "; event delivery is unverified — covered by scheduled collection).";
    }
}
