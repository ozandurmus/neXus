package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Pure, deterministic debounce, coalescing, cooldown, rate-cap, and strict no-retry policy
 * for {@code event_trigger_scope} (PO Decision Record 2026-11-26 §1.1 Q6 safeguard #2;
 * Design §6.3).
 *
 * <p>All methods are side-effect free and operate on immutable state records with explicit
 * {@link Clock} / {@link Instant} inputs.</p>
 */
public final class EventTriggerDebouncePolicy {

    /** Quiet period added on each arriving {@code MATCH} event (90 seconds). */
    public static final Duration QUIET_PERIOD = Duration.ofSeconds(90);

    /** Maximum wait from {@code first_event_at} before flushing continuous edits (10 minutes). */
    public static final Duration MAX_WAIT = Duration.ofMinutes(10);

    /** Minimum per-unit cooldown between two event-triggered job starts (10 minutes). */
    public static final Duration UNIT_COOLDOWN = Duration.ofMinutes(10);

    /** Sliding-window duration for per-unit and fleet-wide hourly rate caps (1 hour). */
    public static final Duration RATE_WINDOW = Duration.ofHours(1);

    /** Maximum event-triggered runs per collection unit per sliding hour. */
    public static final int MAX_UNIT_TRIGGERS_PER_HOUR = 6;

    /** Maximum event-triggered runs fleet-wide per sliding hour. */
    public static final int MAX_FLEET_TRIGGERS_PER_HOUR = 30;

    /** Maximum coalesced follow-up backlog while an active job is running. */
    public static final int MAX_COALESCED_BACKLOG = 1;

    /** Hard no-retry contract value. */
    public static final String RETRY_RULE = "none";

    private final Clock clock;

    public EventTriggerDebouncePolicy(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Clock clock() {
        return clock;
    }

    /**
     * Immutable projection of one {@code event_trigger_scope} row.
     */
    public record ScopeState(
            Instant firstEventAt,
            Instant lastEventAt,
            String lastEventId,
            Instant triggerDueAt,
            Instant maxDueAt,
            boolean dirty,
            String activeJobId,
            Instant activeJobStartedAt,
            Instant lastTriggeredAt) {

        public ScopeState {
            if (activeJobId != null && activeJobId.isBlank()) {
                throw new IllegalArgumentException("activeJobId must not be blank");
            }
            if (activeJobId != null && activeJobStartedAt == null) {
                throw new IllegalArgumentException(
                        "activeJobStartedAt must not be null when activeJobId is set");
            }
        }

        public static ScopeState empty() {
            return new ScopeState(null, null, null, null, null, false, null, null, null);
        }

        public boolean hasActiveJob() {
            return activeJobId != null;
        }
    }

    /** Closed outcome of ingesting a {@code MATCH} event into {@link ScopeState}. */
    public enum EventOutcome {
        DEBOUNCING,
        COALESCED_DIRTY,
        IGNORED_BEFORE_ACTIVE_JOB
    }

    /** Result of {@link #onMatchEvent(ScopeState, String, Instant)}. */
    public record EventResult(ScopeState state, EventOutcome outcome) {
        public EventResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(outcome, "outcome");
        }
    }

    /** Closed outcome of a covering scheduled or manual job starting. */
    public enum CoalesceOutcome {
        COALESCED,
        NOT_PENDING,
        NOT_COVERED_NEWER_EVENT
    }

    /** Result of {@link #onCoveringJobStarted(ScopeState, String, Instant)}. */
    public record CoalesceResult(ScopeState state, CoalesceOutcome outcome, String coalescedJobId) {
        public CoalesceResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(outcome, "outcome");
        }
    }

    /** Closed terminal states for an active job. */
    public enum TerminalJobState {
        COMPLETED,
        FAILED,
        REJECTED,
        CANCELLED,
        OUTCOME_UNKNOWN,
        RECONCILED
    }

    /** Result of {@link #onActiveJobTerminated(ScopeState, TerminalJobState)}. */
    public record TerminationResult(
            ScopeState state,
            boolean retryRequested,
            boolean followUpPending,
            String retryRule) {
        public TerminationResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(retryRule, "retryRule");
        }
    }

    /** Closed dispatch evaluation outcome for a pending {@link ScopeState}. */
    public enum DispatchDecision {
        NOT_DIRTY,
        ACTIVE_JOB_RUNNING,
        DEBOUNCING,
        COOLDOWN_ACTIVE,
        CAPPED_UNIT_HOURLY,
        CAPPED_FLEET_HOURLY,
        TRIGGER
    }

    /** Result of {@link #evaluateDispatch(ScopeState, Instant, List, List)}. */
    public record DispatchEvaluation(
            DispatchDecision decision,
            Instant earliestEligibleAt,
            int unitTriggersLastHour,
            int fleetTriggersLastHour) {
        public DispatchEvaluation {
            Objects.requireNonNull(decision, "decision");
        }
    }

    /**
     * Records a validated {@code MATCH} event at {@code clock.instant()}.
     */
    public EventResult onMatchEvent(ScopeState state, String eventId) {
        return onMatchEvent(state, eventId, clock.instant());
    }

    /**
     * Records a validated {@code MATCH} event at {@code receivedAt}.
     *
     * <p>When an active job is running, only events received strictly after
     * {@code activeJobStartedAt} set {@code dirty = true} (max coalesced backlog = 1).
     * Events at or before {@code activeJobStartedAt} do not set {@code dirty}.</p>
     */
    public EventResult onMatchEvent(ScopeState state, String eventId, Instant receivedAt) {
        Objects.requireNonNull(state, "state");
        requireNonBlank(eventId, "eventId");
        Objects.requireNonNull(receivedAt, "receivedAt");

        if (state.hasActiveJob()) {
            if (!receivedAt.isAfter(state.activeJobStartedAt())) {
                return new EventResult(state, EventOutcome.IGNORED_BEFORE_ACTIVE_JOB);
            }
            ScopeState updated = openOrExtendDebounce(state, eventId, receivedAt);
            return new EventResult(updated, EventOutcome.COALESCED_DIRTY);
        }

        ScopeState updated = openOrExtendDebounce(state, eventId, receivedAt);
        return new EventResult(updated, EventOutcome.DEBOUNCING);
    }

    private ScopeState openOrExtendDebounce(ScopeState state, String eventId, Instant receivedAt) {
        Instant firstEventAt;
        Instant maxDueAt;
        if (!state.dirty() || state.firstEventAt() == null || state.maxDueAt() == null) {
            firstEventAt = receivedAt;
            maxDueAt = receivedAt.plus(MAX_WAIT);
        } else {
            firstEventAt = state.firstEventAt();
            maxDueAt = state.maxDueAt();
        }
        Instant candidateDueAt = receivedAt.plus(QUIET_PERIOD);
        Instant triggerDueAt = candidateDueAt.isAfter(maxDueAt) ? maxDueAt : candidateDueAt;

        // Monotonic: an out-of-order older event never moves lastEventAt back or shortens the quiet period.
        Instant lastEventAt = receivedAt;
        String lastEventId = eventId;
        if (state.lastEventAt() != null && state.lastEventAt().isAfter(receivedAt)) {
            lastEventAt = state.lastEventAt();
            lastEventId = state.lastEventId();
            if (state.dirty() && state.triggerDueAt() != null && state.triggerDueAt().isAfter(triggerDueAt)) {
                triggerDueAt = state.triggerDueAt();
            }
        }
        if (state.dirty() && firstEventAt.isAfter(receivedAt)) {
            firstEventAt = receivedAt;
        }

        return new ScopeState(
                firstEventAt,
                lastEventAt,
                lastEventId,
                triggerDueAt,
                maxDueAt,
                true,
                state.activeJobId(),
                state.activeJobStartedAt(),
                state.lastTriggeredAt());
    }

    /**
     * Records the start of a covering scheduled or manual job at {@code clock.instant()}.
     */
    public CoalesceResult onCoveringJobStarted(ScopeState state, String jobId) {
        return onCoveringJobStarted(state, jobId, clock.instant());
    }

    /**
     * Records the start of a covering scheduled or manual job at {@code startedAt}.
     *
     * <p>If the scope is dirty and {@code startedAt >= lastEventAt}, clears {@code dirty = false}
     * and returns {@link CoalesceOutcome#COALESCED} referencing {@code jobId}.</p>
     */
    public CoalesceResult onCoveringJobStarted(ScopeState state, String jobId, Instant startedAt) {
        Objects.requireNonNull(state, "state");
        requireNonBlank(jobId, "jobId");
        Objects.requireNonNull(startedAt, "startedAt");

        if (!state.dirty()) {
            ScopeState updated = new ScopeState(
                    null,
                    state.lastEventAt(),
                    state.lastEventId(),
                    null,
                    null,
                    false,
                    jobId,
                    startedAt,
                    state.lastTriggeredAt());
            return new CoalesceResult(updated, CoalesceOutcome.NOT_PENDING, null);
        }

        if (state.lastEventAt() != null && !startedAt.isBefore(state.lastEventAt())) {
            ScopeState updated = new ScopeState(
                    null,
                    state.lastEventAt(),
                    state.lastEventId(),
                    null,
                    null,
                    false,
                    jobId,
                    startedAt,
                    state.lastTriggeredAt());
            return new CoalesceResult(updated, CoalesceOutcome.COALESCED, jobId);
        }

        // Covering job started before lastEventAt: cannot coalesce the newer event.
        ScopeState updated = new ScopeState(
                state.firstEventAt(),
                state.lastEventAt(),
                state.lastEventId(),
                state.triggerDueAt(),
                state.maxDueAt(),
                true,
                jobId,
                startedAt,
                state.lastTriggeredAt());
        return new CoalesceResult(updated, CoalesceOutcome.NOT_COVERED_NEWER_EVENT, null);
    }

    /**
     * Records that an event-triggered job has started at {@code clock.instant()}.
     */
    public ScopeState onTriggeredJobStarted(ScopeState state, String jobId) {
        return onTriggeredJobStarted(state, jobId, clock.instant());
    }

    /**
     * Records that an event-triggered job has started at {@code startedAt}.
     * Clears {@code dirty} and sets {@code activeJobId}, {@code activeJobStartedAt},
     * and {@code lastTriggeredAt}.
     */
    public ScopeState onTriggeredJobStarted(ScopeState state, String jobId, Instant startedAt) {
        Objects.requireNonNull(state, "state");
        requireNonBlank(jobId, "jobId");
        Objects.requireNonNull(startedAt, "startedAt");

        // An event newer than this job's start is not covered by it: keep it pending.
        boolean newerPending = state.dirty()
                && state.lastEventAt() != null
                && state.lastEventAt().isAfter(startedAt);

        return new ScopeState(
                newerPending ? state.firstEventAt() : null,
                state.lastEventAt(),
                state.lastEventId(),
                newerPending ? state.triggerDueAt() : null,
                newerPending ? state.maxDueAt() : null,
                newerPending,
                jobId,
                startedAt,
                startedAt);
    }

    /**
     * Clears {@code activeJobId} upon job termination.
     *
     * <p><strong>Hard no-retry invariant:</strong> terminating in {@link TerminalJobState#FAILED},
     * {@link TerminalJobState#REJECTED}, {@link TerminalJobState#CANCELLED}, or
     * {@link TerminalJobState#OUTCOME_UNKNOWN} NEVER schedules or requests a retry
     * ({@code retry_rule = "none"}). A follow-up remains pending ONLY when {@code dirty = true}
     * from a genuinely newer {@code MATCH} event received strictly after {@code activeJobStartedAt}.</p>
     */
    public TerminationResult onActiveJobTerminated(ScopeState state, TerminalJobState terminalState) {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(terminalState, "terminalState");

        boolean genuinelyNewerDirty = state.dirty()
                && state.lastEventAt() != null
                && state.activeJobStartedAt() != null
                && state.lastEventAt().isAfter(state.activeJobStartedAt());

        ScopeState updated = new ScopeState(
                genuinelyNewerDirty ? state.firstEventAt() : null,
                state.lastEventAt(),
                state.lastEventId(),
                genuinelyNewerDirty ? state.triggerDueAt() : null,
                genuinelyNewerDirty ? state.maxDueAt() : null,
                genuinelyNewerDirty,
                null,
                null,
                state.lastTriggeredAt());

        return new TerminationResult(updated, false, genuinelyNewerDirty, RETRY_RULE);
    }

    /**
     * Evaluates whether {@code state} is eligible to dispatch at {@code clock.instant()}.
     */
    public DispatchEvaluation evaluateDispatch(
            ScopeState state,
            List<Instant> unitRecentTriggers,
            List<Instant> fleetRecentTriggers) {
        return evaluateDispatch(state, clock.instant(), unitRecentTriggers, fleetRecentTriggers);
    }

    /**
     * Evaluates whether {@code state} is eligible to dispatch at {@code now} given recent
     * triggered job start timestamps for this unit and fleet-wide.
     *
     * <p>Sliding 1-hour window counts timestamps {@code t} with {@code now - 1h < t <= now}.</p>
     */
    public DispatchEvaluation evaluateDispatch(
            ScopeState state,
            Instant now,
            List<Instant> unitRecentTriggers,
            List<Instant> fleetRecentTriggers) {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(unitRecentTriggers, "unitRecentTriggers");
        Objects.requireNonNull(fleetRecentTriggers, "fleetRecentTriggers");

        Instant windowStart = now.minus(RATE_WINDOW);
        List<Instant> activeUnitTriggers = filterWindow(unitRecentTriggers, windowStart, now);
        List<Instant> activeFleetTriggers = filterWindow(fleetRecentTriggers, windowStart, now);
        int unitCount = activeUnitTriggers.size();
        int fleetCount = activeFleetTriggers.size();

        if (!state.dirty()) {
            return new DispatchEvaluation(DispatchDecision.NOT_DIRTY, null, unitCount, fleetCount);
        }

        if (state.hasActiveJob()) {
            return new DispatchEvaluation(DispatchDecision.ACTIVE_JOB_RUNNING, null, unitCount, fleetCount);
        }

        Instant effectiveDueAt = effectiveDueAt(state);
        if (effectiveDueAt != null && now.isBefore(effectiveDueAt)) {
            return new DispatchEvaluation(DispatchDecision.DEBOUNCING, effectiveDueAt, unitCount, fleetCount);
        }

        if (state.lastTriggeredAt() != null) {
            Instant cooldownUntil = state.lastTriggeredAt().plus(UNIT_COOLDOWN);
            if (now.isBefore(cooldownUntil)) {
                return new DispatchEvaluation(DispatchDecision.COOLDOWN_ACTIVE, cooldownUntil, unitCount, fleetCount);
            }
        }

        if (unitCount >= MAX_UNIT_TRIGGERS_PER_HOUR) {
            Instant earliestExpiry = capReleaseAt(activeUnitTriggers, MAX_UNIT_TRIGGERS_PER_HOUR);
            return new DispatchEvaluation(
                    DispatchDecision.CAPPED_UNIT_HOURLY, earliestExpiry, unitCount, fleetCount);
        }

        if (fleetCount >= MAX_FLEET_TRIGGERS_PER_HOUR) {
            Instant earliestExpiry = capReleaseAt(activeFleetTriggers, MAX_FLEET_TRIGGERS_PER_HOUR);
            return new DispatchEvaluation(
                    DispatchDecision.CAPPED_FLEET_HOURLY, earliestExpiry, unitCount, fleetCount);
        }

        return new DispatchEvaluation(DispatchDecision.TRIGGER, now, unitCount, fleetCount);
    }

    private static Instant effectiveDueAt(ScopeState state) {
        if (state.triggerDueAt() == null) {
            return state.maxDueAt();
        }
        if (state.maxDueAt() == null) {
            return state.triggerDueAt();
        }
        return state.triggerDueAt().isBefore(state.maxDueAt()) ? state.triggerDueAt() : state.maxDueAt();
    }

    /**
     * Fail-closed window filter: a {@code null} or future (clock-skewed) timestamp is counted as
     * occurring at {@code now} rather than dropped, so missing data never lowers the count.
     * The result is sorted ascending.
     */
    private static List<Instant> filterWindow(
            List<Instant> timestamps, Instant windowStartExclusive, Instant nowInclusive) {
        return timestamps.stream()
                .map(t -> t == null || t.isAfter(nowInclusive) ? nowInclusive : t)
                .filter(t -> t.isAfter(windowStartExclusive))
                .sorted()
                .toList();
    }

    /**
     * Earliest instant at which the count drops below {@code cap}: the expiry of the
     * {@code (size - cap + 1)}-th oldest trigger in the ascending list.
     */
    private static Instant capReleaseAt(List<Instant> ascending, int cap) {
        return ascending.get(ascending.size() - cap).plus(RATE_WINDOW);
    }

    private static void requireNonBlank(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be null or blank");
        }
    }
}
