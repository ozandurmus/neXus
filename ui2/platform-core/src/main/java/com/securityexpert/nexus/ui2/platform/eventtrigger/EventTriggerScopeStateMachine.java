package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;

/**
 * Pure immutable transition engine for one {@code event_trigger_scope} collection unit.
 *
 * <p>Implements frozen PO decision record (2026-11-26, Q6 safeguards 2, 3, 4) and design §§6.3–6.4. The values below are the
 * shipped ones ({@link EventTriggerTiming#DEFAULTS}); the overloads taking an {@link EventTriggerTiming} follow the operator
 * settings (a stricter value only, PO rule 2026-12-02 01:00):
 * <ul>
 *   <li>Quiet debounce: {@code 90 s}; maximum continuous-edit wait: {@code 10 min} ({@code firstEventAt + 10 min}).</li>
 *   <li>Per-unit cooldown: {@code 10 min} ({@code lastTriggeredAt + 10 min}).</li>
 *   <li>Rate caps: {@code <= 6} triggers/unit/UTC hour, {@code <= 30} triggers/fleet/UTC hour.</li>
 *   <li>Max coalesced backlog: {@code 1} (single {@code dirty} flag).</li>
 *   <li>Hard no-retry invariant ({@code retry_rule = none}): terminal failures never self-retrigger.</li>
 * </ul>
 */
public final class EventTriggerScopeStateMachine {

    /** The shipped values, one source of truth with {@link EventTriggerTiming#DEFAULTS}. */
    public static final Duration QUIET_DEBOUNCE = EventTriggerTiming.DEFAULTS.quietDebounce();
    public static final Duration MAX_DEBOUNCE_WAIT = EventTriggerTiming.DEFAULTS.maxDebounceWait();
    public static final Duration PER_UNIT_COOLDOWN = EventTriggerTiming.DEFAULTS.unitCooldown();
    public static final int MAX_TRIGGERS_PER_UNIT_PER_HOUR = EventTriggerTiming.DEFAULTS.unitHourlyCap();
    public static final int MAX_TRIGGERS_FLEET_PER_HOUR = EventTriggerTiming.DEFAULTS.fleetHourlyCap();
    public static final int MAX_COALESCED_BACKLOG = 1;
    public static final String RETRY_RULE = "none";

    public enum DeferReason {
        DEFERRED_SOURCE_BUSY,
        DEFERRED_BACKUP_WINDOW,
        DEFERRED_WINDOW_GUARD
    }

    public enum MatchOutcome {
        DEBOUNCING,
        COALESCED,
        NOT_TRIGGERED_KILL_SWITCH
    }

    public enum DispatchOutcome {
        DISPATCH_NOW,
        WAIT,
        COOLDOWN_WAIT,
        CAPPED,
        DEFERRED_SOURCE_BUSY,
        DEFERRED_BACKUP_WINDOW,
        DEFERRED_WINDOW_GUARD,
        NOT_TRIGGERED_KILL_SWITCH,
        NOT_TRIGGERED_NO_BASELINE_SNAPSHOT
    }

    public enum CoalesceOutcome {
        COALESCED,
        NOT_COALESCED,
        NO_PENDING_EVENT
    }

    public enum TerminalJobState {
        SUCCEEDED,
        FAILED,
        REJECTED,
        CANCELLED,
        OUTCOME_UNKNOWN
    }

    public enum TerminationOutcome {
        IDLE_NO_RETRY,
        FOLLOW_UP_PENDING
    }

    /**
     * Three-level kill-switch state (global + per-vendor + per-{@code event_source}, Q6 safeguard 4).
     * Dispatch and dirty-marking are allowed only when all three levels are enabled.
     */
    public record KillSwitchState(boolean globalEnabled, boolean vendorEnabled, boolean sourceEnabled) {
        public static final KillSwitchState ALL_OPEN = new KillSwitchState(true, true, true);

        public boolean isOpen() {
            return globalEnabled && vendorEnabled && sourceEnabled;
        }
    }

    /**
     * Immutable snapshot of one {@code event_trigger_scope} row.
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
            DeferReason deferReason,
            Instant lastTriggeredAt,
            Instant hourBucket,
            int hourTriggerCount) {

        public ScopeState {
            if (hourTriggerCount < 0) {
                throw new IllegalArgumentException("hourTriggerCount must be >= 0");
            }
        }

        public static ScopeState idle() {
            return new ScopeState(null, null, null, null, null, false, null, null, null, null, null, 0);
        }

        public ScopeState withActiveJob(String jobId, Instant startedAt) {
            Objects.requireNonNull(jobId, "jobId");
            Objects.requireNonNull(startedAt, "startedAt");
            return new ScopeState(
                    firstEventAt, lastEventAt, lastEventId, triggerDueAt, maxDueAt, dirty,
                    jobId, startedAt, deferReason, lastTriggeredAt, hourBucket, hourTriggerCount);
        }
    }

    public record MatchResult(ScopeState state, MatchOutcome outcome) {
        public MatchResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(outcome, "outcome");
        }
    }

    public record DispatchResult(ScopeState state, DispatchOutcome outcome, Instant nextEligibleAt) {
        public DispatchResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(outcome, "outcome");
        }
    }

    public record CoalesceResult(ScopeState state, CoalesceOutcome outcome, String coalescedJobId) {
        public CoalesceResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(outcome, "outcome");
        }
    }

    public record TerminationResult(ScopeState state, TerminationOutcome outcome) {
        public TerminationResult {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(outcome, "outcome");
        }
    }

    private EventTriggerScopeStateMachine() { }

    /**
     * Processes a validated {@code MATCH} + {@code SUCCEEDED} change event with all kill-switches open.
     */
    public static MatchResult onMatchEvent(ScopeState state, String eventId, Instant now) {
        return onMatchEvent(state, eventId, now, KillSwitchState.ALL_OPEN);
    }

    /**
     * Processes a validated {@code MATCH} + {@code SUCCEEDED} change event under the given kill-switch state.
     */
    public static MatchResult onMatchEvent(
            ScopeState state,
            String eventId,
            Instant now,
            KillSwitchState killSwitch) {
        return onMatchEvent(state, eventId, now, killSwitch, EventTriggerTiming.DEFAULTS);
    }

    /**
     * Processes a validated {@code MATCH} + {@code SUCCEEDED} change event under the given kill-switch state and timing: the quiet
     * debounce and the maximum wait are those of {@code timing} (the shipped values are {@link EventTriggerTiming#DEFAULTS}).
     */
    public static MatchResult onMatchEvent(
            ScopeState state,
            String eventId,
            Instant now,
            KillSwitchState killSwitch,
            EventTriggerTiming timing) {
        Objects.requireNonNull(timing, "timing");
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(eventId, "eventId");
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(killSwitch, "killSwitch");

        if (!killSwitch.isOpen()) {
            return new MatchResult(state, MatchOutcome.NOT_TRIGGERED_KILL_SWITCH);
        }

        if (state.activeJobId() != null) {
            if (state.activeJobStartedAt() != null && !now.isAfter(state.activeJobStartedAt())) {
                return new MatchResult(state, MatchOutcome.COALESCED);
            }
            Instant firstAt = (state.dirty() && state.firstEventAt() != null) ? state.firstEventAt() : now;
            Instant maxDue = (state.dirty() && state.maxDueAt() != null)
                    ? state.maxDueAt()
                    : firstAt.plus(timing.maxDebounceWait());
            Instant dueAt = minInstant(now.plus(timing.quietDebounce()), maxDue);
            ScopeState updated = new ScopeState(
                    firstAt,
                    now,
                    eventId,
                    dueAt,
                    maxDue,
                    true,
                    state.activeJobId(),
                    state.activeJobStartedAt(),
                    state.deferReason(),
                    state.lastTriggeredAt(),
                    state.hourBucket(),
                    state.hourTriggerCount());
            return new MatchResult(updated, MatchOutcome.DEBOUNCING);
        }

        Instant firstAt = (state.dirty() && state.firstEventAt() != null) ? state.firstEventAt() : now;
        Instant maxDue = (state.dirty() && state.maxDueAt() != null)
                ? state.maxDueAt()
                : firstAt.plus(timing.maxDebounceWait());
        Instant dueAt = minInstant(now.plus(timing.quietDebounce()), maxDue);

        ScopeState updated = new ScopeState(
                firstAt,
                now,
                eventId,
                dueAt,
                maxDue,
                true,
                null,
                null,
                state.deferReason(),
                state.lastTriggeredAt(),
                state.hourBucket(),
                state.hourTriggerCount());
        return new MatchResult(updated, MatchOutcome.DEBOUNCING);
    }

    /**
     * Evaluates whether a scope is eligible to dispatch a triggered collection at {@code now}.
     */
    public static DispatchResult evaluateDispatch(
            ScopeState state,
            Instant now,
            int fleetHourlyCount,
            boolean killSwitchOpen,
            boolean backupActive,
            boolean sourceBusy,
            boolean hasBaselineSnapshot) {
        return evaluateDispatch(
                state, now, fleetHourlyCount, killSwitchOpen, backupActive, sourceBusy, hasBaselineSnapshot, null);
    }

    /**
     * Evaluates whether a scope is eligible to dispatch a triggered collection at {@code now},
     * optionally binding {@code nextJobId} on {@link DispatchOutcome#DISPATCH_NOW}.
     */
    public static DispatchResult evaluateDispatch(
            ScopeState state,
            Instant now,
            int fleetHourlyCount,
            boolean killSwitchOpen,
            boolean backupActive,
            boolean sourceBusy,
            boolean hasBaselineSnapshot,
            String nextJobId) {
        return evaluateDispatch(state, now, fleetHourlyCount, killSwitchOpen, backupActive, sourceBusy, hasBaselineSnapshot,
                nextJobId, EventTriggerTiming.DEFAULTS);
    }

    /**
     * Evaluates whether a scope is eligible to dispatch a triggered collection at {@code now} under {@code timing}: the backup
     * blackout, the pre-window guard, the per-unit cooldown and both hourly caps are those of {@code timing} (the shipped values
     * are {@link EventTriggerTiming#DEFAULTS}). No clock is read: {@code now} is the only time.
     */
    public static DispatchResult evaluateDispatch(
            ScopeState state,
            Instant now,
            int fleetHourlyCount,
            boolean killSwitchOpen,
            boolean backupActive,
            boolean sourceBusy,
            boolean hasBaselineSnapshot,
            String nextJobId,
            EventTriggerTiming timing) {
        Objects.requireNonNull(timing, "timing");
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(now, "now");
        if (fleetHourlyCount < 0) {
            throw new IllegalArgumentException("fleetHourlyCount must be >= 0");
        }

        // 1. Not dirty or debounce not yet matured (idle scopes always WAIT, whatever the other inputs say)
        if (!state.dirty() || state.triggerDueAt() == null || now.isBefore(state.triggerDueAt())) {
            return new DispatchResult(
                    withDeferReason(state, null), DispatchOutcome.WAIT, state.dirty() ? state.triggerDueAt() : null);
        }

        // 2. Kill-switch (dirty scope is kept; nothing dispatches)
        if (!killSwitchOpen) {
            return new DispatchResult(withDeferReason(state, null), DispatchOutcome.NOT_TRIGGERED_KILL_SWITCH, null);
        }

        // 3. Backup blackout & pre-window guard band (keeps dirty)
        EventTriggerWindowGuard.GuardResult guardDecision =
                new EventTriggerWindowGuard(java.time.Clock.fixed(now, java.time.ZoneOffset.UTC))
                        .evaluate(now, backupActive, false, true, timing);
        if (guardDecision.decision() == EventTriggerWindowGuard.GuardDecision.DEFERRED_BACKUP_WINDOW) {
            ScopeState deferred = withDeferReason(state, DeferReason.DEFERRED_BACKUP_WINDOW);
            return new DispatchResult(deferred, DispatchOutcome.DEFERRED_BACKUP_WINDOW, guardDecision.earliestReleaseAt());
        }
        if (guardDecision.decision() == EventTriggerWindowGuard.GuardDecision.DEFERRED_WINDOW_GUARD) {
            ScopeState deferred = withDeferReason(state, DeferReason.DEFERRED_WINDOW_GUARD);
            return new DispatchResult(deferred, DispatchOutcome.DEFERRED_WINDOW_GUARD, guardDecision.earliestReleaseAt());
        }

        // 4. Per-unit cooldown (10 minutes shipped)
        if (state.lastTriggeredAt() != null) {
            Instant cooldownEnd = state.lastTriggeredAt().plus(timing.unitCooldown());
            if (now.isBefore(cooldownEnd)) {
                return new DispatchResult(withDeferReason(state, null), DispatchOutcome.COOLDOWN_WAIT, cooldownEnd);
            }
        }

        // 5. Per-unit hourly cap (6 per UTC hour shipped, with automatic UTC-hour rollover)
        Instant currentHourBucket = now.truncatedTo(ChronoUnit.HOURS);
        Instant nextHourStart = currentHourBucket.plus(1, ChronoUnit.HOURS);
        int effectiveUnitCount = currentHourBucket.equals(state.hourBucket()) ? state.hourTriggerCount() : 0;
        if (effectiveUnitCount >= timing.unitHourlyCap()) {
            return new DispatchResult(withDeferReason(state, null), DispatchOutcome.CAPPED, nextHourStart);
        }

        // 6. Fleet-wide hourly cap (30 per UTC hour shipped)
        if (fleetHourlyCount >= timing.fleetHourlyCap()) {
            return new DispatchResult(withDeferReason(state, null), DispatchOutcome.CAPPED, nextHourStart);
        }

        // 7. Source busy (keeps dirty)
        if (sourceBusy || state.activeJobId() != null) {
            ScopeState deferred = withDeferReason(state, DeferReason.DEFERRED_SOURCE_BUSY);
            return new DispatchResult(deferred, DispatchOutcome.DEFERRED_SOURCE_BUSY, null);
        }

        // 8. No baseline snapshot, checked at dispatch time only (after the source is idle, so a baseline run
        //    that is still executing never causes the pending event to be dropped). Clears dirty; the next
        //    scheduled all-Domains run creates the baseline.
        if (!hasBaselineSnapshot) {
            ScopeState cleared = new ScopeState(
                    null, state.lastEventAt(), state.lastEventId(), null, null, false,
                    state.activeJobId(), state.activeJobStartedAt(), null,
                    state.lastTriggeredAt(), state.hourBucket(), state.hourTriggerCount());
            return new DispatchResult(cleared, DispatchOutcome.NOT_TRIGGERED_NO_BASELINE_SNAPSHOT, null);
        }

        // 9. Dispatch now (the job id must be bound so coalescing and busy detection see the active job)
        if (nextJobId == null) {
            throw new IllegalArgumentException("nextJobId is required when the outcome is DISPATCH_NOW");
        }
        ScopeState dispatched = new ScopeState(
                null,
                state.lastEventAt(),
                state.lastEventId(),
                null,
                null,
                false,
                nextJobId,
                now,
                null,
                now,
                currentHourBucket,
                effectiveUnitCount + 1);
        return new DispatchResult(dispatched, DispatchOutcome.DISPATCH_NOW, now);
    }

    /**
     * Records that a scheduled or manual job covering this scope started at {@code startedAt}.
     * If the scope is {@code dirty} and {@code startedAt >= lastEventAt}, clears {@code dirty}
     * and returns {@link CoalesceOutcome#COALESCED}.
     */
    public static CoalesceResult onScheduledOrManualRunStarted(
            ScopeState state,
            String jobId,
            Instant startedAt) {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(jobId, "jobId");
        Objects.requireNonNull(startedAt, "startedAt");

        if (!state.dirty()) {
            ScopeState updated = state.withActiveJob(jobId, startedAt);
            return new CoalesceResult(updated, CoalesceOutcome.NO_PENDING_EVENT, null);
        }

        if (state.lastEventAt() != null && !startedAt.isBefore(state.lastEventAt())) {
            ScopeState coalesced = new ScopeState(
                    null,
                    state.lastEventAt(),
                    state.lastEventId(),
                    null,
                    null,
                    false,
                    jobId,
                    startedAt,
                    null,
                    state.lastTriggeredAt(),
                    state.hourBucket(),
                    state.hourTriggerCount());
            return new CoalesceResult(coalesced, CoalesceOutcome.COALESCED, jobId);
        }

        ScopeState stillDirty = state.withActiveJob(jobId, startedAt);
        return new CoalesceResult(stillDirty, CoalesceOutcome.NOT_COALESCED, null);
    }

    /**
     * Records termination of the active job on this scope.
     *
     * <p><strong>Hard no-retry invariant ({@code retry_rule = none}):</strong> clears {@code activeJobId}
     * and {@code activeJobStartedAt}. On {@link TerminalJobState#FAILED}, {@link TerminalJobState#REJECTED},
     * {@link TerminalJobState#CANCELLED}, or {@link TerminalJobState#OUTCOME_UNKNOWN}, this method NEVER
     * sets {@code dirty = true} or schedules a retry on its own. A follow-up dispatch occurs ONLY if
     * {@code dirty} is already {@code true} from a genuinely newer {@code MATCH} event received strictly
     * after {@code activeJobStartedAt}.
     */
    public static TerminationResult onActiveJobTerminated(
            ScopeState state,
            TerminalJobState terminalState) {
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(terminalState, "terminalState");

        ScopeState updated = new ScopeState(
                state.firstEventAt(),
                state.lastEventAt(),
                state.lastEventId(),
                state.triggerDueAt(),
                state.maxDueAt(),
                state.dirty(),
                null,
                null,
                null,
                state.lastTriggeredAt(),
                state.hourBucket(),
                state.hourTriggerCount());

        TerminationOutcome outcome = updated.dirty()
                ? TerminationOutcome.FOLLOW_UP_PENDING
                : TerminationOutcome.IDLE_NO_RETRY;
        return new TerminationResult(updated, outcome);
    }

    private static ScopeState withDeferReason(ScopeState state, DeferReason reason) {
        return new ScopeState(
                state.firstEventAt(),
                state.lastEventAt(),
                state.lastEventId(),
                state.triggerDueAt(),
                state.maxDueAt(),
                state.dirty(),
                state.activeJobId(),
                state.activeJobStartedAt(),
                reason,
                state.lastTriggeredAt(),
                state.hourBucket(),
                state.hourTriggerCount());
    }

    private static Instant minInstant(Instant a, Instant b) {
        return a.isBefore(b) ? a : b;
    }
}
