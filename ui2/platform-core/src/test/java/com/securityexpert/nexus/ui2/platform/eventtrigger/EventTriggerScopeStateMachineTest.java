package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.CoalesceOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.CoalesceResult;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.DeferReason;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.DispatchOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.DispatchResult;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.MatchOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.MatchResult;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.ScopeState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.TerminalJobState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.TerminationOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.TerminationResult;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZonedDateTime;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EventTriggerScopeStateMachineTest {

    private static final Instant BASE = ZonedDateTime.of(
            LocalDate.of(2026, 11, 26), LocalTime.of(13, 0, 0), JobWindowPolicy.ZONE_ID).toInstant();

    @Test
    void quietDebounceWaitsNinetySecondsAndExtendsOnAdditionalEvents() {
        ScopeState state = ScopeState.idle();
        MatchResult m1 = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-1", BASE);
        assertEquals(MatchOutcome.DEBOUNCING, m1.outcome());
        assertTrue(m1.state().dirty());
        assertEquals(BASE.plusSeconds(90), m1.state().triggerDueAt());
        assertEquals(BASE.plus(Duration.ofMinutes(10)), m1.state().maxDueAt());

        DispatchResult beforeDue = EventTriggerScopeStateMachine.evaluateDispatch(
                m1.state(), BASE.plusSeconds(89), 0, true, false, false, true);
        assertEquals(DispatchOutcome.WAIT, beforeDue.outcome());

        // Second event at +60s extends triggerDueAt to +150s while preserving firstEventAt and maxDueAt.
        MatchResult m2 = EventTriggerScopeStateMachine.onMatchEvent(m1.state(), "evt-2", BASE.plusSeconds(60));
        assertEquals(BASE, m2.state().firstEventAt());
        assertEquals("evt-2", m2.state().lastEventId());
        assertEquals(BASE.plusSeconds(150), m2.state().triggerDueAt());

        DispatchResult atOldDue = EventTriggerScopeStateMachine.evaluateDispatch(
                m2.state(), BASE.plusSeconds(90), 0, true, false, false, true);
        assertEquals(DispatchOutcome.WAIT, atOldDue.outcome());

        DispatchResult atNewDue = EventTriggerScopeStateMachine.evaluateDispatch(
                m2.state(), BASE.plusSeconds(150), 0, true, false, false, true, "job-1");
        assertEquals(DispatchOutcome.DISPATCH_NOW, atNewDue.outcome());
        assertFalse(atNewDue.state().dirty());
        assertEquals(BASE.plusSeconds(150), atNewDue.state().lastTriggeredAt());
        assertEquals(BASE.plusSeconds(150), atNewDue.state().activeJobStartedAt());
        assertEquals(1, atNewDue.state().hourTriggerCount());
    }

    @Test
    void continuousEditsFlushAtTenMinuteMaxDebounceCap() {
        ScopeState state = ScopeState.idle();
        for (int minute = 0; minute <= 9; minute++) {
            Instant t = BASE.plus(Duration.ofMinutes(minute));
            state = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-" + minute, t).state();
        }
        // Last event at +9m would push +90s to +10m30s, but maxDueAt clamps it to +10m00s.
        assertEquals(BASE, state.firstEventAt());
        assertEquals(BASE.plus(Duration.ofMinutes(10)), state.maxDueAt());
        assertEquals(BASE.plus(Duration.ofMinutes(10)), state.triggerDueAt());

        DispatchResult atNineFiftyNine = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plus(Duration.ofMinutes(10)).minusSeconds(1), 0, true, false, false, true);
        assertEquals(DispatchOutcome.WAIT, atNineFiftyNine.outcome());

        DispatchResult atTenMinutes = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plus(Duration.ofMinutes(10)), 0, true, false, false, true, "job-cap");
        assertEquals(DispatchOutcome.DISPATCH_NOW, atTenMinutes.outcome());
    }

    @Test
    void perUnitCooldownEnforcesTenMinutesBetweenDispatches() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        Instant firstDispatchAt = BASE.plusSeconds(90);
        state = EventTriggerScopeStateMachine.evaluateDispatch(
                state, firstDispatchAt, 0, true, false, false, true, "job-1").state();
        state = EventTriggerScopeStateMachine.onActiveJobTerminated(state, TerminalJobState.SUCCEEDED).state();

        // Next event arrives at +2m after first dispatch, matures at +3m30s — still inside 10m cooldown.
        state = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-2", firstDispatchAt.plus(Duration.ofMinutes(2))).state();
        DispatchResult duringCooldown = EventTriggerScopeStateMachine.evaluateDispatch(
                state, firstDispatchAt.plus(Duration.ofMinutes(9)).plusSeconds(59), 1, true, false, false, true);
        assertEquals(DispatchOutcome.COOLDOWN_WAIT, duringCooldown.outcome());
        assertEquals(firstDispatchAt.plus(Duration.ofMinutes(10)), duringCooldown.nextEligibleAt());
        assertTrue(duringCooldown.state().dirty());

        DispatchResult afterCooldown = EventTriggerScopeStateMachine.evaluateDispatch(
                state, firstDispatchAt.plus(Duration.ofMinutes(10)), 1, true, false, false, true, "job-2");
        assertEquals(DispatchOutcome.DISPATCH_NOW, afterCooldown.outcome());
        assertEquals(2, afterCooldown.state().hourTriggerCount());
    }

    @Test
    void perUnitAndFleetHourlyCapsAndUtcHourRolloverReset() {
        // UTC 10:00:00 (13:00:00 Europe/Istanbul)
        ScopeState state = ScopeState.idle();
        Instant t = BASE;
        for (int i = 0; i < EventTriggerScopeStateMachine.MAX_TRIGGERS_PER_UNIT_PER_HOUR; i++) {
            // Note: 6 dispatches spaced 10m apart span 50m (10:01:30 .. 10:51:30 UTC), all in the same UTC hour.
            // Use 13:00 Istanbul (10:00 UTC) so none hit a pre-window guard band (11:45 / 17:45 Istanbul).
            Instant eventTime = t;
            Instant dispatchTime = eventTime.plusSeconds(90);
            state = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-" + i, eventTime).state();
            DispatchResult res = EventTriggerScopeStateMachine.evaluateDispatch(
                    state, dispatchTime, i, true, false, false, true, "job-" + i);
            assertEquals(DispatchOutcome.DISPATCH_NOW, res.outcome(), "dispatch " + i + " should succeed");
            state = EventTriggerScopeStateMachine.onActiveJobTerminated(res.state(), TerminalJobState.SUCCEEDED).state();
            t = dispatchTime.plus(Duration.ofMinutes(10)).minusSeconds(90);
        }
        assertEquals(6, state.hourTriggerCount());

        // Simulate a 7th attempt in the same UTC hour (after cooldown artificially satisfied via state construction).
        ScopeState cappedState = new ScopeState(
                BASE.plus(Duration.ofMinutes(55)),
                BASE.plus(Duration.ofMinutes(55)),
                "evt-7",
                BASE.plus(Duration.ofMinutes(56)),
                BASE.plus(Duration.ofMinutes(65)),
                true,
                null,
                null,
                null,
                BASE.plus(Duration.ofMinutes(40)),
                state.hourBucket(),
                6);
        DispatchResult unitCapped = EventTriggerScopeStateMachine.evaluateDispatch(
                cappedState, BASE.plus(Duration.ofMinutes(57)), 6, true, false, false, true);
        assertEquals(DispatchOutcome.CAPPED, unitCapped.outcome());

        // Fleet cap (>= 30) caps a fresh unit in the same UTC hour.
        ScopeState freshUnit = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-f", BASE).state();
        DispatchResult fleetCapped = EventTriggerScopeStateMachine.evaluateDispatch(
                freshUnit, BASE.plusSeconds(90), 30, true, false, false, true);
        assertEquals(DispatchOutcome.CAPPED, fleetCapped.outcome());

        // UTC hour rollover resets the per-unit counter to 0 and allows dispatch.
        Instant nextUtcHour = state.hourBucket().plus(Duration.ofHours(1)).plus(Duration.ofMinutes(5));
        DispatchResult afterRollover = EventTriggerScopeStateMachine.evaluateDispatch(
                cappedState, nextUtcHour, 0, true, false, false, true, "job-next-hour");
        assertEquals(DispatchOutcome.DISPATCH_NOW, afterRollover.outcome());
        assertEquals(1, afterRollover.state().hourTriggerCount());
    }

    @Test
    void dirtyCoalescingWhileActiveJobRunsHasMaxBacklogOne() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        Instant startedAt = BASE.plusSeconds(90);
        state = EventTriggerScopeStateMachine.evaluateDispatch(
                state, startedAt, 0, true, false, false, true, "job-active").state();

        // Event at or before activeJobStartedAt is already covered (COALESCED, does not mark dirty).
        MatchResult atStart = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-dup", startedAt);
        assertEquals(MatchOutcome.COALESCED, atStart.outcome());
        assertFalse(atStart.state().dirty());

        // Multiple newer events while job-active runs collapse into a single dirty=true slot (max backlog = 1).
        Instant newer1 = startedAt.plusSeconds(30);
        Instant newer2 = startedAt.plusSeconds(75);
        MatchResult m1 = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-newer-1", newer1);
        assertEquals(MatchOutcome.DEBOUNCING, m1.outcome());
        assertTrue(m1.state().dirty());
        assertEquals(newer1, m1.state().firstEventAt());

        MatchResult m2 = EventTriggerScopeStateMachine.onMatchEvent(m1.state(), "evt-newer-2", newer2);
        assertEquals(MatchOutcome.DEBOUNCING, m2.outcome());
        assertTrue(m2.state().dirty());
        assertEquals(newer1, m2.state().firstEventAt());
        assertEquals(newer2, m2.state().lastEventAt());
        assertEquals("evt-newer-2", m2.state().lastEventId());
        assertEquals(newer1.plus(Duration.ofMinutes(10)), m2.state().maxDueAt());
    }

    @Test
    void scheduledRunCoalescesPendingDirtyEventWhenStartedAtOrAfterLastEvent() {
        ScopeState dirty = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();

        // Scheduled run started BEFORE lastEventAt cannot coalesce it.
        CoalesceResult tooEarly = EventTriggerScopeStateMachine.onScheduledOrManualRunStarted(
                dirty, "sched-early", BASE.minusSeconds(1));
        assertEquals(CoalesceOutcome.NOT_COALESCED, tooEarly.outcome());
        assertTrue(tooEarly.state().dirty());

        // Scheduled run started AT or AFTER lastEventAt clears dirty and returns COALESCED.
        CoalesceResult covered = EventTriggerScopeStateMachine.onScheduledOrManualRunStarted(
                dirty, "sched-1200", BASE);
        assertEquals(CoalesceOutcome.COALESCED, covered.outcome());
        assertEquals("sched-1200", covered.coalescedJobId());
        assertFalse(covered.state().dirty());
        assertEquals("sched-1200", covered.state().activeJobId());
    }

    @ParameterizedTest
    @EnumSource(value = TerminalJobState.class, names = {"FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN"})
    void hardNoRetryInvariantNeverRetriggersOnTerminalFailure(TerminalJobState failureState) {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        Instant startedAt = BASE.plusSeconds(90);
        state = EventTriggerScopeStateMachine.evaluateDispatch(
                state, startedAt, 0, true, false, false, true, "job-fail").state();

        TerminationResult terminated = EventTriggerScopeStateMachine.onActiveJobTerminated(state, failureState);
        assertEquals(TerminationOutcome.IDLE_NO_RETRY, terminated.outcome());
        assertNull(terminated.state().activeJobId());
        assertFalse(terminated.state().dirty());

        // Even well after cooldown, evaluateDispatch MUST NOT re-trigger without a genuinely newer MATCH event.
        DispatchResult later = EventTriggerScopeStateMachine.evaluateDispatch(
                terminated.state(), startedAt.plus(Duration.ofMinutes(30)), 0, true, false, false, true);
        assertEquals(DispatchOutcome.WAIT, later.outcome());
    }

    @Test
    void terminalFailureStillDispatchesFollowUpOnlyWhenGenuinelyNewerEventArrived() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        Instant startedAt = BASE.plusSeconds(90);
        state = EventTriggerScopeStateMachine.evaluateDispatch(
                state, startedAt, 0, true, false, false, true, "job-fail").state();

        // Genuinely newer event arrives strictly after activeJobStartedAt.
        state = EventTriggerScopeStateMachine.onMatchEvent(state, "evt-2", startedAt.plusSeconds(45)).state();

        TerminationResult terminated = EventTriggerScopeStateMachine.onActiveJobTerminated(state, TerminalJobState.FAILED);
        assertEquals(TerminationOutcome.FOLLOW_UP_PENDING, terminated.outcome());
        assertNull(terminated.state().activeJobId());
        assertTrue(terminated.state().dirty());

        DispatchResult followUp = EventTriggerScopeStateMachine.evaluateDispatch(
                terminated.state(), startedAt.plus(Duration.ofMinutes(10)), 1, true, false, false, true, "job-followup");
        assertEquals(DispatchOutcome.DISPATCH_NOW, followUp.outcome());
    }

    @Test
    void deferredSourceBusyKeepsDirtyUntilSourceBecomesIdle() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        DispatchResult busy = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plusSeconds(90), 0, true, false, true, true);
        assertEquals(DispatchOutcome.DEFERRED_SOURCE_BUSY, busy.outcome());
        assertTrue(busy.state().dirty());
        assertEquals(DeferReason.DEFERRED_SOURCE_BUSY, busy.state().deferReason());

        DispatchResult idle = EventTriggerScopeStateMachine.evaluateDispatch(
                busy.state(), BASE.plusSeconds(120), 0, true, false, false, true, "job-after-busy");
        assertEquals(DispatchOutcome.DISPATCH_NOW, idle.outcome());
        assertFalse(idle.state().dirty());
        assertNull(idle.state().deferReason());
    }

    @Test
    void noBaselineSnapshotClearsDirtyAndDoesNotDispatch() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        DispatchResult noBaseline = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plusSeconds(90), 0, true, false, false, false);
        assertEquals(DispatchOutcome.NOT_TRIGGERED_NO_BASELINE_SNAPSHOT, noBaseline.outcome());
        assertFalse(noBaseline.state().dirty());
    }

    @Test
    void killSwitchBlocksBothMatchEventAndDispatchAtEveryLevel() {
        KillSwitchState globalOff = new KillSwitchState(false, true, true);
        KillSwitchState vendorOff = new KillSwitchState(true, false, true);
        KillSwitchState sourceOff = new KillSwitchState(true, true, false);

        for (KillSwitchState ks : new KillSwitchState[] {globalOff, vendorOff, sourceOff}) {
            MatchResult blocked = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-ks", BASE, ks);
            assertEquals(MatchOutcome.NOT_TRIGGERED_KILL_SWITCH, blocked.outcome());
            assertFalse(blocked.state().dirty());
        }

        // Even if a scope was already dirty before the kill-switch was flipped, evaluateDispatch halts immediately.
        ScopeState dirty = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        DispatchResult halted = EventTriggerScopeStateMachine.evaluateDispatch(
                dirty, BASE.plusSeconds(90), 0, false, false, false, true);
        assertEquals(DispatchOutcome.NOT_TRIGGERED_KILL_SWITCH, halted.outcome());
    }

    @Test
    void idleScopeWaitsEvenWithoutBaselineOrWithKillSwitchClosed() {
        assertEquals(DispatchOutcome.WAIT, EventTriggerScopeStateMachine.evaluateDispatch(
                ScopeState.idle(), BASE, 0, true, false, false, false).outcome());
        assertEquals(DispatchOutcome.WAIT, EventTriggerScopeStateMachine.evaluateDispatch(
                ScopeState.idle(), BASE, 0, false, false, false, true).outcome());
    }

    @Test
    void missingBaselineDoesNotDropPendingEventBeforeDebounceOrWhileSourceBusy() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        DispatchResult early = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plusSeconds(10), 0, true, false, false, false);
        assertEquals(DispatchOutcome.WAIT, early.outcome());
        assertTrue(early.state().dirty());

        DispatchResult busy = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plusSeconds(90), 0, true, false, true, false);
        assertEquals(DispatchOutcome.DEFERRED_SOURCE_BUSY, busy.outcome());
        assertTrue(busy.state().dirty());
    }

    @Test
    void dispatchNowRequiresJobIdAndBindsActiveJob() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        Instant due = BASE.plusSeconds(90);
        assertThrows(IllegalArgumentException.class, () -> EventTriggerScopeStateMachine.evaluateDispatch(
                state, due, 0, true, false, false, true));
        ScopeState dispatched = EventTriggerScopeStateMachine.evaluateDispatch(
                state, due, 0, true, false, false, true, "job-1").state();
        assertEquals("job-1", dispatched.activeJobId());
        assertEquals(due, dispatched.activeJobStartedAt());
    }

    @Test
    void staleDeferReasonIsClearedWhenDirtyScopeLeavesDeferredState() {
        ScopeState state = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        ScopeState busy = EventTriggerScopeStateMachine.evaluateDispatch(
                state, BASE.plusSeconds(90), 0, true, false, true, true).state();
        assertEquals(DeferReason.DEFERRED_SOURCE_BUSY, busy.deferReason());

        assertNull(EventTriggerScopeStateMachine.evaluateDispatch(
                busy, BASE.plusSeconds(100), 0, false, false, false, true).state().deferReason());
        assertNull(EventTriggerScopeStateMachine.evaluateDispatch(
                busy, BASE.plusSeconds(100), 99, true, false, false, true).state().deferReason());
        assertNull(EventTriggerScopeStateMachine.onActiveJobTerminated(
                busy.withActiveJob("job-x", BASE), TerminalJobState.FAILED).state().deferReason());
    }
}
