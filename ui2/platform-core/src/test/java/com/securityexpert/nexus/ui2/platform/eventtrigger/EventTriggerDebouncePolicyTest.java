package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerDebouncePolicy.CoalesceOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerDebouncePolicy.DispatchDecision;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerDebouncePolicy.EventOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerDebouncePolicy.ScopeState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerDebouncePolicy.TerminalJobState;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EventTriggerDebouncePolicyTest {

    private static final Instant T0 = Instant.parse("2026-11-26T10:00:00Z");

    private final EventTriggerDebouncePolicy policy =
            new EventTriggerDebouncePolicy(Clock.fixed(T0, ZoneOffset.UTC));

    @Test
    void quietPeriodExtendsBy90SecondsOnEachMatchEvent() {
        var r1 = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0);
        assertEquals(EventOutcome.DEBOUNCING, r1.outcome());
        assertTrue(r1.state().dirty());
        assertEquals(T0, r1.state().firstEventAt());
        assertEquals(T0.plusSeconds(90), r1.state().triggerDueAt());
        assertEquals(T0.plus(Duration.ofMinutes(10)), r1.state().maxDueAt());

        // Still debouncing at +89s
        var eval89 = policy.evaluateDispatch(r1.state(), T0.plusSeconds(89), List.of(), List.of());
        assertEquals(DispatchDecision.DEBOUNCING, eval89.decision());
        assertEquals(T0.plusSeconds(90), eval89.earliestEligibleAt());

        // Second event at +60s extends trigger_due_at to +150s while preserving first_event_at and max_due_at
        var r2 = policy.onMatchEvent(r1.state(), "evt-2", T0.plusSeconds(60));
        assertEquals(T0, r2.state().firstEventAt());
        assertEquals(T0.plusSeconds(60), r2.state().lastEventAt());
        assertEquals("evt-2", r2.state().lastEventId());
        assertEquals(T0.plusSeconds(150), r2.state().triggerDueAt());
        assertEquals(T0.plus(Duration.ofMinutes(10)), r2.state().maxDueAt());

        // Eligible at exact +150s
        var eval150 = policy.evaluateDispatch(r2.state(), T0.plusSeconds(150), List.of(), List.of());
        assertEquals(DispatchDecision.TRIGGER, eval150.decision());
    }

    @Test
    void continuousEditsFlushAtTenMinuteMaxWaitCap() {
        ScopeState state = ScopeState.empty();
        // Send an event every 60s for 10 minutes
        for (int minute = 0; minute <= 9; minute++) {
            state = policy.onMatchEvent(state, "evt-" + minute, T0.plus(Duration.ofMinutes(minute))).state();
        }
        // At minute 9, now + 90s = 10m30s, which must be capped at first_event_at + 10m
        assertEquals(T0.plus(Duration.ofMinutes(10)), state.maxDueAt());
        assertEquals(T0.plus(Duration.ofMinutes(10)), state.triggerDueAt());

        var evalBeforeCap = policy.evaluateDispatch(
                state, T0.plus(Duration.ofMinutes(10)).minusSeconds(1), List.of(), List.of());
        assertEquals(DispatchDecision.DEBOUNCING, evalBeforeCap.decision());

        var evalAtCap = policy.evaluateDispatch(
                state, T0.plus(Duration.ofMinutes(10)), List.of(), List.of());
        assertEquals(DispatchDecision.TRIGGER, evalAtCap.decision());
    }

    @Test
    void perUnitTenMinuteCooldownBlocksEarlySecondTrigger() {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        Instant firstStart = T0.plusSeconds(90);
        state = policy.onTriggeredJobStarted(state, "job-1", firstStart);
        state = policy.onActiveJobTerminated(state, TerminalJobState.COMPLETED).state();

        // New event arrives 2 minutes after firstStart; quiet period ends at firstStart + 3m30s
        Instant evt2Time = firstStart.plus(Duration.ofMinutes(2));
        state = policy.onMatchEvent(state, "evt-2", evt2Time).state();

        Instant afterQuiet = evt2Time.plusSeconds(90);
        var evalCooldown = policy.evaluateDispatch(state, afterQuiet, List.of(firstStart), List.of(firstStart));
        assertEquals(DispatchDecision.COOLDOWN_ACTIVE, evalCooldown.decision());
        assertEquals(firstStart.plus(Duration.ofMinutes(10)), evalCooldown.earliestEligibleAt());

        // 1 second before cooldown expires -> still blocked
        var evalJustBefore = policy.evaluateDispatch(
                state, firstStart.plus(Duration.ofMinutes(10)).minusSeconds(1),
                List.of(firstStart), List.of(firstStart));
        assertEquals(DispatchDecision.COOLDOWN_ACTIVE, evalJustBefore.decision());

        // At exact 10-minute cooldown boundary -> allowed
        var evalAtCooldown = policy.evaluateDispatch(
                state, firstStart.plus(Duration.ofMinutes(10)),
                List.of(firstStart), List.of(firstStart));
        assertEquals(DispatchDecision.TRIGGER, evalAtCooldown.decision());
    }

    @Test
    void slidingWindowUnitHourlyRateCapEnforcesBoundaryAtFiveAndSix() {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        Instant now = T0.plusSeconds(90);

        List<Instant> fiveTriggers = recentTriggers(now, 5);
        var eval5 = policy.evaluateDispatch(state, now, fiveTriggers, fiveTriggers);
        assertEquals(DispatchDecision.TRIGGER, eval5.decision());
        assertEquals(5, eval5.unitTriggersLastHour());

        List<Instant> sixTriggers = recentTriggers(now, 6);
        var eval6 = policy.evaluateDispatch(state, now, sixTriggers, sixTriggers);
        assertEquals(DispatchDecision.CAPPED_UNIT_HOURLY, eval6.decision());
        assertEquals(6, eval6.unitTriggersLastHour());

        // Once the oldest of the 6 triggers is exactly 1 hour old, it ages out of the sliding window
        List<Instant> fiveInWindowOneAgedOut = new ArrayList<>(fiveTriggers);
        fiveInWindowOneAgedOut.add(now.minus(Duration.ofHours(1)));
        var evalAgedOut = policy.evaluateDispatch(state, now, fiveInWindowOneAgedOut, fiveInWindowOneAgedOut);
        assertEquals(DispatchDecision.TRIGGER, evalAgedOut.decision());
        assertEquals(5, evalAgedOut.unitTriggersLastHour());
    }

    @Test
    void slidingWindowFleetHourlyRateCapEnforcesBoundaryAtTwentyNineAndThirty() {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        Instant now = T0.plusSeconds(90);

        List<Instant> unitTriggers = recentTriggers(now, 2);
        List<Instant> twentyNineFleet = recentTriggers(now, 29);
        var eval29 = policy.evaluateDispatch(state, now, unitTriggers, twentyNineFleet);
        assertEquals(DispatchDecision.TRIGGER, eval29.decision());
        assertEquals(29, eval29.fleetTriggersLastHour());

        List<Instant> thirtyFleet = recentTriggers(now, 30);
        var eval30 = policy.evaluateDispatch(state, now, unitTriggers, thirtyFleet);
        assertEquals(DispatchDecision.CAPPED_FLEET_HOURLY, eval30.decision());
        assertEquals(30, eval30.fleetTriggersLastHour());
    }

    @Test
    void activeJobDirtyCoalescingIgnoresAtOrBeforeStartAndSetsDirtyStrictlyAfter() {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        Instant jobStart = T0.plusSeconds(90);
        state = policy.onTriggeredJobStarted(state, "job-1", jobStart);
        assertFalse(state.dirty());

        // Event strictly before active_job_started_at -> ignored, dirty stays false
        var before = policy.onMatchEvent(state, "evt-late-before", jobStart.minusSeconds(5));
        assertEquals(EventOutcome.IGNORED_BEFORE_ACTIVE_JOB, before.outcome());
        assertFalse(before.state().dirty());

        // Event at exact active_job_started_at -> ignored, dirty stays false
        var atStart = policy.onMatchEvent(before.state(), "evt-at-start", jobStart);
        assertEquals(EventOutcome.IGNORED_BEFORE_ACTIVE_JOB, atStart.outcome());
        assertFalse(atStart.state().dirty());

        // Event strictly after active_job_started_at -> dirty = true (max backlog = 1)
        var after1 = policy.onMatchEvent(atStart.state(), "evt-after-1", jobStart.plusSeconds(1));
        assertEquals(EventOutcome.COALESCED_DIRTY, after1.outcome());
        assertTrue(after1.state().dirty());
        assertEquals("job-1", after1.state().activeJobId());

        // Additional events while active coalesce into the single dirty flag
        var after2 = policy.onMatchEvent(after1.state(), "evt-after-2", jobStart.plusSeconds(30));
        assertEquals(EventOutcome.COALESCED_DIRTY, after2.outcome());
        assertTrue(after2.state().dirty());
        assertEquals(jobStart.plusSeconds(1), after2.state().firstEventAt());
        assertEquals("evt-after-2", after2.state().lastEventId());

        // Cannot dispatch while active job is still running
        var evalRunning = policy.evaluateDispatch(
                after2.state(), jobStart.plus(Duration.ofMinutes(15)), List.of(), List.of());
        assertEquals(DispatchDecision.ACTIVE_JOB_RUNNING, evalRunning.decision());
    }

    @Test
    void scheduledOrManualCoveringJobCoalescesPendingDirtyScope() {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        assertTrue(state.dirty());

        // Covering job started before last_event_at does NOT coalesce
        var tooEarly = policy.onCoveringJobStarted(state, "sched-early", T0.minusSeconds(1));
        assertEquals(CoalesceOutcome.NOT_COVERED_NEWER_EVENT, tooEarly.outcome());
        assertTrue(tooEarly.state().dirty());
        assertNull(tooEarly.coalescedJobId());

        // Covering job started at exact last_event_at coalesces and clears dirty
        var atEvent = policy.onCoveringJobStarted(state, "sched-at", T0);
        assertEquals(CoalesceOutcome.COALESCED, atEvent.outcome());
        assertFalse(atEvent.state().dirty());
        assertEquals("sched-at", atEvent.coalescedJobId());

        // Covering job started after last_event_at coalesces and clears dirty
        var afterEvent = policy.onCoveringJobStarted(state, "sched-after", T0.plusSeconds(20));
        assertEquals(CoalesceOutcome.COALESCED, afterEvent.outcome());
        assertFalse(afterEvent.state().dirty());
        assertEquals("sched-after", afterEvent.coalescedJobId());
    }

    @ParameterizedTest
    @EnumSource(
            value = TerminalJobState.class,
            names = {"FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN"})
    void hardNoRetryInvariantNeverRetriesOnFailureWithoutNewerMatchEvent(TerminalJobState failureState) {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        Instant jobStart = T0.plusSeconds(90);
        state = policy.onTriggeredJobStarted(state, "job-fail", jobStart);

        var terminated = policy.onActiveJobTerminated(state, failureState);
        assertFalse(terminated.retryRequested());
        assertFalse(terminated.followUpPending());
        assertEquals(EventTriggerDebouncePolicy.RETRY_RULE, terminated.retryRule());
        assertFalse(terminated.state().dirty());
        assertNull(terminated.state().activeJobId());

        // Even well after cooldown, dispatch MUST return NOT_DIRTY (no retry)
        var eval = policy.evaluateDispatch(
                terminated.state(), jobStart.plus(Duration.ofMinutes(30)), List.of(), List.of());
        assertEquals(DispatchDecision.NOT_DIRTY, eval.decision());
    }

    @ParameterizedTest
    @EnumSource(
            value = TerminalJobState.class,
            names = {"FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN"})
    void failureAllowsFollowUpOnlyWhenGenuinelyNewerMatchArrivedAfterActiveJobStart(
            TerminalJobState failureState) {
        ScopeState state = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0).state();
        Instant jobStart = T0.plusSeconds(90);
        state = policy.onTriggeredJobStarted(state, "job-fail", jobStart);

        // Genuinely newer MATCH event arrives strictly after active_job_started_at
        Instant newerEventAt = jobStart.plusSeconds(10);
        state = policy.onMatchEvent(state, "evt-newer", newerEventAt).state();
        assertTrue(state.dirty());

        var terminated = policy.onActiveJobTerminated(state, failureState);
        assertFalse(terminated.retryRequested());
        assertTrue(terminated.followUpPending());
        assertEquals(EventTriggerDebouncePolicy.RETRY_RULE, terminated.retryRule());
        assertTrue(terminated.state().dirty());
        assertNull(terminated.state().activeJobId());

        // Follow-up still respects 10-minute cooldown before triggering
        var evalDuringCooldown = policy.evaluateDispatch(
                terminated.state(), jobStart.plus(Duration.ofMinutes(5)), List.of(jobStart), List.of(jobStart));
        assertEquals(DispatchDecision.COOLDOWN_ACTIVE, evalDuringCooldown.decision());

        var evalAfterCooldown = policy.evaluateDispatch(
                terminated.state(), jobStart.plus(Duration.ofMinutes(10)), List.of(jobStart), List.of(jobStart));
        assertEquals(DispatchDecision.TRIGGER, evalAfterCooldown.decision());
    }

    private static List<Instant> recentTriggers(Instant now, int count) {
        List<Instant> list = new ArrayList<>(count);
        for (int i = 1; i <= count; i++) {
            list.add(now.minusSeconds(i * 60L));
        }
        return list;
    }

    @Test
    void activeJobWithoutStartInstantIsRejected() {
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> new ScopeState(null, null, null, null, null, false, "job-1", null, null));
    }

    @Test
    void outOfOrderOlderEventNeverRegressesLastEventAtOrQuietPeriod() {
        var newer = policy.onMatchEvent(ScopeState.empty(), "evt-new", T0.plusSeconds(60)).state();
        var after = policy.onMatchEvent(newer, "evt-old", T0.plusSeconds(10)).state();
        assertEquals(T0.plusSeconds(60), after.lastEventAt());
        assertEquals("evt-new", after.lastEventId());
        assertEquals(newer.triggerDueAt(), after.triggerDueAt());
        var cover = policy.onCoveringJobStarted(after, "job-1", T0.plusSeconds(30));
        assertEquals(CoalesceOutcome.NOT_COVERED_NEWER_EVENT, cover.outcome());
        assertTrue(cover.state().dirty());
    }

    @Test
    void triggeredJobStartKeepsNewerEventPending() {
        var s = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0.plusSeconds(60)).state();
        var started = policy.onTriggeredJobStarted(s, "job-1", T0.plusSeconds(30));
        assertTrue(started.dirty());
        var covered = policy.onTriggeredJobStarted(s, "job-2", T0.plusSeconds(60));
        assertFalse(covered.dirty());
    }

    @Test
    void nullAndFutureTimestampsCountTowardRateCap() {
        var s = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0.minus(Duration.ofHours(1))).state();
        List<Instant> unit = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            unit.add(T0.minusSeconds(600L + i));
        }
        unit.add(null);
        unit.add(T0.plusSeconds(5));
        var eval = policy.evaluateDispatch(s, T0, unit, List.of());
        assertEquals(DispatchDecision.CAPPED_UNIT_HOURLY, eval.decision());
        assertEquals(6, eval.unitTriggersLastHour());
    }

    @Test
    void capReleaseInstantIsWhenCountDropsBelowCap() {
        var s = policy.onMatchEvent(ScopeState.empty(), "evt-1", T0.minus(Duration.ofHours(2))).state();
        List<Instant> unit = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            unit.add(T0.minusSeconds(3000L - i * 100L)); // ascending oldest: T0-3000s
        }
        var eval = policy.evaluateDispatch(s, T0, unit, List.of());
        assertEquals(DispatchDecision.CAPPED_UNIT_HOURLY, eval.decision());
        // 8 active, cap 6: third-oldest must expire (index 2 ascending).
        assertEquals(T0.minusSeconds(3000L - 200L).plus(Duration.ofHours(1)), eval.earliestEligibleAt());
    }
}
