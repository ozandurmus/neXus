package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.DispatchOutcome;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.DispatchResult;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.MatchResult;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.ScopeState;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZonedDateTime;
import org.junit.jupiter.api.Test;

/** The operator timing values (PO rule 2026-12-02 01:00): the shipped values reproduce today's constants and every transition follows a stricter set. */
class EventTriggerTimingTest {

    private static final Instant BASE = at(13, 0);

    private static Instant at(int hour, int minute) {
        return ZonedDateTime.of(LocalDate.of(2026, 11, 26), LocalTime.of(hour, minute), JobWindowPolicy.ZONE_ID).toInstant();
    }

    @Test
    void theShippedValuesAreTodaysConstants() {
        EventTriggerTiming d = EventTriggerTiming.DEFAULTS;
        assertEquals(EventTriggerScopeStateMachine.QUIET_DEBOUNCE, d.quietDebounce());
        assertEquals(EventTriggerScopeStateMachine.MAX_DEBOUNCE_WAIT, d.maxDebounceWait());
        assertEquals(EventTriggerScopeStateMachine.PER_UNIT_COOLDOWN, d.unitCooldown());
        assertEquals(EventTriggerScopeStateMachine.MAX_TRIGGERS_PER_UNIT_PER_HOUR, d.unitHourlyCap());
        assertEquals(EventTriggerScopeStateMachine.MAX_TRIGGERS_FLEET_PER_HOUR, d.fleetHourlyCap());
        assertEquals(EventTriggerWindowGuard.BACKUP_BLACKOUT_START, d.blackoutStart());
        assertEquals(EventTriggerWindowGuard.BACKUP_BLACKOUT_END, d.blackoutEnd());
        assertEquals(EventTriggerWindowGuard.PRE_WINDOW_GUARD_START_MINUTE, d.guardStartMinute());
    }

    @Test
    void theRecordRefusesAValueOutsideItsEnvelopeAndAContradictingPair() {
        EventTriggerTiming d = EventTriggerTiming.DEFAULTS;
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(106, 180, 45, 90, 600, 600, 6, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 179, 45, 90, 600, 600, 6, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 46, 90, 600, 600, 6, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 45, 89, 600, 600, 6, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 45, 90, 599, 600, 6, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 45, 90, 600, 599, 6, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 45, 90, 600, 600, 7, 30));
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 45, 90, 600, 600, 6, 31));
        // The pair that can contradict inside the envelope: the fleet cap below the unit cap. (The maximum wait, 600 or more, cannot fall
        // below the quiet time, 600 or less; the record and the table keep that rule as a backstop should the envelope ever change.)
        assertThrows(IllegalArgumentException.class, () -> new EventTriggerTiming(105, 180, 45, 90, 600, 600, 6, 5));
        assertEquals(d, new EventTriggerTiming(105, 180, 45, 90, 600, 600, 6, 30));
        // A row stored while the window ended at 03:00 is read up to the window end; a later end is kept.
        assertEquals(240, new EventTriggerTiming(105, 180, 45, 90, 600, 600, 6, 30).blackoutEndMinute());
        assertEquals(240, d.blackoutEndMinute());
        assertEquals(300, new EventTriggerTiming(105, 300, 45, 90, 600, 600, 6, 30).blackoutEndMinute());
    }

    @Test
    void theOldSignaturesGiveTodaysResults() {
        MatchResult old = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE);
        MatchResult explicit = EventTriggerScopeStateMachine.onMatchEvent(
                ScopeState.idle(), "evt-1", BASE, KillSwitchState.ALL_OPEN, EventTriggerTiming.DEFAULTS);
        assertEquals(old, explicit);
        assertEquals(BASE.plusSeconds(90), old.state().triggerDueAt());
        assertEquals(BASE.plusSeconds(600), old.state().maxDueAt());
    }

    @Test
    void theDebounceDueTimeAndTheMaximumWaitFollowTheTiming() {
        EventTriggerTiming slow = new EventTriggerTiming(105, 180, 45, 300, 1800, 600, 6, 30);
        MatchResult first = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE, KillSwitchState.ALL_OPEN, slow);
        assertEquals(BASE.plusSeconds(300), first.state().triggerDueAt());
        assertEquals(BASE.plusSeconds(1800), first.state().maxDueAt());

        // A second event 200 s later pushes the due time to +500 s, still under the 30 minute cap that came from the first event.
        MatchResult second = EventTriggerScopeStateMachine.onMatchEvent(
                first.state(), "evt-2", BASE.plusSeconds(200), KillSwitchState.ALL_OPEN, slow);
        assertEquals(BASE, second.state().firstEventAt());
        assertEquals(BASE.plusSeconds(500), second.state().triggerDueAt());

        // A late event never pushes the due time past the maximum wait.
        MatchResult late = EventTriggerScopeStateMachine.onMatchEvent(
                second.state(), "evt-3", BASE.plusSeconds(1700), KillSwitchState.ALL_OPEN, slow);
        assertEquals(BASE.plusSeconds(1800), late.state().triggerDueAt());

        // The dispatch waits until the stored due time, not the shipped 90 s.
        DispatchResult waiting = EventTriggerScopeStateMachine.evaluateDispatch(
                first.state(), BASE.plusSeconds(120), 0, true, false, false, true, "job-1", slow);
        assertEquals(DispatchOutcome.WAIT, waiting.outcome());
        DispatchResult due = EventTriggerScopeStateMachine.evaluateDispatch(
                first.state(), BASE.plusSeconds(300), 0, true, false, false, true, "job-1", slow);
        assertEquals(DispatchOutcome.DISPATCH_NOW, due.outcome());
    }

    @Test
    void theCooldownFollowsTheTiming() {
        EventTriggerTiming cool = new EventTriggerTiming(105, 180, 45, 90, 600, 1800, 6, 30);
        ScopeState dirty = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", BASE).state();
        ScopeState dispatched = EventTriggerScopeStateMachine.evaluateDispatch(
                dirty, BASE.plusSeconds(90), 0, true, false, false, true, "job-1", cool).state();
        ScopeState idleAgain = EventTriggerScopeStateMachine.onActiveJobTerminated(
                dispatched, EventTriggerScopeStateMachine.TerminalJobState.SUCCEEDED).state();
        Instant next = BASE.plusSeconds(100);
        ScopeState dirtyAgain = EventTriggerScopeStateMachine.onMatchEvent(idleAgain, "evt-2", next).state();

        // 20 minutes after the first trigger the shipped cooldown (10 min) has passed, the stored 30 minutes has not.
        Instant probe = BASE.plusSeconds(90 + 20 * 60);
        DispatchResult shipped = EventTriggerScopeStateMachine.evaluateDispatch(
                dirtyAgain, probe, 0, true, false, false, true, "job-2");
        assertEquals(DispatchOutcome.DISPATCH_NOW, shipped.outcome());
        DispatchResult stored = EventTriggerScopeStateMachine.evaluateDispatch(
                dirtyAgain, probe, 0, true, false, false, true, "job-2", cool);
        assertEquals(DispatchOutcome.COOLDOWN_WAIT, stored.outcome());
        assertEquals(BASE.plusSeconds(90 + 30 * 60), stored.nextEligibleAt());
    }

    @Test
    void theUnitAndFleetHourlyCapsFollowTheTiming() {
        EventTriggerTiming capped = new EventTriggerTiming(105, 180, 45, 90, 600, 600, 1, 2);
        Instant hour = at(14, 0);
        ScopeState dirty = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", hour).state();
        Instant due = hour.plusSeconds(90);
        ScopeState dispatched = EventTriggerScopeStateMachine.evaluateDispatch(
                dirty, due, 0, true, false, false, true, "job-1", capped).state();
        assertEquals(1, dispatched.hourTriggerCount());
        ScopeState idle = EventTriggerScopeStateMachine.onActiveJobTerminated(
                dispatched, EventTriggerScopeStateMachine.TerminalJobState.SUCCEEDED).state();
        ScopeState again = EventTriggerScopeStateMachine.onMatchEvent(idle, "evt-2", due.plusSeconds(10)).state();
        Instant later = due.plusSeconds(15 * 60);
        // Shipped caps would allow a second trigger this hour; a unit cap of 1 does not.
        assertEquals(DispatchOutcome.DISPATCH_NOW, EventTriggerScopeStateMachine.evaluateDispatch(
                again, later, 0, true, false, false, true, "job-2").outcome());
        DispatchResult unitCapped = EventTriggerScopeStateMachine.evaluateDispatch(
                again, later, 0, true, false, false, true, "job-2", capped);
        assertEquals(DispatchOutcome.CAPPED, unitCapped.outcome());
        assertEquals(hour.plusSeconds(3600), unitCapped.nextEligibleAt());

        // The fleet cap of 2 is reached at a fleet count of 2 (shipped: 30).
        ScopeState fresh = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-9", hour).state();
        assertEquals(DispatchOutcome.DISPATCH_NOW, EventTriggerScopeStateMachine.evaluateDispatch(
                fresh, due, 2, true, false, false, true, "job-9").outcome());
        assertEquals(DispatchOutcome.CAPPED, EventTriggerScopeStateMachine.evaluateDispatch(
                fresh, due, 2, true, false, false, true, "job-9", capped).outcome());
        assertEquals(DispatchOutcome.DISPATCH_NOW, EventTriggerScopeStateMachine.evaluateDispatch(
                fresh, due, 1, true, false, false, true, "job-9", capped).outcome());
    }

    @Test
    void theBlackoutAndTheGuardFollowTheTimingInTheGuardAndInTheDispatch() {
        EventTriggerTiming wide = new EventTriggerTiming(60, 300, 30, 90, 600, 600, 6, 30);
        EventTriggerWindowGuard guard = new EventTriggerWindowGuard(java.time.Clock.fixed(BASE, java.time.ZoneOffset.UTC));

        // 01:10 is outside the shipped blackout and inside one that starts at 01:00; 04:30 is inside one that ends at 05:00.
        assertFalse(EventTriggerWindowGuard.isInBackupBlackout(at(1, 10)));
        assertTrue(EventTriggerWindowGuard.isInBackupBlackout(at(1, 10), wide));
        assertFalse(EventTriggerWindowGuard.isInBackupBlackout(at(4, 30)));
        assertTrue(EventTriggerWindowGuard.isInBackupBlackout(at(4, 30), wide));
        assertFalse(EventTriggerWindowGuard.isInBackupBlackout(at(5, 0), wide));
        assertFalse(EventTriggerWindowGuard.isInPreWindowGuard(at(11, 35)));
        assertTrue(EventTriggerWindowGuard.isInPreWindowGuard(at(11, 35), wide));
        assertFalse(EventTriggerWindowGuard.isInPreWindowGuard(at(11, 29), wide));
        assertEquals(EventTriggerWindowGuard.GuardDecision.ALLOWED, guard.evaluate(at(1, 10), false, false, true).decision());
        EventTriggerWindowGuard.GuardResult deferred = guard.evaluate(at(1, 10), false, false, true, wide);
        assertEquals(EventTriggerWindowGuard.GuardDecision.DEFERRED_BACKUP_WINDOW, deferred.decision());
        assertEquals(at(5, 0), deferred.earliestReleaseAt());

        ScopeState dirty = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-1", at(1, 5)).state();
        Instant due = at(1, 10);
        assertEquals(DispatchOutcome.DISPATCH_NOW, EventTriggerScopeStateMachine.evaluateDispatch(
                dirty, due, 0, true, false, false, true, "job-1").outcome());
        DispatchResult inWide = EventTriggerScopeStateMachine.evaluateDispatch(
                dirty, due, 0, true, false, false, true, "job-1", wide);
        assertEquals(DispatchOutcome.DEFERRED_BACKUP_WINDOW, inWide.outcome());
        assertEquals(at(5, 0), inWide.nextEligibleAt());
        assertTrue(inWide.state().dirty());

        ScopeState noon = EventTriggerScopeStateMachine.onMatchEvent(ScopeState.idle(), "evt-2", at(11, 30)).state();
        DispatchResult guarded = EventTriggerScopeStateMachine.evaluateDispatch(
                noon, at(11, 35), 0, true, false, false, true, "job-2", wide);
        assertEquals(DispatchOutcome.DEFERRED_WINDOW_GUARD, guarded.outcome());
        assertEquals(at(12, 0), guarded.nextEligibleAt());
    }
}
