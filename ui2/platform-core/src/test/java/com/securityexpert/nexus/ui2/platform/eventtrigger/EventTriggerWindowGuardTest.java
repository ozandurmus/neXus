package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.BackupJobState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.GuardDecision;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.PendingScheduledRunLatch;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.PendingScheduledRunLatch.CollectionMode;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.PendingScheduledRunLatch.IdleDispatchChoice;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.PendingScheduledRunLatch.PendingScheduledRun;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class EventTriggerWindowGuardTest {

    private static final LocalDate DATE = LocalDate.of(2026, 11, 26);

    private static Instant istanbul(int hour, int minute, int second) {
        return DATE.atTime(LocalTime.of(hour, minute, second))
                .atZone(JobWindowPolicy.ZONE_ID)
                .toInstant();
    }

    private final EventTriggerWindowGuard guard =
            new EventTriggerWindowGuard(Clock.fixed(istanbul(10, 0, 0), JobWindowPolicy.ZONE_ID));

    @Test
    void backupBlackoutExactEuropeIstanbulBoundaries() {
        Instant beforeStart = istanbul(1, 44, 59);
        assertFalse(EventTriggerWindowGuard.isInBackupBlackout(beforeStart));
        assertEquals(GuardDecision.ALLOWED, guard.evaluate(beforeStart, false, false, true).decision());

        Instant atStart = istanbul(1, 45, 0);
        assertTrue(EventTriggerWindowGuard.isInBackupBlackout(atStart));
        var resAtStart = guard.evaluate(atStart, false, false, true);
        assertEquals(GuardDecision.DEFERRED_BACKUP_WINDOW, resAtStart.decision());
        assertTrue(resAtStart.keepDirty());
        assertEquals(istanbul(4, 0, 0), resAtStart.earliestReleaseAt());

        assertTrue(EventTriggerWindowGuard.isInBackupBlackout(istanbul(3, 0, 0)), "scheduled backups still start at 03:00");

        Instant lastSecond = istanbul(3, 59, 59);
        assertTrue(EventTriggerWindowGuard.isInBackupBlackout(lastSecond));
        var resLastSec = guard.evaluate(lastSecond, false, false, true);
        assertEquals(GuardDecision.DEFERRED_BACKUP_WINDOW, resLastSec.decision());
        assertTrue(resLastSec.keepDirty());
        assertEquals(istanbul(4, 0, 0), resLastSec.earliestReleaseAt());

        Instant atRelease = istanbul(4, 0, 0);
        assertFalse(EventTriggerWindowGuard.isInBackupBlackout(atRelease));
        assertEquals(GuardDecision.ALLOWED, guard.evaluate(atRelease, false, false, true).decision());
    }

    @ParameterizedTest
    @EnumSource(
            value = BackupJobState.class,
            names = {"REQUESTED", "CLAIMED", "EXECUTING"})
    void nonTerminalBackupOrMdsExportOutsideFixedWindowDefersTrigger(BackupJobState nonTerminal) {
        Instant daytime = istanbul(14, 15, 0);
        var res = guard.evaluate(daytime, List.of(nonTerminal), false, true);
        assertEquals(GuardDecision.DEFERRED_BACKUP_WINDOW, res.decision());
        assertTrue(res.keepDirty());
        assertNull(res.earliestReleaseAt());
    }

    @ParameterizedTest
    @EnumSource(
            value = BackupJobState.class,
            names = {"COMPLETED", "FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN"})
    void terminalBackupStatesOutsideFixedWindowAllowTrigger(BackupJobState terminal) {
        Instant daytime = istanbul(14, 15, 0);
        var res = guard.evaluate(daytime, List.of(terminal), false, true);
        assertEquals(GuardDecision.ALLOWED, res.decision());
    }

    @ParameterizedTest
    @ValueSource(ints = {23, 5, 11, 17})
    void preWindowGuardCoversAllFourScheduledBoundaries(int guardHour) {
        Instant before = istanbul(guardHour, 44, 59);
        assertFalse(EventTriggerWindowGuard.isInPreWindowGuard(before));
        assertEquals(GuardDecision.ALLOWED, guard.evaluate(before, false, false, true).decision());

        Instant start = istanbul(guardHour, 45, 0);
        assertTrue(EventTriggerWindowGuard.isInPreWindowGuard(start));
        var resStart = guard.evaluate(start, false, false, true);
        assertEquals(GuardDecision.DEFERRED_WINDOW_GUARD, resStart.decision());
        assertTrue(resStart.keepDirty());

        Instant end = istanbul(guardHour, 59, 59);
        assertTrue(EventTriggerWindowGuard.isInPreWindowGuard(end));
        var resEnd = guard.evaluate(end, false, false, true);
        assertEquals(GuardDecision.DEFERRED_WINDOW_GUARD, resEnd.decision());
        assertTrue(resEnd.keepDirty());

        Instant nextSlot = (guardHour == 23)
                ? DATE.plusDays(1).atTime(0, 0, 0).atZone(JobWindowPolicy.ZONE_ID).toInstant()
                : istanbul(guardHour + 1, 0, 0);
        assertEquals(nextSlot, resStart.earliestReleaseAt());
        assertEquals(nextSlot, resEnd.earliestReleaseAt());
        assertFalse(EventTriggerWindowGuard.isInPreWindowGuard(nextSlot));
        assertEquals(GuardDecision.ALLOWED, guard.evaluate(nextSlot, false, false, true).decision());
    }

    @Test
    void sourceBusyKeepsDirtyAndMissingBaselineClearsDirty() {
        Instant daytime = istanbul(10, 15, 0);

        var busy = guard.evaluate(daytime, false, true, true);
        assertEquals(GuardDecision.DEFERRED_SOURCE_BUSY, busy.decision());
        assertTrue(busy.keepDirty());

        var noBaseline = guard.evaluate(daytime, false, false, false);
        assertEquals(GuardDecision.NOT_TRIGGERED_NO_BASELINE_SNAPSHOT, noBaseline.decision());
        assertFalse(noBaseline.keepDirty());
    }

    @Test
    void pendingScheduledRunLatchKeepsFullStickyOverChangedOnly() {
        Instant t1 = istanbul(0, 5, 0);
        Instant t2 = istanbul(6, 5, 0);

        PendingScheduledRun fullRun =
                new PendingScheduledRun("src-1", "run-00", CollectionMode.FULL, t1);
        PendingScheduledRun changedOnlyRun =
                new PendingScheduledRun("src-1", "run-06", CollectionMode.CHANGED_ONLY, t2);

        // Merging CHANGED_ONLY onto FULL MUST keep FULL
        PendingScheduledRun mergedKeepFull = PendingScheduledRunLatch.merge(fullRun, changedOnlyRun);
        assertEquals(CollectionMode.FULL, mergedKeepFull.mode());
        assertEquals("src-1", mergedKeepFull.sourceId());

        // Merging FULL onto CHANGED_ONLY MUST upgrade to FULL
        PendingScheduledRun mergedUpgrade = PendingScheduledRunLatch.merge(changedOnlyRun, fullRun);
        assertEquals(CollectionMode.FULL, mergedUpgrade.mode());

        // Merging CHANGED_ONLY onto CHANGED_ONLY stays CHANGED_ONLY
        PendingScheduledRun changedOnly2 =
                new PendingScheduledRun("src-1", "run-12", CollectionMode.CHANGED_ONLY, istanbul(12, 5, 0));
        assertEquals(
                CollectionMode.CHANGED_ONLY,
                PendingScheduledRunLatch.merge(changedOnlyRun, changedOnly2).mode());
    }

    @Test
    void pendingScheduledRunHasStrictPriorityOverDeferredSourceBusy() {
        PendingScheduledRun latched =
                new PendingScheduledRun("src-1", "run-00", CollectionMode.FULL, istanbul(0, 5, 0));

        assertEquals(
                IdleDispatchChoice.DISPATCH_SCHEDULED_RUN,
                PendingScheduledRunLatch.nextDispatchWhenSourceIdle(latched, true));
        assertEquals(
                IdleDispatchChoice.DISPATCH_SCHEDULED_RUN,
                PendingScheduledRunLatch.nextDispatchWhenSourceIdle(latched, false));
        assertEquals(
                IdleDispatchChoice.DISPATCH_DEFERRED_EVENT_SCOPE,
                PendingScheduledRunLatch.nextDispatchWhenSourceIdle(null, true));
        assertEquals(
                IdleDispatchChoice.IDLE,
                PendingScheduledRunLatch.nextDispatchWhenSourceIdle(null, false));
    }

    @Test
    void unknownNullBackupStateFailsClosed() {
        Instant daytime = istanbul(14, 15, 0);
        var res = guard.evaluate(daytime, java.util.Collections.singletonList((BackupJobState) null), false, true);
        assertEquals(GuardDecision.DEFERRED_BACKUP_WINDOW, res.decision());
    }

    @Test
    void reconciledBackupStateIsTerminal() {
        var res = guard.evaluate(istanbul(14, 15, 0), List.of(BackupJobState.RECONCILED), false, true);
        assertEquals(GuardDecision.ALLOWED, res.decision());
    }
}
