package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.Decision;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerWindowGuard.Outcome;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZonedDateTime;
import org.junit.jupiter.api.Test;

class EventTriggerWindowGuardTest {

    private static final LocalDate DAY = LocalDate.of(2026, 11, 26);

    private static Instant istanbul(int hour, int minute, int second) {
        return ZonedDateTime.of(DAY, LocalTime.of(hour, minute, second), JobWindowPolicy.ZONE_ID).toInstant();
    }

    private static Instant istanbul(LocalDate date, int hour, int minute, int second) {
        return ZonedDateTime.of(date, LocalTime.of(hour, minute, second), JobWindowPolicy.ZONE_ID).toInstant();
    }

    @Test
    void backupBlackoutExactIstanbulBoundaries() {
        Instant beforeBlackout = istanbul(1, 44, 59);
        Decision eligibleBefore = EventTriggerWindowGuard.evaluate(beforeBlackout, false);
        assertEquals(Outcome.ELIGIBLE, eligibleBefore.outcome());
        assertTrue(eligibleBefore.isEligible());

        Instant blackoutStart = istanbul(1, 45, 0);
        Instant expectedOpen = istanbul(3, 0, 0);
        Decision atStart = EventTriggerWindowGuard.evaluate(blackoutStart, false);
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, atStart.outcome());
        assertFalse(atStart.isEligible());
        assertEquals(expectedOpen, atStart.nextEligibleAt());

        Instant blackoutLastSecond = istanbul(2, 59, 59);
        Decision atLastSecond = EventTriggerWindowGuard.evaluate(blackoutLastSecond, false);
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, atLastSecond.outcome());
        assertEquals(expectedOpen, atLastSecond.nextEligibleAt());

        Instant atThreeAm = istanbul(3, 0, 0);
        Decision eligibleAtThree = EventTriggerWindowGuard.evaluate(atThreeAm, false);
        assertEquals(Outcome.ELIGIBLE, eligibleAtThree.outcome());
        assertEquals(atThreeAm, eligibleAtThree.nextEligibleAt());
    }

    @Test
    void activeBackupOutsideScheduledBlackoutStillDefers() {
        Instant daytime = istanbul(14, 15, 0);
        Decision daytimeBackup = EventTriggerWindowGuard.evaluate(daytime, true);
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, daytimeBackup.outcome());
        assertFalse(daytimeBackup.nextEligibleAt().isBefore(istanbul(3, 0, 0)));

        Instant postBlackoutOverrun = istanbul(3, 12, 0);
        Decision overrunBackup = EventTriggerWindowGuard.evaluate(postBlackoutOverrun, true);
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, overrunBackup.outcome());
        assertEquals(postBlackoutOverrun, overrunBackup.nextEligibleAt());

        Instant earlyMorningActiveBackup = istanbul(1, 20, 0);
        Decision earlyBackup = EventTriggerWindowGuard.evaluate(earlyMorningActiveBackup, true);
        assertEquals(Outcome.DEFERRED_BACKUP_WINDOW, earlyBackup.outcome());
        assertEquals(earlyMorningActiveBackup, earlyBackup.nextEligibleAt());

        Instant justAfterMidnight = istanbul(0, 5, 0);
        assertEquals(justAfterMidnight, EventTriggerWindowGuard.evaluate(justAfterMidnight, true).nextEligibleAt());
    }

    @Test
    void preWindowGuardBandsBeforeAllFourSixHourSlots() {
        assertEquals(Outcome.ELIGIBLE, EventTriggerWindowGuard.evaluate(istanbul(23, 44, 59), false).outcome());

        Decision beforeMidnight = EventTriggerWindowGuard.evaluate(istanbul(23, 45, 0), false);
        assertEquals(Outcome.DEFERRED_WINDOW_GUARD, beforeMidnight.outcome());
        assertEquals(istanbul(DAY.plusDays(1), 0, 0, 0), beforeMidnight.nextEligibleAt());

        Decision lastSecondBeforeMidnight = EventTriggerWindowGuard.evaluate(istanbul(23, 59, 59), false);
        assertEquals(Outcome.DEFERRED_WINDOW_GUARD, lastSecondBeforeMidnight.outcome());
        assertEquals(istanbul(DAY.plusDays(1), 0, 0, 0), lastSecondBeforeMidnight.nextEligibleAt());

        assertEquals(Outcome.ELIGIBLE, EventTriggerWindowGuard.evaluate(istanbul(0, 0, 0), false).outcome());

        Decision beforeSix = EventTriggerWindowGuard.evaluate(istanbul(5, 45, 0), false);
        assertEquals(Outcome.DEFERRED_WINDOW_GUARD, beforeSix.outcome());
        assertEquals(istanbul(6, 0, 0), beforeSix.nextEligibleAt());
        assertEquals(Outcome.ELIGIBLE, EventTriggerWindowGuard.evaluate(istanbul(6, 0, 0), false).outcome());

        Decision beforeNoon = EventTriggerWindowGuard.evaluate(istanbul(11, 45, 0), false);
        assertEquals(Outcome.DEFERRED_WINDOW_GUARD, beforeNoon.outcome());
        assertEquals(istanbul(12, 0, 0), beforeNoon.nextEligibleAt());
        assertEquals(Outcome.ELIGIBLE, EventTriggerWindowGuard.evaluate(istanbul(12, 0, 0), false).outcome());

        Decision beforeSixPm = EventTriggerWindowGuard.evaluate(istanbul(17, 45, 0), false);
        assertEquals(Outcome.DEFERRED_WINDOW_GUARD, beforeSixPm.outcome());
        assertEquals(istanbul(18, 0, 0), beforeSixPm.nextEligibleAt());
        assertEquals(Outcome.ELIGIBLE, EventTriggerWindowGuard.evaluate(istanbul(18, 0, 0), false).outcome());
    }

    @Test
    void alignsWithSixtyMinuteJobWindowPolicyAndRejectsStale360MinuteWindow() {
        Clock fixedClock = Clock.fixed(istanbul(1, 45, 0), JobWindowPolicy.ZONE_ID);
        JobWindowPolicy sixtyMin = new JobWindowPolicy(fixedClock, 60);
        JobWindowPolicy stale360Min = new JobWindowPolicy(fixedClock, 360);

        assertTrue(EventTriggerWindowGuard.isAlignedWithJobWindowPolicy(sixtyMin));
        assertFalse(EventTriggerWindowGuard.isAlignedWithJobWindowPolicy(stale360Min));

        // Under UI2_JOB_WINDOW_MINUTES=60, the 00:00 scheduled window closes at 01:00,
        // leaving 01:45-03:00 and all four XX:45-XX:59 guard bands strictly outside scheduled windows.
        assertFalse(sixtyMin.isOpen(istanbul(1, 45, 0)));
        assertFalse(sixtyMin.isOpen(istanbul(2, 30, 0)));
        assertFalse(sixtyMin.isOpen(istanbul(5, 45, 0)));
        assertFalse(sixtyMin.isOpen(istanbul(11, 45, 0)));
        assertFalse(sixtyMin.isOpen(istanbul(17, 45, 0)));
        assertFalse(sixtyMin.isOpen(istanbul(23, 45, 0)));
        assertTrue(sixtyMin.isOpen(istanbul(0, 0, 0)));
        assertTrue(sixtyMin.isOpen(istanbul(6, 0, 0)));
    }
}
