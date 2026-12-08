package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The expiring horizon is a parameter of {@link PolicySchedule#expiring(Instant, Duration)}: pinned instants only (no wall
 * clock), the exact edge and one second beyond it for the horizons 1, 14 and 90 days. "Expired" never depends on it.
 */
class PolicyScheduleHorizonTest {
    /** A known-zone one-time schedule whose end is 2026-10-05T09:00:00Z (12:00 in Istanbul). */
    private static PolicySchedule known() {
        return new PolicySchedule("one-time", "2026-10-01T00:00", "2026-10-05T12:00", List.of(), "Europe/Istanbul", true);
    }
    private static final Instant END = Instant.parse("2026-10-05T09:00:00Z");

    @Test void theEdgeIsInsideAndOneSecondBeyondIsOutsideForEveryHorizon() {
        for (int days : new int[] {1, 14, 90}) {
            var horizon = Duration.ofDays(days);
            assertTrue(known().expiring(END.minus(horizon), horizon), days + " days: exactly at the edge");
            assertFalse(known().expiring(END.minus(horizon).minusSeconds(1), horizon), days + " days: one second beyond");
            assertTrue(known().expiring(END.minus(horizon).plusSeconds(1), horizon), days + " days: one second inside");
        }
    }

    @Test void theOneArgumentFormIsTheFourteenDayForm() {
        var s = known();
        assertEquals(Duration.ofDays(14), PolicySchedule.DEFAULT_EXPIRING_HORIZON);
        for (String now : List.of("2026-09-21T09:00:00Z", "2026-09-21T08:59:59Z", "2026-10-05T09:00:00Z", "2026-10-05T09:00:01Z")) {
            assertEquals(s.expiring(Instant.parse(now), Duration.ofDays(14)), s.expiring(Instant.parse(now)), now);
        }
    }

    @Test void aWiderHorizonSeesFartherAheadButNeverAnEndedSchedule() {
        var s = known();
        var tenDaysAhead = END.minus(Duration.ofDays(10));
        assertFalse(s.expiring(tenDaysAhead, Duration.ofDays(1)));
        assertTrue(s.expiring(tenDaysAhead, Duration.ofDays(14)));
        assertTrue(s.expiring(tenDaysAhead, Duration.ofDays(90)));
        var ended = END.plusSeconds(1);
        for (int days : new int[] {1, 14, 90}) {
            assertFalse(s.expiring(ended, Duration.ofDays(days)), "an ended schedule is expired, never expiring");
            assertEquals("expired", s.status(ended));
        }
    }

    @Test void theUnknownZoneMarginAndTheExpiredWordDoNotDependOnTheHorizon() {
        var unknownZone = new PolicySchedule("one-time", null, "2026-10-05T12:00", List.of(), "UTC", false);
        var withinMargin = Instant.parse("2026-10-06T00:00:00Z");     // 12 h past the end, inside the 26 h margin
        var pastMargin = Instant.parse("2026-10-06T14:00:01Z");       // 26 h 1 s past the end
        for (int days : new int[] {1, 14, 90}) {
            var horizon = Duration.ofDays(days);
            assertEquals("unknown", unknownZone.status(withinMargin), "never expired inside the margin");
            assertFalse(unknownZone.expiring(withinMargin, horizon));
            assertEquals("expired", unknownZone.status(pastMargin));
            assertFalse(unknownZone.expiring(pastMargin, horizon));
        }
    }

    @Test void contradictoryBoundsAndUnsupportedKindsNeverExpire() {
        var reversed = new PolicySchedule("one-time", "2026-10-06T00:00", "2026-10-05T12:00", List.of(), "Europe/Istanbul", true);
        var unsupported = new PolicySchedule("unsupported", null, "2026-10-05T12:00", List.of(), "Europe/Istanbul", true);
        var noEnd = new PolicySchedule("one-time", "2026-10-01T00:00", null, List.of(), "Europe/Istanbul", true);
        for (int days : new int[] {1, 14, 90}) {
            var now = END.minus(Duration.ofHours(1));
            assertFalse(reversed.expiring(now, Duration.ofDays(days)));
            assertFalse(unsupported.expiring(now, Duration.ofDays(days)));
            assertFalse(noEnd.expiring(now, Duration.ofDays(days)));
        }
    }
}
