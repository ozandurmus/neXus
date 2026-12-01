package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

/** PO decision 2026-12-01 08:25 (Group B item 8, option A): unknown-timezone expiry uses one 26 h margin for Hygiene and Zone Matrix. */
class ZoneMatrixScheduleExpiryMarginTest {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    private static PolicySchedule oneTime(String end, boolean timezoneKnown) {
        return new PolicySchedule("one-time", null, end, List.of(), "UTC", timezoneKnown);
    }

    @Test void theTwoScreensReadTheSameMargin() {
        assertEquals(PolicySchedule.UNKNOWN_TIMEZONE_EXPIRY_MARGIN, ZoneMatrixPolicyBridge.SCHEDULE_TIMEZONE_MARGIN);
        assertEquals(Duration.ofHours(26), ZoneMatrixPolicyBridge.SCHEDULE_TIMEZONE_MARGIN);
    }

    @Test void unknownTimezoneEndTwentyHoursAgoIsNotExpired() {
        // Hygiene: inside the 26 h window the offset is unknown, never expired.
        assertEquals("unknown", oneTime("2026-11-30T16:00", false).status(NOW));
    }

    @Test void unknownTimezoneEndTwentySevenHoursAgoIsExpired() {
        assertEquals("expired", oneTime("2026-11-30T09:00", false).status(NOW));
    }

    @Test void knownTimezoneEndOneHourAgoIsExpired() {
        assertEquals("expired", oneTime("2026-12-01T11:00", true).status(NOW));
    }
}
