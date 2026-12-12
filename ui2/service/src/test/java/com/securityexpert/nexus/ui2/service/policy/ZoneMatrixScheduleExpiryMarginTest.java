package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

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

    private static PolicySchedule checkPointHours(String start, String end, boolean timezoneKnown) {
        var hours = List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00"));
        return new PolicySchedule("recurring", start, end, hours, "UTC", timezoneKnown);
    }

    // The bridge decides "ended" from PolicySchedule.status (the proof of lookup, Trace and Hygiene), whatever the kind.
    @Test void checkPointHoursRangesScheduleIsExpiredPastItsEndLikeAOneTime() {
        assertEquals("expired", checkPointHours("2026-11-01T00:00", "2026-11-30T00:00", true).status(NOW));
        assertEquals("expired", checkPointHours("2026-11-01T00:00", "2026-11-28T00:00", false).status(NOW));
    }

    @Test void checkPointHoursRangesScheduleInsideItsBoundsOrInsideTheMarginIsNotExpired() {
        assertEquals("active", checkPointHours("2026-11-01T00:00", "2026-12-31T00:00", true).status(NOW));
        assertEquals("unknown", checkPointHours("2026-11-01T00:00", "2026-11-30T16:00", false).status(NOW));
    }

    @Test void startAfterEndAndNoEndAreNeverExpired() {
        assertEquals("unknown", checkPointHours("2026-12-20T00:00", "2026-11-30T00:00", true).status(NOW));
        assertNotEquals("expired", new PolicySchedule("recurring", null, null,
                List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00")), "UTC", true).status(NOW));
    }
}
