package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import org.junit.jupiter.api.Test;

/** The one definition of the liveness window numbers: shipped defaults and engineering ranges. */
class EventLivenessWindowsTest {

    @Test
    void theShippedWindowsAreFifteenAndFiveMinutes() {
        assertEquals(Duration.ofMinutes(15), EventLivenessWindows.SHIPPED.heartbeat());
        assertEquals(Duration.ofMinutes(5), EventLivenessWindows.SHIPPED.reconnectGrace());
        assertEquals(15, EventLivenessWindows.SHIPPED_HEARTBEAT_MINUTES);
        assertEquals(5, EventLivenessWindows.SHIPPED_GRACE_MINUTES);
    }

    @Test
    void theEngineeringRangesAreTwoToOneTwentyAndOneToSixty() {
        assertTrue(EventLivenessWindows.heartbeatInRange(2));
        assertTrue(EventLivenessWindows.heartbeatInRange(120));
        assertFalse(EventLivenessWindows.heartbeatInRange(1));
        assertFalse(EventLivenessWindows.heartbeatInRange(121));
        assertTrue(EventLivenessWindows.graceInRange(1));
        assertTrue(EventLivenessWindows.graceInRange(60));
        assertFalse(EventLivenessWindows.graceInRange(0));
        assertFalse(EventLivenessWindows.graceInRange(61));
        assertEquals(30, new EventLivenessWindows(30, 2).heartbeatMinutes());
        assertThrows(IllegalArgumentException.class, () -> new EventLivenessWindows(1, 5));
        assertThrows(IllegalArgumentException.class, () -> new EventLivenessWindows(15, 0));
        assertThrows(IllegalArgumentException.class, () -> new EventLivenessWindows(121, 5));
        assertThrows(IllegalArgumentException.class, () -> new EventLivenessWindows(15, 61));
    }

    @Test
    void theShippedDegradedLookbackIsSevenDaysAndTheRangeIsOneToFourteen() {
        assertEquals(7, EventLivenessWindows.SHIPPED_DEGRADED_LOOKBACK_DAYS);
        assertEquals(Duration.ofDays(7), EventLivenessWindows.SHIPPED.degradedLookback());
        assertEquals(7, new EventLivenessWindows(30, 2).degradedLookbackDays(), "a two-number window keeps the shipped lookback");
        assertTrue(EventLivenessWindows.degradedLookbackInRange(1));
        assertTrue(EventLivenessWindows.degradedLookbackInRange(14));
        assertFalse(EventLivenessWindows.degradedLookbackInRange(0));
        assertFalse(EventLivenessWindows.degradedLookbackInRange(15));
        assertEquals(Duration.ofDays(14), new EventLivenessWindows(15, 5, 14).degradedLookback());
        assertThrows(IllegalArgumentException.class, () -> new EventLivenessWindows(15, 5, 0));
        assertThrows(IllegalArgumentException.class, () -> new EventLivenessWindows(15, 5, 15));
    }
}
