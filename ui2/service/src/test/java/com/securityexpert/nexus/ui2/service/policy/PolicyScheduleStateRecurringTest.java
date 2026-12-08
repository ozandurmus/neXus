package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicyXml;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * The {@code recurring} word of {@link PolicyScheduleState}: true for a readable recurring schedule, false for a readable
 * one-time one, null (never false) for a schedule whose kind is unknown or which does not read. Schedules are built the way
 * each vendor's mapper builds them; every instant is explicit.
 */
class PolicyScheduleStateRecurringTest {
    /** A Tuesday, 12:00 UTC. */
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    private static PolicySchedule panorama(String content) {
        return PolicySchedule.panorama(PolicyXml.parse("<entry><schedule-type>" + content + "</schedule-type></entry>").getDocumentElement());
    }
    /** The shape the Check Point mapper stores: a daily window and a stored device zone. */
    private static PolicySchedule checkPointDaily() {
        return new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "09:00", "17:00")), "UTC", true);
    }
    /** The shape the FortiGate parser stores for a recurring schedule: weekday window, no stored zone. */
    private static PolicySchedule fortiGateWeekly() {
        return new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(1, 2, 3), List.of(), "01:00", "02:00")), "UTC", false);
    }
    private static PolicySchedule oneTime(String start, String end, boolean known) {
        return new PolicySchedule("one-time", start, end, List.of(), "UTC", known);
    }
    private static Map<String, Object> state(PolicySchedule schedule) { return PolicyScheduleState.of(schedule, NOW); }

    @Test void theFilterVocabularyHasTheRecurringWordAndTheControllerValidatesAgainstIt() {
        assertEquals(Set.of("", "active", "upcoming", "expired", "expiring", "unknown", "recurring"), PolicyScheduleState.FILTERS);
        assertTrue(PolicyScheduleState.validFilter("recurring"));
        assertFalse(PolicyScheduleState.validFilter("Recurring"));
        assertFalse(PolicyScheduleState.validFilter("always"));
        assertFalse(PolicyScheduleState.validFilter(null));
    }

    @Test void recurringIsTrueForEveryVendorShapeThatReadsAndFalseForOneTime() {
        assertEquals(Boolean.TRUE, state(checkPointDaily()).get("recurring"));
        assertEquals(Boolean.TRUE, state(fortiGateWeekly()).get("recurring"));
        assertEquals(Boolean.TRUE, state(panorama("<recurring><daily><member>09:00-17:00</member></daily></recurring>")).get("recurring"));
        assertEquals(Boolean.TRUE, state(panorama("<recurring><weekly><monday><member>01:00-02:00</member></monday></weekly></recurring>")).get("recurring"));
        // ASA stores one-time ranges only; a Panorama non-recurring range is one-time too.
        assertEquals(Boolean.FALSE, state(oneTime("2026-11-01T00:00", "2027-02-01T12:00", true)).get("recurring"));
        assertEquals(Boolean.FALSE, state(oneTime("2026-11-01T00:00", "2026-11-28T12:00", true)).get("recurring"), "an expired one-time object is still not recurring");
        assertEquals(Boolean.FALSE, state(oneTime(null, null, true)).get("recurring"), "an always schedule has no recurrence");
        assertEquals(Boolean.FALSE, state(panorama("<non-recurring><member>2026/11/01@00:00-2027/02/01@12:00</member></non-recurring>")).get("recurring"));
    }

    @Test void recurringIsNullNeverFalseForAnUnreadableOrUnknownKindSchedule() {
        assertNull(state(PolicySchedule.unknown()).get("recurring"));
        assertNull(state(panorama("<recurring></recurring>")).get("recurring"), "a recurring block with no readable window is an unknown kind");
        assertNull(state(panorama("<recurring><daily><member>garbage</member></daily></recurring>")).get("recurring"));
        // Readable kind, contradictory content: the status is unknown for a reason other than the zone, so no recurrence is claimed.
        var crossesMidnight = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "22:00", "02:00")), "UTC", true);
        assertEquals("unknown", state(crossesMidnight).get("status"));
        assertNull(state(crossesMidnight).get("recurring"));
        assertNull(state(oneTime("2026-12-20T00:00", "2026-12-10T00:00", true)).get("recurring"), "a start after the end is contradictory");
        assertNull(state(new PolicySchedule("weird", null, null, List.of(), "UTC", true)).get("recurring"));
        assertNull(PolicyScheduleState.of(null, NOW), "an object without a schedule has no state at all");
    }

    @Test void aZoneOnlyUnknownRecurringScheduleIsStillRecurring() {
        var zoneless = state(fortiGateWeekly());
        assertEquals("unknown", zoneless.get("status"));
        assertEquals(PolicyScheduleState.ZONE_UNKNOWN, zoneless.get("statusBasis"));
        assertEquals(Boolean.TRUE, zoneless.get("recurring"), "the schedule itself read; only the zone is missing");
    }

    @Test void theRecurringFilterPassesOnlyProvenRecurringWhateverItsStatusWord() {
        var inWindow = state(checkPointDaily());
        var outOfWindow = PolicyScheduleState.of(new PolicySchedule("recurring", null, null,
            List.of(new PolicySchedule.Window(List.of(), List.of(), "01:00", "02:00")), "UTC", true), NOW);
        assertEquals("active", inWindow.get("status"));
        assertEquals("upcoming", outOfWindow.get("status"));
        assertTrue(PolicyScheduleState.matches("recurring", inWindow));
        assertTrue(PolicyScheduleState.matches("recurring", outOfWindow));
        assertTrue(PolicyScheduleState.matches("recurring", state(fortiGateWeekly())));
        assertFalse(PolicyScheduleState.matches("recurring", state(oneTime("2026-11-01T00:00", "2027-02-01T12:00", true))));
        assertFalse(PolicyScheduleState.matches("recurring", state(PolicySchedule.unknown())));
        assertFalse(PolicyScheduleState.matches("recurring", null), "a row with no schedule passes only the empty filter");
        assertTrue(PolicyScheduleState.matches("", null));
        // The existing words still read their own field.
        assertTrue(PolicyScheduleState.matches("active", inWindow));
        assertFalse(PolicyScheduleState.matches("expired", inWindow));
    }

    @Test void theAiViewProjectionKeepsRecurringAsABooleanOrNullAndNothingElse() {
        assertEquals(Boolean.TRUE, PolicyScheduleState.mask(state(checkPointDaily())).get("recurring"));
        assertEquals(Boolean.FALSE, PolicyScheduleState.mask(state(oneTime(null, "2027-02-01T12:00", true))).get("recurring"));
        assertNull(PolicyScheduleState.mask(state(PolicySchedule.unknown())).get("recurring"));
        var hostile = new java.util.LinkedHashMap<String, Object>(state(checkPointDaily()));
        hostile.put("recurring", "SECRET-WORD-NOT-A-BOOLEAN");
        hostile.put("kind", "recurring");
        hostile.put("windows", "09:00-17:00");
        var masked = PolicyScheduleState.mask(hostile);
        assertNull(masked.get("recurring"), "a non-boolean value never passes the projection");
        assertEquals(List.of("status", "statusBasis", "expiring", "daysLeft", "recurring", "timezoneKnown", "asOf", "expiringHorizonDays"), List.copyOf(masked.keySet()));
        assertEquals(List.of("status", "statusBasis", "expiring", "daysLeft", "recurring", "timezoneKnown", "asOf", "expiringHorizonDays"), List.copyOf(state(checkPointDaily()).keySet()));
    }

    @Test void theStateIsEvaluatedAtTheInstantItIsGivenAndRecurringDoesNotDependOnIt() {
        var schedule = checkPointDaily();
        var inWindow = PolicyScheduleState.of(schedule, NOW);
        var night = PolicyScheduleState.of(schedule, Instant.parse("2026-12-01T22:00:00Z"));
        assertEquals("active", inWindow.get("status"));
        assertEquals("upcoming", night.get("status"));
        assertEquals(Boolean.TRUE, night.get("recurring"));
    }
}
