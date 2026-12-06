package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

class PolicyScheduleTest {
    private PolicySchedule parse(String content) {
        return PolicySchedule.panorama(PolicyXml.parse("<entry><schedule-type>" + content + "</schedule-type></entry>").getDocumentElement());
    }
    @Test void dailyWeeklyAndMultipleNonRecurringIntervalsPreserveGaps() {
        var daily = parse("<recurring><daily><member>08:00-18:00</member></daily></recurring>");
        // No stored device zone: a wall-clock window is neither active nor outside at any instant, because some zone disagrees (Q19 option A).
        assertEquals("unknown", daily.status(Instant.parse("2026-10-02T12:00:00Z")));    // was "active": the UTC reading of the wall clock
        assertEquals("unknown", daily.status(Instant.parse("2026-10-02T20:00:00Z")));    // was "upcoming"
        assertTrue(daily.zoneOnlyUnknown(Instant.parse("2026-10-02T12:00:00Z")));
        var weekly = parse("<recurring><weekly><monday><member>08:00-18:00</member></monday></weekly></recurring>");
        assertEquals(List.of(1), weekly.windows().get(0).days());
        assertEquals("upcoming", weekly.status(Instant.parse("2026-10-02T12:00:00Z")));
        var once = parse("<non-recurring><member>2026/10/01@00:00-2026/10/02@00:00</member><member>2026/10/04@00:00-2026/10/05@00:00</member></non-recurring>");
        assertEquals("upcoming", once.status(Instant.parse("2026-10-03T00:00:00Z")));    // between the two ranges in every zone (the second starts at 10-03T10:00Z at the earliest)
        assertEquals("unknown", once.status(Instant.parse("2026-10-03T12:00:00Z")));     // was "upcoming": UTC+14 has already started the second range
        assertEquals("unknown", once.status(Instant.parse("2026-10-04T12:00:00Z")));     // was "active": a 24 h range is shorter than the 26 h zone spread
        assertEquals("expired", once.status(Instant.parse("2026-10-06T12:00:00Z")));
        assertTrue(once.expiring(Instant.parse("2026-10-03T12:00:00Z")));
        assertFalse(once.timezoneKnown());
    }
    @Test void monthlyDeviceTimezoneAndUnknownShapes() {
        var monthly = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(2, 15), "08:00", "18:00")), "Europe/Istanbul", true);
        assertEquals("active", monthly.status(Instant.parse("2026-10-02T05:00:00Z")));
        assertEquals("upcoming", monthly.status(Instant.parse("2026-10-03T05:00:00Z")));
        assertEquals("unknown", parse("<unsupported/>").status(Instant.now()));
        assertEquals("unknown", parse("<recurring><daily><member>invalid</member></daily></recurring>").status(Instant.now()));
    }
    @Test void storedLocalProjectionRetainsScheduleButDropsUnrelatedConfiguration() {
        var xml = "<config><shared><schedule><entry name='OBJ-TIME-01'><schedule-type><recurring><daily><member>08:00-18:00</member></daily></recurring></schedule-type></entry></schedule><unrelated>withheld</unrelated></shared></config>";
        var parsed = PolicyXml.parse(new java.io.ByteArrayInputStream(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8)), true);
        assertEquals(1, PolicyXml.selectRelative(parsed.getDocumentElement(), "shared/schedule/entry").size());
        assertTrue(PolicyXml.selectRelative(parsed.getDocumentElement(), "shared/unrelated").isEmpty());
    }
    @Test void endInstantReadsTheStoredEndExactlyAsStatusAndExpiringReadIt() {
        // An offset text is that instant whatever the zone; a zone-local text is read in the schedule's zone, UTC when none is known.
        assertEquals(Instant.parse("2026-12-01T07:00:00Z"), new PolicySchedule("one-time", null, "2026-12-01T10:00+03:00", List.of(), "UTC", false).endInstant());
        assertEquals(Instant.parse("2026-12-01T10:00:00Z"), new PolicySchedule("one-time", null, "2026-12-01T10:00:00Z", List.of(), "Europe/Istanbul", true).endInstant());
        assertEquals(Instant.parse("2026-12-01T07:00:00Z"), new PolicySchedule("one-time", null, "2026-12-01T10:00", List.of(), "Europe/Istanbul", true).endInstant());
        assertEquals(Instant.parse("2026-12-01T10:00:00Z"), new PolicySchedule("one-time", null, "2026-12-01T10:00", List.of(), "UTC", false).endInstant());
        assertNull(new PolicySchedule("one-time", "2026-12-01T10:00", null, List.of(), "UTC", true).endInstant());
        assertNull(new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00")), "UTC", true).endInstant());
        assertNull(new PolicySchedule("one-time", null, "not a date", List.of(), "UTC", true).endInstant());
        assertNull(PolicySchedule.unknown().endInstant());
    }
}
