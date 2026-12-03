package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;

/** PO 2026-11-30 B10: a schedule is read in the device's stored configured timezone, else it is UNKNOWN (never UTC). */
class PolicyScheduleConfiguredZoneTest {
    private static final Instant NOW = Instant.parse("2026-11-15T12:00:00Z");

    private static PolicySchedule parse(String content) {
        return PolicySchedule.panorama(PolicyXml.parse("<entry><schedule-type>" + content + "</schedule-type></entry>").getDocumentElement());
    }
    private static String wallClock(Duration beforeNow) { return java.time.LocalDateTime.ofInstant(NOW.minus(beforeNow), java.time.ZoneOffset.UTC).toString(); }

    @Test void factoriesKeepTheirFieldsAndNeverWriteUtcForAnUnknownZone() {
        var unknown = PolicySchedule.unknown();
        assertEquals("unknown", unknown.kind());
        assertNull(unknown.start()); assertNull(unknown.end());
        assertTrue(unknown.windows().isEmpty());
        assertEquals(PolicySchedule.UNKNOWN_ZONE, unknown.timezone());
        assertFalse(unknown.timezoneKnown());

        var once = parse("<non-recurring><member>2026/10/01@00:00-2026/10/02@12:30</member></non-recurring>");
        assertEquals("one-time", once.kind());
        assertEquals("2026-10-01T00:00", once.start());
        assertEquals("2026-10-02T12:30", once.end());
        assertEquals(1, once.windows().size());
        assertEquals("UNKNOWN", once.timezone());
        assertFalse(once.timezoneKnown());

        var daily = parse("<recurring><daily><member>08:00-18:00</member></daily></recurring>");
        assertEquals("recurring", daily.kind());
        assertEquals("08:00", daily.windows().get(0).start());
        assertEquals("18:00", daily.windows().get(0).end());
        assertEquals("UNKNOWN", daily.timezone());
        assertFalse(daily.timezoneKnown());
        for (var schedule : List.of(unknown, once, daily)) assertFalse(schedule.toString().contains("UTC"), schedule.toString());
    }

    @Test void aStoredPlaceholderOrUnreadableZoneReadsAsUnknown() {
        // Snapshots stored before B10 carry the "UTC" placeholder with timezoneKnown=false.
        var legacy = new PolicySchedule("one-time", null, "2026-10-01T00:00", List.of(), "UTC", false);
        assertEquals("UNKNOWN", legacy.timezone());
        assertFalse(legacy.timezoneKnown());
        // A zone claimed as known but unreadable fails closed: it is never read as an open schedule.
        var unreadable = new PolicySchedule("one-time", null, null, List.of(), "Not/AZone", true);
        assertEquals("unknown", unreadable.status(NOW));
        var known = new PolicySchedule("one-time", null, "2026-10-01T00:00", List.of(), "Europe/Istanbul", true);
        assertEquals("Europe/Istanbul", known.timezone());
        assertTrue(known.timezoneKnown());
    }

    @Test void withConfiguredZoneStampsAReadableScheduleAndLeavesOthersAlone() {
        var once = parse("<non-recurring><member>2026/10/01@00:00-2026/10/02@12:30</member></non-recurring>");
        var stamped = once.withConfiguredZone(ZoneId.of("Europe/Istanbul"));
        assertEquals("Europe/Istanbul", stamped.timezone());
        assertTrue(stamped.timezoneKnown());
        assertEquals(once.kind(), stamped.kind()); assertEquals(once.start(), stamped.start());
        assertEquals(once.end(), stamped.end()); assertEquals(once.windows(), stamped.windows());
        assertSame(once, once.withConfiguredZone(null));
        var unreadable = PolicySchedule.unknown();
        assertSame(unreadable, unreadable.withConfiguredZone(ZoneId.of("Europe/Istanbul")), "a schedule that did not parse stays unknown");
    }

    @Test void unknownZoneIsNotProvenExpiredUntilTwentySixHoursPastTheEnd() {
        for (long hours : new long[]{1, 20, 25}) {
            var schedule = new PolicySchedule("one-time", null, wallClock(Duration.ofHours(hours)), List.of(), PolicySchedule.UNKNOWN_ZONE, false);
            assertEquals("unknown", schedule.status(NOW), hours + " h past the end of an unknown zone");
        }
        for (long hours : new long[]{27, 48}) {
            var schedule = new PolicySchedule("one-time", null, wallClock(Duration.ofHours(hours)), List.of(), PolicySchedule.UNKNOWN_ZONE, false);
            assertEquals("expired", schedule.status(NOW), hours + " h past the end of an unknown zone");
        }
    }

    @Test void knownZoneNeedsNoMargin() {
        var schedule = new PolicySchedule("one-time", null, wallClock(Duration.ofHours(2)), List.of(), "UTC", true);
        assertEquals("expired", schedule.status(NOW));
        // 2026-11-15T10:00 wall clock in Istanbul (UTC+3) is 07:00Z: expired at 12:00Z, not yet at 06:00Z.
        var istanbul = new PolicySchedule("one-time", null, "2026-11-15T10:00", List.of(), "Europe/Istanbul", true);
        assertEquals("expired", istanbul.status(Instant.parse("2026-11-15T07:00:01Z")));
        assertEquals("active", istanbul.status(Instant.parse("2026-11-15T06:59:59Z")));
    }

    private static String localXml(String deviceConfig) {
        return "<response status='success'><result><config><mgt-config><unrelated>withheld</unrelated></mgt-config>"
            + "<shared><schedule><entry name='OBJ-TIME-01'><schedule-type><non-recurring><member>2026/10/01@00:00-2026/10/02@12:30</member></non-recurring></schedule-type></entry></schedule></shared>"
            + "<devices><entry name='localhost.localdomain'>" + deviceConfig + "<vsys><entry name='vsys1'><rulebase><security><rules>"
            + "<entry name='RULE-01' uuid='synthetic-rule-01' src='local'><disabled>no</disabled><schedule>OBJ-TIME-01</schedule><action>allow</action></entry>"
            + "</rules></security></rulebase></entry></vsys></entry></devices></config></result></response>";
    }
    private static PolicySchedule localSchedule(String xml) {
        var document = PolicyXml.parse(new java.io.ByteArrayInputStream(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8)), true);
        var snapshot = new PanoramaPolicyMapper().local("device-1", "2026-11-04T08:00:00Z", "artifact-1", document.getDocumentElement()).get(0);
        return snapshot.objects().values().stream().filter(o -> o.type().equals("schedule")).findFirst().orElseThrow().schedule();
    }

    @Test void storedPaloAltoConfigurationTimezoneReadsTheSchedule() {
        var schedule = localSchedule(localXml("<deviceconfig><system><hostname>FW-TANGO-04</hostname><timezone>Europe/Istanbul</timezone></system></deviceconfig>"));
        assertEquals("one-time", schedule.kind());
        assertEquals("Europe/Istanbul", schedule.timezone());
        assertTrue(schedule.timezoneKnown());
    }

    @Test void storedPaloAltoConfigurationWithoutAReadableTimezoneLeavesTheScheduleUnknown() {
        for (String deviceConfig : List.of("", "<deviceconfig><system><hostname>FW-TANGO-04</hostname></system></deviceconfig>",
                "<deviceconfig><system><timezone>Not/AZone</timezone></system></deviceconfig>",
                "<deviceconfig><system><timezone>+03:00</timezone></system></deviceconfig>")) {
            var schedule = localSchedule(localXml(deviceConfig));
            assertEquals("one-time", schedule.kind(), deviceConfig);
            assertEquals("UNKNOWN", schedule.timezone(), deviceConfig);
            assertFalse(schedule.timezoneKnown(), deviceConfig);
        }
    }

    @Test void onlyTheTimezoneOfTheDeviceConfigurationIsKept() {
        var document = PolicyXml.parse(new java.io.ByteArrayInputStream(
            "<config><devices><entry name='x'><deviceconfig><system><timezone>UTC</timezone><hostname>withheld</hostname></system><other>withheld</other></deviceconfig></entry></devices></config>"
                .getBytes(java.nio.charset.StandardCharsets.UTF_8)), true);
        assertEquals(1, PolicyXml.selectRelative(document.getDocumentElement(), "devices/entry/deviceconfig/system/timezone").size());
        assertTrue(PolicyXml.selectRelative(document.getDocumentElement(), "devices/entry/deviceconfig/system/hostname").isEmpty());
        assertTrue(PolicyXml.selectRelative(document.getDocumentElement(), "devices/entry/deviceconfig/other").isEmpty());
    }

    @Test void configuredZoneAcceptsOnlyAnIanaRegionId() {
        assertEquals(ZoneId.of("Europe/Istanbul"), PolicySnapshot.configuredZone(" Europe/Istanbul ").orElseThrow());
        for (String text : new String[]{null, "", "04", "+03:00", "GMT+3", "Turkey Standard Time", "europe/istanbul"})
            assertTrue(PolicySnapshot.configuredZone(text).isEmpty(), String.valueOf(text));
    }
}
