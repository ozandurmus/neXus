package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Upload;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * The gateway day calendar (amendment section 13): COVERED / UNKNOWN / NO_UPLOAD per gateway and day, the unattributable-row ratio per day,
 * and DEGRADED only against an installation setting. Days are built from the injected clock, never from literal dates.
 */
class RouLedgerCalendarTest {
    static final String POLICY = "pol-synth-1";
    final Clock clock = Clock.fixed(Instant.parse("2026-11-25T10:00:00Z"), ZoneOffset.UTC);
    final LocalDate today = LocalDate.now(clock);
    final InMemoryRouLedger ledger = new InMemoryRouLedger();
    final RouLedgerCalendar calendar = new RouLedgerCalendar(ledger, clock, ZoneOffset.UTC, OptionalDouble.empty());
    final List<Target> targets = List.of(new Target("device-2", "FW-TANGO-05", "vsys1", "IN_SYNC"), new Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC"),
        new Target("device-3", "FW-TANGO-06", "vsys1", "IN_SYNC"));

    void upload(String id, int daysAgo, List<String> gateways, long rows, long unattributable) {
        LocalDate day = today.minusDays(daysAgo);
        var u = new Upload(id, POLICY, day, gateways, "S1", "", "q1", "UTC", String.format("%064x", id.hashCode()), Instant.parse("2026-11-24T10:00:00Z"),
            rows, rows - unattributable, unattributable, 0, Map.of());
        ledger.putUpload("actor-synth", u, List.of(), List.of(), day); // the day itself is "today" of the write, so no day here is sealed
    }
    @SuppressWarnings("unchecked") static List<Map<String, Object>> days(Map<String, Object> out) { return (List<Map<String, Object>>) out.get("ledgerDays"); }
    @SuppressWarnings("unchecked") static List<String> words(Map<String, Object> day) { return (List<String>) day.get("gatewayWords"); }
    @SuppressWarnings("unchecked") static List<String> ids(Map<String, Object> out) { return ((List<Map<String, Object>>) out.get("gateways")).stream().map(g -> (String) g.get("deviceId")).toList(); }
    Map<String, Object> day(Map<String, Object> out, int daysAgo) { return days(out).stream().filter(d -> d.get("ledgerDay").equals(today.minusDays(daysAgo).toString())).findFirst().orElseThrow(); }

    @Test void aGatewayInOneOfTwoUploadsOfADayIsCoveredAndAGatewayInNoneIsUnknown() {
        upload("up-1", 2, List.of("device-1"), 100, 0);
        upload("up-2", 2, List.of("device-2"), 50, 0);
        var out = calendar.calendar(POLICY, targets, 35);
        assertEquals(List.of("device-1", "device-2", "device-3"), ids(out));
        // The word of each gateway follows the order of "gateways"; device-3 is in no upload of the day, so it is UNKNOWN, never covered.
        assertEquals(List.of("COVERED", "COVERED", "UNKNOWN"), words(day(out, 2)));
        assertEquals("UPLOADED", day(out, 2).get("dayState"));
        assertEquals(2, day(out, 2).get("uploads"));
        assertEquals(150L, day(out, 2).get("rows"));
    }

    @Test void aDayWithNoUploadIsNoUploadForEveryGatewayAndNeverUnknown() {
        upload("up-1", 2, List.of("device-1"), 10, 0);
        var out = calendar.calendar(POLICY, targets, 35);
        assertEquals(List.of("NO_UPLOAD", "NO_UPLOAD", "NO_UPLOAD"), words(day(out, 1)));
        assertEquals("NO_UPLOAD", day(out, 1).get("dayState"));
        assertEquals(0, day(out, 1).get("uploads"));
        assertNull(day(out, 1).get("unattributableRatio"));
        assertEquals("NOT_MEASURED", day(out, 1).get("dayQuality"));
        assertEquals(1, out.get("daysHeld"));
    }

    @Test void theWindowIsNDaysNewestFirstEndingToday() {
        var out = calendar.calendar(POLICY, targets, 35);
        assertEquals(35, days(out).size());
        assertEquals(today.toString(), days(out).get(0).get("ledgerDay"));
        assertEquals(today.minusDays(34).toString(), days(out).get(34).get("ledgerDay"));
        assertEquals(true, days(out).get(0).get("open"));
        assertEquals(false, days(out).get(1).get("open"));
        assertEquals(RouLedgerCalendar.DEFAULT_DAYS, RouLedgerCalendar.clampDays(null));
        assertEquals(90, RouLedgerCalendar.clampDays(500));
        assertEquals(1, RouLedgerCalendar.clampDays(0));
        assertEquals(90, calendar.calendar(POLICY, targets, 90).get("daysRequested"));
        // A day older than the window is not read into it.
        upload("up-old", 40, List.of("device-1"), 10, 0);
        assertEquals(0, calendar.calendar(POLICY, targets, 35).get("daysHeld"));
        assertEquals(1, calendar.calendar(POLICY, targets, 60).get("daysHeld"));
    }

    @Test void theRatioIsTheTwoCountsDividedAndAbsentWhenThereAreNoRows() {
        upload("up-1", 3, List.of("device-1"), 200, 50);
        upload("up-2", 3, List.of("device-2"), 200, 0);
        upload("up-3", 4, List.of("device-1"), 0, 0);
        var out = calendar.calendar(POLICY, targets, 35);
        assertEquals(400L, day(out, 3).get("rows"));
        assertEquals(50L, day(out, 3).get("unattributableRows"));
        assertEquals(0.125, (Double) day(out, 3).get("unattributableRatio"), 1e-12);
        assertEquals("MEASURED", day(out, 3).get("dayQuality"));
        // A day whose uploads hold no row has no ratio: not 0 %.
        assertEquals("UPLOADED", day(out, 4).get("dayState"));
        assertNull(day(out, 4).get("unattributableRatio"));
        assertEquals("NOT_MEASURED", day(out, 4).get("dayQuality"));
    }

    @Test void noDayIsDegradedWithoutAnInstallationSettingEvenAtAHighRatio() {
        upload("up-1", 1, List.of("device-1"), 100, 100);
        var out = calendar.calendar(POLICY, targets, 35);
        assertEquals(1.0, (Double) day(out, 1).get("unattributableRatio"), 1e-12);
        assertEquals("MEASURED", day(out, 1).get("dayQuality"));
        assertNull(out.get("degradedAboveRatio"));
        for (var d : days(out)) assertFalse("DEGRADED".equals(d.get("dayQuality")));
    }

    @Test void aDayAboveAnExistingSettingIsDegradedAndOneAtOrBelowIsNot() {
        var withSetting = new RouLedgerCalendar(ledger, clock, ZoneOffset.UTC, OptionalDouble.of(0.1));
        upload("up-1", 1, List.of("device-1"), 100, 11);
        upload("up-2", 2, List.of("device-1"), 100, 10);
        var out = withSetting.calendar(POLICY, targets, 35);
        assertEquals("DEGRADED", day(out, 1).get("dayQuality"));
        assertEquals("MEASURED", day(out, 2).get("dayQuality"));
        assertEquals(0.1, (Double) out.get("degradedAboveRatio"), 1e-12);
    }

    @Test void theDayWordFollowsTheSettingReadAtEachAnswerAndStaysMeasuredAtTheDefault() {
        int[] toleranceBp = {0};
        var live = new RouLedgerCalendar(ledger, clock, ZoneOffset.UTC, () -> toleranceBp[0] > 0
            ? OptionalDouble.of(toleranceBp[0] / 10_000.0) : OptionalDouble.empty());
        upload("up-1", 1, List.of("device-1"), 400, 1);
        assertEquals("MEASURED", day(live.calendar(POLICY, targets, 35), 1).get("dayQuality"), "at the default the measured ratio is shown, no verdict");
        toleranceBp[0] = 20;
        assertEquals("DEGRADED", day(live.calendar(POLICY, targets, 35), 1).get("dayQuality"), "0.25 % is above 0.2 %");
        toleranceBp[0] = 25;
        assertEquals("MEASURED", day(live.calendar(POLICY, targets, 35), 1).get("dayQuality"), "exactly at the tolerance is not above it");
    }

    @Test void aSealedDayIsStillListedWithItsGateways() {
        LocalDate day = today.minusDays(RouLedgerCalendar.MAX_DAYS - 1);
        var u = new Upload("up-sealed", POLICY, day, List.of("device-2"), "S1", "", "q1", "UTC", "0".repeat(64), Instant.parse("2026-10-01T10:00:00Z"), 20, 20, 0, 0, Map.of());
        ledger.uploads.put("up-sealed", new InMemoryRouLedger.Held(u, "SEALED", List.of(), u.gatewaySet()));
        var out = calendar.calendar(POLICY, targets, 90);
        var sealed = day(out, RouLedgerCalendar.MAX_DAYS - 1);
        assertEquals(true, sealed.get("sealed"));
        assertEquals(List.of("UNKNOWN", "COVERED", "UNKNOWN"), words(sealed));
    }

    @Test void gatewaysAreOneEntryPerDeviceAndCappedWithTheRemainderCounted() {
        List<Target> many = new ArrayList<>();
        for (int i = 0; i < 53; i++) many.add(new Target(String.format("device-%03d", i), String.format("FW-%03d", i), "vsys1", "IN_SYNC"));
        many.add(new Target("device-000", "FW-000", "vsys2", "IN_SYNC"));
        many.add(new Target("", "FW-NONE", "vsys1", "IN_SYNC"));
        var out = calendar.calendar(POLICY, many, 35);
        assertEquals(RouLedgerCalendar.MAX_GATEWAYS, ids(out).size());
        assertEquals(53, out.get("gatewayCount"));
        assertEquals(3, out.get("moreGateways"));
        assertEquals(RouLedgerCalendar.MAX_GATEWAYS, words(days(out).get(0)).size());
    }

    @Test void theAnswerCarriesNoGatewayLogValueAliasOrDigest() {
        ledger.aliases.add(new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias("alias-0001", POLICY, "GW-LOG-1", "device-1", "actor", null));
        upload("up-1", 1, List.of("device-1"), 10, 1);
        String text = calendar.calendar(POLICY, targets, 35).toString();
        assertFalse(text.contains("GW-LOG-1")); assertFalse(text.contains("alias-0001")); assertFalse(text.contains("up-1"));
        assertTrue(text.contains("device-1"));
    }
}
