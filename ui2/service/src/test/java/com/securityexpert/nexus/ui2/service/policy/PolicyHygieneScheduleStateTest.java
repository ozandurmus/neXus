package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.export.CsvGuardCases;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * A Hygiene row of class expired (ended or expiring), or whose time status is unknown, carries the rule's stored schedules and the
 * state of each at the request's one instant; the CSV ends with the end and the state of each schedule. Every instant is pinned
 * (the schedule clock hook or the instant parameter); no test reads the wall clock. Synthetic names and addresses only.
 */
class PolicyHygieneScheduleStateTest {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String OLD_HEADER = "Rule,Number,Class,Severity,Evidence,Covering rule,Counter window,Hit source,Collected at,Time status,Expiring";
    private static final String MARGIN = " (time zone unknown, ended only once 26 h have passed)";
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private static String local(Duration fromNow) { return NOW.plus(fromNow).toString().replace("Z", "").substring(0, 16); }   // yyyy-MM-ddTHH:mm
    private static PolicySchedule until(Duration fromNow) { return new PolicySchedule("one-time", "2026-01-01T00:00", local(fromNow), List.of(), "UTC", true); }
    private static PolicySchedule unknownZoneUntil(Duration fromNow) { return new PolicySchedule("one-time", null, local(fromNow), List.of(), "UTC", false); }
    private static final PolicySchedule RECURRING = new PolicySchedule("recurring", null, null,
        List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", true);

    /** One rule per case, each on its own host so no rule shadows another. */
    private static PolicySnapshot panSnapshot() {
        var objects = PolicyHygieneTest.objects();
        Map<String, PolicySchedule> schedules = new LinkedHashMap<>();
        schedules.put("ended", until(Duration.ofDays(-2)));
        schedules.put("soon", until(Duration.ofDays(3)));
        schedules.put("far", until(Duration.ofDays(100)));
        schedules.put("zone27h", unknownZoneUntil(Duration.ofHours(-27)));
        schedules.put("zone12h", unknownZoneUntil(Duration.ofHours(-12)));
        schedules.put("rec", RECURRING);
        schedules.forEach((id, schedule) -> objects.put(id, new PolicyObject(id, "OBJ-TIME-" + id, "schedule", List.of(), List.of(), "RESOLVED", schedule)));
        List<Rule> rules = new ArrayList<>();
        // number, schedules, enabled
        Object[][] cases = {{1, List.of("ended"), true}, {2, List.of("soon"), true}, {3, List.of("zone27h"), true}, {4, List.of("zone12h"), true},
            {5, List.of("far"), false}, {6, List.of("rec"), false}, {7, List.of(), false}, {8, List.of("ended", "soon"), true}};
        for (Object[] c : cases) {
            int number = (Integer) c[0];
            objects.put("h" + number, PolicyHygieneTest.object("h" + number, "address", "ipv4-address: 192.0.2." + (10 + number)));
            @SuppressWarnings("unchecked") List<String> refs = (List<String>) c[1];
            Map<String, List<String>> extras = new HashMap<>(Map.of("from", List.of("any"), "to", List.of("any")));
            if (!refs.isEmpty()) extras.put("schedule", refs);
            rules.add(new Rule("r" + number, "uuid-r" + number, number, "OBJ-RULE-0" + number, (Boolean) c[2], PolicyHygieneTest.cell("h" + number),
                PolicyHygieneTest.cell("any"), PolicyHygieneTest.cell("port"), PolicyHygieneTest.cell("any"), "allow", "Log", "", extras));
        }
        return PolicyHygieneTest.snapshot(rules, objects);
    }

    private PolicyQueryService service(Instant clockAt) {
        return new PolicyQueryService(mock(TransactionBoundary.class), MAPPER, names, null, ips, Clock.fixed(clockAt, ZoneOffset.UTC));
    }

    /** Every hygiene row of the snapshot by rule id, over the default view and the classes the default view leaves out. */
    private Map<String, JsonNode> rows(PolicyQueryService service, PolicySnapshot snapshot, boolean masked) {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        for (String cls : List.of("", "expired", "unknown", "disabled")) {
            Object body = service.hygiene(snapshot, 0, cls, "", 90).body();
            JsonNode tree = MAPPER.valueToTree(masked ? PolicyPrivacy.mask(body, "", names, ips) : body);
            for (JsonNode row : tree.path("rows")) out.putIfAbsent(row.path("ruleId").asText(), row);
        }
        return out;
    }
    private static List<String> states(JsonNode row) {
        List<String> out = new ArrayList<>();
        row.path("scheduleStates").forEach(s -> out.add(s.path("status").asText()));
        return out;
    }

    private JsonNode row(String id) {
        var rows = rows(service(NOW), panSnapshot(), false);
        assertTrue(rows.containsKey(id), "row " + id + " is listed");
        return rows.get(id);
    }
    @Test void anEndedScheduleRowCarriesItsScheduleAndTheInstant() {
        var ended = row("r1");
        assertEquals(1, ended.path("schedules").size());
        assertEquals("one-time", ended.path("schedules").get(0).path("kind").asText());
        assertEquals(List.of("expired"), states(ended));
        assertEquals(NOW.toString(), ended.path("scheduleStates").get(0).path("asOf").asText());
        assertEquals(14, ended.path("scheduleStates").get(0).path("expiringHorizonDays").asInt());
    }
    @Test void anExpiringScheduleRowIsActiveWithDaysLeft() {
        var soon = row("r2");
        assertEquals(List.of("active"), states(soon));
        assertTrue(soon.path("scheduleStates").get(0).path("expiring").asBoolean());
        assertEquals(3, soon.path("scheduleStates").get(0).path("daysLeft").asInt());
    }
    @Test void anUnknownZoneScheduleIsExpiredOnlyAfterTheMargin() {
        assertEquals(List.of("expired"), states(row("r3")));
        assertFalse(row("r3").path("scheduleStates").get(0).path("timezoneKnown").asBoolean());
    }
    @Test void anUnknownZoneScheduleInsideTheMarginIsUnknownNeverExpired() {
        var inside = row("r4");
        assertEquals(List.of("unknown"), states(inside));
        assertFalse(inside.path("scheduleStates").get(0).path("timezoneKnown").asBoolean());
    }
    @Test void twoAlternativesGiveOneEntryEachInTheRulesOrder() {
        assertEquals(2, row("r8").path("schedules").size());
        assertEquals(List.of("expired", "active"), states(row("r8")));
    }

    @Test void theAnswerNamesTheInstantAndOtherClassesCarryNoScheduleKeys() {
        var service = service(NOW);
        var snapshot = panSnapshot();
        var body = MAPPER.valueToTree(service.hygiene(snapshot, 0, "", "", 90).body());
        assertEquals(NOW.toString(), body.path("schedulesAsOf").asText());
        var rows = rows(service, snapshot, false);
        for (String disabledOnly : List.of("r5", "r6", "r7")) {
            assertTrue(rows.containsKey(disabledOnly), disabledOnly);
            assertFalse(rows.get(disabledOnly).has("schedules"), disabledOnly + " is not an expired or unknown-time row");
            assertFalse(rows.get(disabledOnly).has("scheduleStates"), disabledOnly);
        }
    }

    @Test void theStateIsEvaluatedAtTheGivenInstantNeverTheCachedAssessmentOrTheClock() {
        // The clock is ten years away; the instant parameter is the request's instant and is the only one the answer uses.
        var service = service(NOW.plus(Duration.ofDays(3650)));
        var snapshot = panSnapshot();
        var body = MAPPER.valueToTree(service.hygiene(snapshot, 0, "", "", 90, NOW).body());
        assertEquals(NOW.toString(), body.path("schedulesAsOf").asText());
        JsonNode soon = null;
        for (JsonNode row : body.path("rows")) if (row.path("ruleId").asText().equals("r2")) soon = row;
        assertNotNull(soon);
        assertEquals("active", soon.path("scheduleStates").get(0).path("status").asText());
        assertEquals(NOW.toString(), soon.path("scheduleStates").get(0).path("asOf").asText());
        // The same cached analysis, asked 40 days later: the schedule has ended and the state says so (the cached timeStatus said active).
        var later = NOW.plus(Duration.ofDays(40));
        var laterBody = MAPPER.valueToTree(service.hygiene(snapshot, 0, "", "", 90, later).body());
        assertEquals(later.toString(), laterBody.path("schedulesAsOf").asText());
        for (JsonNode row : laterBody.path("rows")) if (row.path("ruleId").asText().equals("r2")) {
            assertEquals("expired", row.path("scheduleStates").get(0).path("status").asText());
            assertEquals(later.toString(), row.path("scheduleStates").get(0).path("asOf").asText());
        }
    }

    @Test void aMaskedAnswerPassesTheClosedStateWordsAndTheInstantAndNothingElse() {
        var service = service(NOW);
        var rows = rows(service, panSnapshot(), true);
        var soon = rows.get("r2");
        assertEquals(List.of("active"), states(soon));
        var state = soon.path("scheduleStates").get(0);
        assertTrue(state.path("expiring").asBoolean());
        assertEquals(3, state.path("daysLeft").asInt());
        assertEquals(NOW.toString(), state.path("asOf").asText());
        assertEquals("one-time", soon.path("schedules").get(0).path("kind").asText());
        assertFalse(soon.toString().contains("OBJ-TIME"), "no schedule object name leaves for a masked caller");
        var body = MAPPER.valueToTree(PolicyPrivacy.mask(service.hygiene(panSnapshot(), 0, "", "", 90).body(), "", names, ips));
        assertEquals(NOW.toString(), body.path("schedulesAsOf").asText());
    }

    private static List<List<String>> csv(PolicyQueryService service, PolicySnapshot snapshot, boolean masked) {
        return CsvGuardCases.readRecords(new String(service.hygieneCsv(snapshot, "", "", 90, masked), StandardCharsets.UTF_8));
    }
    private static Map<String, List<String>> byNumber(List<List<String>> rows) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        rows.stream().skip(1).forEach(r -> out.putIfAbsent(r.get(1), r));
        return out;
    }

    private List<String> scheduleCells(String number, boolean masked) {
        var service = service(NOW);
        var row = byNumber(csv(service, panSnapshot(), masked)).get(number);
        assertNotNull(row, "csv row of rule " + number);
        assertEquals(17, row.size());
        return row.subList(11, 13);
    }
    /** The four judgement cells: days left, time zone known, evaluated at, recurring. */
    private List<String> judgementCells(String number, boolean masked) {
        var row = byNumber(csv(service(NOW), panSnapshot(), masked)).get(number);
        assertNotNull(row, "csv row of rule " + number);
        return row.subList(13, 17);
    }
    @Test void theCsvHeaderKeepsTheOldColumnsAndAppendsSix() {
        for (boolean masked : new boolean[] {false, true}) {
            var rows = csv(service(NOW), panSnapshot(), masked);
            assertEquals(OLD_HEADER + ",Schedule end,Schedule state,Schedule days left,Schedule time zone known,Schedule evaluated at,Schedule recurring", String.join(",", rows.get(0)));
            assertEquals(17, rows.get(0).size());
            assertTrue(rows.stream().allMatch(r -> r.size() == 17));
        }
    }
    @Test void judgementEndedScheduleHasNoDaysLeft() { assertEquals(List.of("", "YES", NOW.toString(), "NO"), judgementCells("1", false)); }
    @Test void judgementExpiringScheduleSaysDaysLeft() { assertEquals(List.of("3", "YES", NOW.toString(), "NO"), judgementCells("2", false)); }
    @Test void judgementUnknownZoneSaysNo() {
        assertEquals(List.of("", "NO", NOW.toString(), "NO"), judgementCells("3", false));
        assertEquals(List.of("", "NO", NOW.toString(), "NO"), judgementCells("4", false));
    }
    @Test void judgementRecurringScheduleSaysYes() { assertEquals(List.of("", "YES", NOW.toString(), "YES"), judgementCells("6", false)); }
    @Test void judgementRuleWithoutScheduleHasFourEmptyCells() { assertEquals(List.of("", "", "", ""), judgementCells("7", false)); }
    @Test void judgementTwoSchedulesAreJoinedWithTheRulesCsvSeparator() { assertEquals(List.of(" | 3", "YES | YES", NOW.toString(), "NO | NO"), judgementCells("8", false)); }
    @Test void judgementInstantIsTheSameOnEveryRowAndAMaskedCallerGetsTheSameCells() {
        var plain = csv(service(NOW), panSnapshot(), false);
        var masked = csv(service(NOW), panSnapshot(), true);
        assertEquals(plain.size(), masked.size());
        for (int i = 1; i < plain.size(); i++) {
            assertEquals(plain.get(i).subList(13, 17), masked.get(i).subList(13, 17));
            var asOf = plain.get(i).get(15);
            assertTrue(asOf.isEmpty() || asOf.equals(NOW.toString()));
        }
    }
    @Test void judgementWithoutAStateSaysUnknownNeverAGuess() {
        var cells = PolicyRulesCsv.scheduleCells(List.<Map<String, Object>>of(), 1);
        assertEquals(List.of("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"), List.of(cells));
    }
    @Test void theFirstThirteenColumnsAreUnchangedOnAPinnedLine() {
        var row = byNumber(csv(service(NOW), panSnapshot(), false)).get("2");
        assertEquals("Expiring within 14 days", row.get(12));
        assertEquals("4 Dec 2026", row.get(11));
        assertEquals("2", row.get(1));
    }
    @Test void csvEndedSchedule() { for (boolean m : new boolean[] {false, true}) assertEquals(List.of("29 Nov 2026", "Ended"), scheduleCells("1", m)); }
    @Test void csvExpiringSchedule() { assertEquals(List.of("4 Dec 2026", "Expiring within 14 days"), scheduleCells("2", false)); }
    @Test void csvUnknownZoneAfterTheMargin() { assertEquals(List.of("30 Nov 2026" + MARGIN, "Ended"), scheduleCells("3", false)); }
    @Test void csvUnknownZoneInsideTheMarginIsUnknownNeverEnded() { assertEquals(List.of("1 Dec 2026" + MARGIN, PolicyInsights.SCHEDULE_UNKNOWN_WORD), scheduleCells("4", false)); }
    @Test void csvActiveSchedule() { assertEquals(List.of("11 Mar 2027", "Active"), scheduleCells("5", false)); }
    @Test void csvRecurringScheduleHasNoEnd() { assertEquals(List.of(PolicyHygieneScheduleWords.NO_END, "Active · recurring"), scheduleCells("6", false)); }
    @Test void csvRuleWithoutScheduleHasEmptyCells() { assertEquals(List.of("", ""), scheduleCells("7", false)); }
    @Test void csvTwoSchedulesAreJoined() { assertEquals(List.of("29 Nov 2026; 4 Dec 2026", "Ended; Expiring within 14 days"), scheduleCells("8", false)); }
    @Test void csvOldTimeColumnsKeepTheirPlaceAndValue() {
        var service = service(NOW);
        var snapshot = panSnapshot();
        var analysis = service.analysis(snapshot, 90, NOW);
        for (var row : csv(service, snapshot, false).subList(1, csv(service, snapshot, false).size())) {
            var assessment = analysis.rules().get("r" + row.get(1));
            assertEquals(assessment.timeStatus(), row.get(9));
            assertEquals(String.valueOf(assessment.expiring()), row.get(10));
        }
    }

    @Test void theCsvInstantIsTheParameterNotTheClock() {
        var service = service(NOW.plus(Duration.ofDays(3650)));
        var snapshot = panSnapshot();
        var rows = byNumber(CsvGuardCases.readRecords(new String(service.hygieneCsv(snapshot, "", "", 90, false, NOW), StandardCharsets.UTF_8)));
        assertEquals("Expiring within 14 days", rows.get("2").get(12));
        assertEquals(NOW.toString(), rows.get("2").get(15));
        var later = byNumber(CsvGuardCases.readRecords(new String(service.hygieneCsv(snapshot, "", "", 90, false, NOW.plus(Duration.ofDays(40))), StandardCharsets.UTF_8)));
        assertEquals("Ended", later.get("2").get(12));
        assertEquals(NOW.plus(Duration.ofDays(40)).toString(), later.get("2").get(15));
    }

    @Test void aCheckPointTimeObjectResolvedFromTheInventoryShowsItsScheduleAndUnknownIsNeverEndedOrActive() {
        var snapshot = PolicyRulesJoinedTimeFilterTest.snapshot();
        var index = PolicyRulesJoinedTimeFilterTest.index(snapshot);
        var service = new PolicyQueryService(mock(TransactionBoundary.class), MAPPER, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));
        service.setInventoryIndexSource(s -> index);
        var rows = rows(service, snapshot, false);
        var day = DateTimeFormatter.ofPattern("d MMM uuuu", Locale.ENGLISH).withZone(ZoneOffset.UTC);
        // Rule 1: time object t1 ended 100 days ago, joined from the inventory.
        assertTrue(rows.containsKey("r1"));
        assertEquals(List.of("expired"), states(rows.get("r1")));
        // Rule 4: t4 ends in five days, active and expiring.
        assertTrue(rows.containsKey("r4"));
        assertEquals(List.of("active"), states(rows.get("r4")));
        assertTrue(rows.get("r4").path("scheduleStates").get(0).path("expiring").asBoolean());
        // Rule 8: t8 has an unknown zone and ends in six hours: not provable, never active.
        assertTrue(rows.containsKey("r8"));
        assertEquals(List.of("unknown"), states(rows.get("r8")));
        assertEquals("ZONE_UNKNOWN", rows.get("r8").path("scheduleStates").get(0).path("statusBasis").asText());
        // Rules 6 and 7 (unreadable schedule, no inventory row): whatever is shown for them is never active or expired.
        for (String id : List.of("r6", "r7")) if (rows.containsKey(id)) for (String status : states(rows.get(id))) assertEquals("unknown", status);
        var csv = byNumber(CsvGuardCases.readRecords(new String(service.hygieneCsv(snapshot, "", "", 90, false), StandardCharsets.UTF_8)));
        assertEquals(day.format(NOW.minus(Duration.ofDays(100))), csv.get("1").get(11));
        assertEquals("Ended", csv.get("1").get(12));
        assertEquals(day.format(NOW.plus(Duration.ofDays(5))), csv.get("4").get(11));
        assertEquals("Expiring within 14 days", csv.get("4").get(12));
        assertEquals("UNKNOWN: time zone not stored", csv.get("8").get(12));
        assertTrue(csv.get("8").get(11).endsWith(MARGIN));
    }

    private static final PolicySchedule.Window OUTSIDE_NOW = new PolicySchedule.Window(List.of(), List.of(), "01:00", "02:00");   // NOW is 12:00 UTC
    private static final PolicySchedule RECURRING_OUTSIDE = new PolicySchedule("recurring", null, null, List.of(OUTSIDE_NOW), "UTC", true);
    private static final PolicySchedule.Window ALL_DAY = new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59");
    private static PolicySchedule recurringUntil(Duration fromNow) { return new PolicySchedule("recurring", null, local(fromNow), List.of(ALL_DAY), "UTC", true); }
    private static PolicySchedule oneTimeFrom(Duration start, Duration end) { return new PolicySchedule("one-time", local(start), local(end), List.of(), "UTC", true); }
    private static String word(PolicySchedule schedule) { return PolicyHygieneScheduleWords.stateWord(PolicyScheduleState.of(schedule, NOW)); }

    @Test void aRecurringActiveScheduleReadsActiveRecurring() { assertEquals("Active · recurring", word(RECURRING)); }
    @Test void aRecurringScheduleOutsideItsWindowIsNotActiveNowNeverNotYetActive() {
        assertEquals("Not active now (outside its window) · recurring", word(RECURRING_OUTSIDE));
    }
    @Test void aOneTimeUpcomingScheduleStillReadsNotYetActiveAndOneTimeActiveHasNoSuffix() {
        assertEquals("Not yet active", word(oneTimeFrom(Duration.ofDays(1), Duration.ofDays(100))));
        assertEquals("Active", word(until(Duration.ofDays(100))));
    }
    @Test void aRecurringEndedScheduleReadsEndedRecurring() { assertEquals("Ended · recurring", word(recurringUntil(Duration.ofDays(-2)))); }
    @Test void aRecurringExpiringScheduleKeepsItsHorizonWordAndGetsTheSuffix() {
        assertEquals("Expiring within 14 days · recurring", word(recurringUntil(Duration.ofDays(3))));
    }
    @Test void anUnreadableOrAbsentRecurringFactChangesNothing() {
        assertEquals(PolicyInsights.SCHEDULE_UNKNOWN_WORD, word(PolicySchedule.unknown()));
        Map<String, Object> state = new LinkedHashMap<>(PolicyScheduleState.of(RECURRING_OUTSIDE, NOW));
        state.put("recurring", null);
        assertEquals("Not yet active", PolicyHygieneScheduleWords.stateWord(state));
        state.remove("recurring");
        assertEquals("Not yet active", PolicyHygieneScheduleWords.stateWord(state));
        state.put("status", "active");
        assertEquals("Active", PolicyHygieneScheduleWords.stateWord(state));
        state.put("recurring", Boolean.FALSE);
        assertEquals("Active", PolicyHygieneScheduleWords.stateWord(state));
    }
    @Test void theZoneUnknownWordIsUnchangedForARecurringSchedule() {
        var nozone = new PolicySchedule("recurring", null, null, List.of(OUTSIDE_NOW), "UTC", false);
        var state = PolicyScheduleState.of(nozone, NOW);
        assertEquals(PolicyScheduleState.ZONE_UNKNOWN, state.get("statusBasis"));
        assertEquals("UNKNOWN: time zone not stored", PolicyHygieneScheduleWords.stateWord(state));
    }
    @Test void twoAlternativesRecurringAndOneTimeAreJoinedInScheduleOrder() {
        var states = List.of(PolicyScheduleState.of(RECURRING_OUTSIDE, NOW), PolicyScheduleState.of(oneTimeFrom(Duration.ofDays(1), Duration.ofDays(100)), NOW));
        assertEquals("Not active now (outside its window) · recurring; Not yet active", PolicyHygieneScheduleWords.stateCell(states));
        assertEquals("Not yet active; Not active now (outside its window) · recurring", PolicyHygieneScheduleWords.stateCell(List.of(states.get(1), states.get(0))));
    }
}
