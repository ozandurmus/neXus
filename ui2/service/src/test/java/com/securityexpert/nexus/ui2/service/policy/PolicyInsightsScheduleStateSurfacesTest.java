package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * I9 schedule state on the operator surfaces: the insights CSV ends with "Schedule state" and "Schedule end" in words (no wire
 * name), empty for every other type, the same for a masked caller; the page and the detail carry the instant the schedules were
 * evaluated at. The clock is injected; every date is built from one fixed instant. Synthetic fixtures only.
 */
class PolicyInsightsScheduleStateSurfacesTest {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private PolicyQueryService query(int horizonDays) {
        var service = new PolicyQueryService(mock(TransactionBoundary.class), MAPPER, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));
        service.setExpiringHorizon(() -> Duration.ofDays(horizonDays));
        return service;
    }
    private static String ends(Duration fromNow) {
        return NOW.plus(fromNow).toString().replace("Z", "").substring(0, 16);
    }
    private static PolicyObject time(String id, PolicySchedule schedule) {
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    private static PolicySchedule until(Duration fromNow, boolean zoneKnown) {
        return new PolicySchedule("one-time", "2026-01-01T00:00", ends(fromNow), List.of(), zoneKnown ? "UTC" : null, zoneKnown);
    }
    /** r-a ended 3 days ago (zone known), r-b ends in 20 days (zone unknown), r-c has an incomplete schedule, r-e has no schedule. */
    private static PolicySnapshot snapshot() {
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        objects.put("t-a", time("t-a", until(Duration.ofDays(-3), true)));
        objects.put("t-b", time("t-b", until(Duration.ofDays(20), false)));
        objects.put("t-c", time("t-c", PolicySchedule.unknown()));
        Rule a = edit(cp("r-a", 1, "Accept", "host", "any"), cell("host"), Map.of("time", List.of("t-a")));
        Rule b = edit(cp("r-b", 2, "Drop", "net", "any"), cell("net"), Map.of("time", List.of("t-b")));
        Rule c = edit(cp("r-c", 3, "Accept", "any", "any"), cell("any"), Map.of("time", List.of("t-c")));
        Rule e = PolicyInsightsTest.withHits(cp("r-e", 4, "Accept", "net", "any"), 0L, null);
        var base = cpSnapshot(new Section("sec-time", "SEC-ALPHA-01", "CP access layer", null, List.of(a, b, c, e)));
        return new PolicySnapshot(base.metadata(), base.sections(), objects);
    }

    private static final Pattern CELL = Pattern.compile("\"((?:[^\"]|\"\")*)\"");
    private static List<String> cells(String line) {
        List<String> out = new ArrayList<>();
        Matcher m = CELL.matcher(line);
        while (m.find()) out.add(m.group(1).replace("\"\"", "\""));
        return out;
    }
    private static List<List<String>> rows(byte[] csv) {
        List<List<String>> out = new ArrayList<>();
        String[] lines = new String(csv, StandardCharsets.UTF_8).split("\r\n");
        out.add(List.of(lines[0].split(",")));   // the header row is not quoted
        for (int i = 1; i < lines.length; i++) out.add(cells(lines[i]));
        return out;
    }
    private static String header(byte[] csv) { return new String(csv, StandardCharsets.UTF_8).split("\r\n")[0]; }

    @Test void theCsvHeaderCarriesTheTwoScheduleColumnsThenTheTwoObjectColumnsAndKeepsTheOldOnesInOrder() {
        assertEquals("Insight id,Type,Evidence grade,Can be raised to,Needs,Scope,Rule numbers,Rule names,Rule ids,Rule roles,Object ids,Caveats,Evidence,Schedule state,Schedule end,Object scope,Evidence collected,Seen in logs state,Seen in logs last day (UTC),Covered log days,Hits,Last hit,Install-on,Comment preview\r\n",
            PolicyQueryService.INSIGHTS_CSV_HEADER);
        assertEquals(PolicyQueryService.INSIGHTS_CSV_HEADER.strip(), header(query(30).insightsCsv(snapshot(), "", "", 90, false)));
    }

    @Test void anI9RowSaysTheStateAndTheEndInWordsAndEveryOtherRowLeavesBothCellsEmpty() {
        var rows = rows(query(30).insightsCsv(snapshot(), "", "", 90, false));
        int state = rows.get(0).indexOf("Schedule state"), end = rows.get(0).indexOf("Schedule end");
        assertEquals(rows.get(0).size() - 11, state);
        assertEquals(rows.get(0).size() - 10, end);
        int scope = rows.get(0).indexOf("Object scope"), collected = rows.get(0).indexOf("Evidence collected");
        assertEquals(rows.get(0).size() - 9, scope);
        assertEquals(rows.get(0).size() - 8, collected);
        Map<String, List<String>> byRule = new LinkedHashMap<>();
        int i9 = 0, other = 0;
        for (var row : rows.subList(1, rows.size())) {
            assertEquals(rows.get(0).size(), row.size(), "every row has every column");
            assertEquals("", row.get(scope), "a Check Point row carries no object scope: " + row.get(1));
            assertEquals("", row.get(collected), "a Check Point row carries no evidence age: " + row.get(1));
            if ("I9".equals(row.get(1))) { i9++; byRule.put(row.get(8), row); }
            else { other++; assertEquals("", row.get(state), "no schedule state for " + row.get(1)); assertEquals("", row.get(end)); }
        }
        assertEquals(3, i9);
        assertTrue(other >= 1, "the fixture carries a non-I9 insight");
        assertEquals("Ended", byRule.get("r-a").get(state));
        assertEquals("28 Nov 2026", byRule.get("r-a").get(end), "a known zone adds no zone word");
        assertEquals("Expiring within 30 days", byRule.get("r-b").get(state), "the horizon is the one the stored counter carries");
        assertEquals("21 Dec 2026 (time zone unknown, ended only once 26 h have passed)", byRule.get("r-b").get(end));
        assertEquals("UNKNOWN: not collected or end not provable", byRule.get("r-c").get(state));
        assertEquals("", byRule.get("r-c").get(end), "no end is claimed for an incomplete schedule");
        String text = new String(query(30).insightsCsv(snapshot(), "", "", 90, false), StandardCharsets.UTF_8);
        for (String wire : List.of("EXPIRED", "EXPIRING_14D", "SCHEDULE_UNKNOWN")) assertFalse(text.contains("\"" + wire + "\""), "no wire name in a cell: " + wire);
    }

    @Test void aMaskedCallerGetsTheSameTwoColumnsAsTheUnmaskedOne() {
        var service = query(30);
        var raw = rows(service.insightsCsv(snapshot(), "", "", 90, false));
        var masked = rows(service.insightsCsv(snapshot(), "", "", 90, true));
        assertEquals(raw.size(), masked.size());
        int state = raw.get(0).indexOf("Schedule state"), end = raw.get(0).indexOf("Schedule end");
        for (int i = 1; i < raw.size(); i++) {
            assertEquals(raw.get(i).get(state), masked.get(i).get(state), "state of row " + i);
            assertEquals(raw.get(i).get(end), masked.get(i).get(end), "end of row " + i);
        }
        // Nothing the JSON list does not carry: the cells are derived from the masked counter of the list itself.
        JsonNode list = MAPPER.valueToTree(PolicyPrivacy.mask(MAPPER.convertValue(service.insights(snapshot(), 0, "I9", "", 90).body(), Map.class), "", names, ips));
        for (JsonNode insight : list.path("insights")) {
            var counter = MAPPER.convertValue(insight.path("counter"), Map.class);
            String expected = PolicyInsights.scheduleStateWord("I9", counter);
            assertTrue(masked.stream().anyMatch(row -> row.get(state).equals(expected)), expected);
        }
    }

    @Test void theWordsNeverPrintTheCurrentSettingForAStoredCounter() {
        // A stored expiring counter without a horizon (an older row) says "Expiring" and no number; an unreadable sub-kind reads as unknown.
        assertEquals("Expiring", PolicyInsights.scheduleStateWord("I9", Map.of("scheduleSubKind", PolicyInsights.EXPIRING_14D)));
        assertEquals("Expiring within 1 day", PolicyInsights.scheduleStateWord("I9", Map.of("scheduleSubKind", PolicyInsights.EXPIRING_14D, "expiringHorizonDays", 1)));
        assertEquals("Expiring", PolicyInsights.scheduleStateWord("I9", Map.of("scheduleSubKind", PolicyInsights.EXPIRING_14D, "expiringHorizonDays", 400)));
        assertEquals(PolicyInsights.SCHEDULE_UNKNOWN_WORD, PolicyInsights.scheduleStateWord("I9", Map.of("scheduleSubKind", "LEAK")));
        assertEquals("", PolicyInsights.scheduleStateWord("I10", Map.of("scheduleSubKind", PolicyInsights.EXPIRED)));
        assertEquals("", PolicyInsights.scheduleEndWord("I9", Map.of("scheduleEnd", "not a date")));
        assertEquals("1 Dec 2026 (time zone unknown)", PolicyInsights.scheduleEndWord("I9", Map.of("scheduleEnd", "2026-12-01T00:00:00Z", "timezoneKnown", false)));
    }

    @Test void theInsightPageAndTheDetailNameTheInstantTheSchedulesWereEvaluatedAt() {
        var service = query(30);
        var snapshot = snapshot();
        var page = MAPPER.valueToTree(service.insights(snapshot, 0, "I9", "", 90).body());
        assertEquals(NOW.toString(), page.path("schedulesAsOf").asText(), "the injected clock's instant, never the reply's wall clock");
        String id = page.path("insights").get(0).path("insightId").asText();
        var detail = MAPPER.valueToTree(service.insightDetail(snapshot, id, 90).orElseThrow().body());
        assertEquals(NOW.toString(), detail.path("schedulesAsOf").asText());
        var masked = MAPPER.valueToTree(PolicyPrivacy.mask(MAPPER.convertValue(service.insights(snapshot, 0, "I9", "", 90).body(), Map.class), "", names, ips));
        assertEquals(NOW.toString(), masked.path("schedulesAsOf").asText(), "an instant passes the AIView projection");
        assertNull(service.analysisInstant(PolicyHygieneTest.snapshot(List.of(), PolicyHygieneTest.objects())), "no cached analysis of another snapshot");
        assertNotNull(service.analysisInstant(snapshot));
    }

    // ---- Unused queue log evidence: the three ledger columns of an I10 row (Part R section 2.2 row 4; amendment sections 12 and 13).

    private static RouRuleLedgerView.RuleLedger entry(String id, RouRuleLedgerView.State state, RouRuleLedgerView.Reason reason, Instant lastSeen, int covered) {
        return new RouRuleLedgerView.RuleLedger(id, state, reason, lastSeen, lastSeen, lastSeen == null ? 0 : 12L, lastSeen == null ? 0 : 5, covered, 60,
            CoverageWord.COVERED, LocalDate.parse("2026-11-30"), 0, false, false);
    }
    private static List<RouRuleLedgerView.RuleLedger> answer(List<String> ids, RouRuleLedgerView.RuleLedger entry) {
        return ids.contains(entry.ruleId()) ? List.of(entry) : List.of();
    }
    private static List<String> ledgerColumns(List<String> header) {
        return header.subList(header.size() - 7, header.size() - 4);
    }

    @Test void theThreeLedgerColumnsKeepTheirPlaceBeforeTheFourCounterFactColumnsAndNoEarlierColumnMoved() {
        var header = rows(query(30).insightsCsv(snapshot(), "", "", 90, false)).get(0);
        assertEquals(List.of("Seen in logs state", "Seen in logs last day (UTC)", "Covered log days"), ledgerColumns(header));
        assertEquals(List.of("Insight id", "Type", "Evidence grade", "Can be raised to", "Needs", "Scope", "Rule numbers", "Rule names", "Rule ids", "Rule roles", "Object ids",
            "Caveats", "Evidence", "Schedule state", "Schedule end", "Object scope", "Evidence collected"), header.subList(0, header.size() - 7));
        assertEquals(List.of("Hits", "Last hit", "Install-on", "Comment preview"), header.subList(header.size() - 4, header.size()));
    }

    @Test void anI10RowWithASeenLedgerEntryGetsTheStateTheLastDayAndTheCoveredDaysAndEveryOtherRowLeavesThemEmpty() {
        var csv = query(30).insightsCsv(snapshot(), "", "", 90, false,
            ids -> answer(ids, entry("r-e", RouRuleLedgerView.State.SEEN, null, Instant.parse("2026-11-29T23:59:00Z"), 41)));
        var rows = rows(csv);
        int state = rows.get(0).size() - 7, last = state + 1, covered = state + 2;
        int i10 = 0;
        for (var row : rows.subList(1, rows.size())) {
            assertEquals(rows.get(0).size(), row.size(), "every row has every column");
            if ("I10".equals(row.get(1)) && "r-e".equals(row.get(8))) {
                i10++;
                assertEquals("SEEN", row.get(state));
                assertEquals("2026-11-29", row.get(last), "a UTC calendar day, never a time or an age");
                assertEquals("41", row.get(covered));
            } else {
                assertEquals(List.of("", "", ""), row.subList(state, state + 3), "no ledger cell for " + row.get(1));
            }
        }
        assertEquals(1, i10, "the fixture carries the I10 row of rule r-e; a row the ledger did not answer for stays empty");
    }

    @Test void aNotSeenEntryPrintsItsStateAndNeverADayAndAnUnreadableLedgerLeavesAllThreeCellsEmpty() {
        var service = query(30);
        var notSeen = rows(service.insightsCsv(snapshot(), "", "", 90, false,
            ids -> answer(ids, entry("r-e", RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD, null, null, 55))));
        int state = notSeen.get(0).size() - 7;
        var notSeenRow = notSeen.stream().skip(1).filter(row -> "I10".equals(row.get(1)) && "r-e".equals(row.get(8))).findFirst().orElseThrow();
        assertEquals(List.of("NOT_SEEN_IN_COVERED_PERIOD", "", "55"), notSeenRow.subList(state, state + 3), "the state and the covered days, no invented day");
        var baseline = rows(service.insightsCsv(snapshot(), "", "", 90, false));
        // Unreadable in four ways: the call throws, answers nothing, answers null, or says the ledger could not be read.
        List<java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>>> unreadable = List.of(
            ids -> { throw new IllegalStateException("ledger down"); },
            ids -> List.of(),
            ids -> null,
            ids -> List.of(entry("r-e", RouRuleLedgerView.State.UNKNOWN, RouRuleLedgerView.Reason.LEDGER_UNREADABLE, null, 0)));
        for (var function : unreadable) {
            var rows = rows(service.insightsCsv(snapshot(), "", "", 90, false, function));
            assertEquals(baseline.size(), rows.size(), "the same header and the same number of rows");
            assertEquals(baseline.get(0), rows.get(0));
            for (var row : rows.subList(1, rows.size())) assertEquals(List.of("", "", ""), row.subList(state, state + 3), "never 0, never not seen: " + row.get(1));
        }
    }

    @Test void aMaskedCallerGetsTheSameClosedLedgerWordsAndNothingTheMaskedListDoesNotCarry() {
        var service = query(30);
        java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger =
            ids -> answer(ids, entry("r-e", RouRuleLedgerView.State.SEEN, null, Instant.parse("2026-11-29T10:00:00Z"), 41));
        var raw = rows(service.insightsCsv(snapshot(), "", "", 90, false, ledger));
        var masked = rows(service.insightsCsv(snapshot(), "", "", 90, true, ledger));
        assertEquals(raw.size(), masked.size());
        assertEquals(raw.get(0), masked.get(0), "the masked file has no column the plain file lacks");
        int state = raw.get(0).size() - 7;
        for (int i = 1; i < raw.size(); i++) assertEquals(raw.get(i).subList(state, state + 3), masked.get(i).subList(state, state + 3), "row " + i);
        var i10 = masked.stream().skip(1).filter(row -> "I10".equals(row.get(1)) && "r-e".equals(row.get(8))).findFirst().orElseThrow();
        assertEquals(List.of("SEEN", "2026-11-29", "41"), i10.subList(state, state + 3));
        // The three cells hold only closed words, a UTC day and a count: no name, address or time of day.
        for (var row : masked.subList(1, masked.size())) for (String cell : row.subList(state, state + 3))
            assertTrue(cell.matches("|[A-Z_]+|\\d{4}-\\d{2}-\\d{2}|\\d+"), "closed word, day or count: " + cell);
    }
}
