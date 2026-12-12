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
        assertEquals("Insight id,Type,Evidence grade,Can be raised to,Needs,Scope,Rule numbers,Rule names,Rule ids,Rule roles,Object ids,Caveats,Evidence,Schedule state,Schedule end,Object scope,Evidence collected\r\n",
            PolicyQueryService.INSIGHTS_CSV_HEADER);
        assertEquals(PolicyQueryService.INSIGHTS_CSV_HEADER.strip(), header(query(30).insightsCsv(snapshot(), "", "", 90, false)));
    }

    @Test void anI9RowSaysTheStateAndTheEndInWordsAndEveryOtherRowLeavesBothCellsEmpty() {
        var rows = rows(query(30).insightsCsv(snapshot(), "", "", 90, false));
        int state = rows.get(0).indexOf("Schedule state"), end = rows.get(0).indexOf("Schedule end");
        assertEquals(rows.get(0).size() - 4, state);
        assertEquals(rows.get(0).size() - 3, end);
        int scope = rows.get(0).indexOf("Object scope"), collected = rows.get(0).indexOf("Evidence collected");
        assertEquals(rows.get(0).size() - 2, scope);
        assertEquals(rows.get(0).size() - 1, collected);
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
}
