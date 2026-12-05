package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.policy.PolicyController;
import com.securityexpert.nexus.ui2.service.privacy.*;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * The rules CSV export (backlog policy_insights_p2__rules_csv_export): the file of one synthetic Check Point snapshot and of the
 * synthetic Cisco ASA snapshot the masking test uses, the formula guard, the masked projection, the same matching as the list,
 * the row cap and the route's 400 / 404 / headers. Synthetic names only.
 */
class PolicyRulesCsvTest {
    static final String NOW = "2026-11-30T08:00:00Z";
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    static PolicyObject object(String id, String name, String type, String... values) { return new PolicyObject(id, name, type, List.of(), List.of(values), "RESOLVED"); }
    static Cell cell(String... refs) { return new Cell(List.of(refs), false); }
    static HitCounts hits(Long count, String lastHit) { return new HitCounts(count, null, lastHit, "mds", NOW, null, List.of()); }
    static Rule rule(String id, int number, String name, Boolean enabled, Cell source, String action, String comment, HitCounts counts, Map<String, List<String>> extras) {
        return new Rule(id, "uid-" + id + "-0000", number, name, enabled, source, cell("any"), cell("https"), cell("any"), action, "Log", comment, extras, counts);
    }
    static Map<String, PolicyObject> objects() {
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", object("any", "Any", "any"));
        objects.put("host-a", object("host-a", "HOST-PLANT-ALPHA", "host", "192.0.2.8"));
        objects.put("net-b", object("net-b", "NET-PLANT-BRAVO", "network", "198.51.100.0/24"));
        objects.put("https", object("https", "SVC-PLANT-HTTPS", "service-tcp", "443"));
        objects.put("gw", object("gw", "GW-PLANT-CHARLIE", "gateway"));
        objects.put("sched-old", new PolicyObject("sched-old", "SCHEDULE-PLANT-OLD", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", null, "2026-01-01T00:00:00Z", List.of(), "UTC", true)));
        return objects;
    }
    /** Four rules in two sections: a formula-shaped name, an UNKNOWN enabled flag and hit count, a negated source, a zero count. */
    PolicySnapshot checkPoint() {
        var first = rule("r1", 1, "=SUM(1+1)", true, cell("host-a", "net-b"), "Accept", "COMMENT-PLANT-ONE", hits(12L, "2026-11-20T10:00:00Z"),
            Map.of("install-on", List.of("gw"), "time", List.of("any"), "from", List.of("ZONE-PLANT-IN"), "to", List.of("ZONE-PLANT-OUT")));
        var second = rule("r2", 2, "Rule PLANT two", null, new Cell(List.of("host-a"), true), "Drop", "", null, Map.of("install-on", List.of("any")));
        var third = rule("r3", 3, "", false, cell("net-b"), "Accept", "COMMENT-PLANT-THREE", hits(0L, null), Map.of("source-user", List.of("USER-PLANT-DELTA")));
        var fourth = rule("r4", 4, "Rule PLANT four", true, cell("any"), "Accept", "", hits(5L, "2026-11-25T10:00:00Z"), Map.of("time", List.of("sched-old")));
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(first, second)),
            new Section("sec2", "SECTION-PLANT-TWO", "CP access layer", null, List.of(third, fourth))), objects());
    }

    static String text(PolicyQueryService.RulesCsv csv) { return new String(csv.body(), StandardCharsets.UTF_8); }
    static List<String> lines(String csv) { return List.of(csv.split("\r\n")); }
    /** The cells of one data row: the cells never contain a comma or a quote in this fixture. */
    static List<String> cells(String line) { return Arrays.stream(line.split("\",\"", -1)).map(c -> c.replaceAll("^\"|\"$", "")).toList(); }
    List<String> ruleIdsOfList(PolicySnapshot snapshot, String q, String hitFilter, int days, String sort, String order) {
        JsonNode body = mapper.valueToTree(query.page(snapshot, 0, q, false, hitFilter, days, sort, order).body());
        List<String> ids = new ArrayList<>();
        for (JsonNode section : body.path("sections")) for (JsonNode rule : section.path("rules")) ids.add(rule.path("id").asText());
        return ids;
    }
    static List<String> numbersOf(String csv) { return lines(csv).stream().skip(1).map(l -> cells(l).get(1)).toList(); }

    @Test void checkPointFileHasTheHeaderAndOneRowPerRuleWithEveryCellNamed() {
        String csv = text(query.rulesCsv(checkPoint(), "", false, "", 90, "", ""));
        var rows = lines(csv);
        assertEquals(PolicyRulesCsv.HEADER.trim(), rows.get(0));
        assertEquals(5, rows.size());
        assertEquals(22, PolicyRulesCsv.HEADER.trim().split(",").length);
        var one = cells(rows.get(1));
        assertEquals("POLICY-PLANT-ALPHA", one.get(0));
        assertEquals("1", one.get(1));
        assertEquals("SECTION-PLANT-ONE", one.get(2));
        assertEquals("true", one.get(4));
        assertEquals("Accept", one.get(5));
        assertEquals("HOST-PLANT-ALPHA | NET-PLANT-BRAVO", one.get(6), "object names joined by ' | ', not the expanded members");
        assertEquals("Any", one.get(7));
        assertEquals("SVC-PLANT-HTTPS", one.get(8));
        assertEquals("ZONE-PLANT-IN", one.get(11));
        assertEquals("ZONE-PLANT-OUT", one.get(12));
        assertEquals("Log", one.get(13));
        assertEquals("always", one.get(15));
        assertEquals("GW-PLANT-CHARLIE", one.get(16), "install-on prints the object name");
        assertEquals("COMMENT-PLANT-ONE", one.get(17));
        assertEquals("12", one.get(18));
        assertEquals("2026-11-20T10:00:00Z", one.get(19));
        assertEquals(NOW, one.get(20));
        assertEquals(NOW, one.get(21), "the snapshot's collected-at stamp is the evidence age on every row");
        for (String row : rows.subList(1, rows.size())) assertEquals(NOW, cells(row).get(21));
        assertFalse(csv.contains("192.0.2.8"), "member values are not expanded");
        // The viewer's own words: a negated cell, an UNKNOWN enabled flag, the unnamed rule's UID prefix, a user.
        var four = cells(rows.get(4));
        assertEquals("Until 1 Jan 2026 00:00 · UTC", four.get(14), "the viewer's schedule words");
        assertEquals("expired", four.get(15), "the schedule status the viewer prints");
        var two = cells(rows.get(2));
        assertEquals("NOT (HOST-PLANT-ALPHA)", two.get(6));
        assertEquals("UNKNOWN", two.get(4));
        assertEquals("Drop", two.get(5));
        var three = cells(rows.get(3));
        assertEquals("SECTION-PLANT-TWO", three.get(2));
        assertEquals("uid-r3-0", three.get(3));
        assertEquals("false", three.get(4));
        assertEquals("USER-PLANT-DELTA", three.get(10));
    }

    @Test void aMissingHitCountIsUnknownAndNeverZero() {
        var rows = lines(text(query.rulesCsv(checkPoint(), "", false, "", 90, "", "")));
        var withoutCounters = cells(rows.get(2));
        assertEquals("UNKNOWN", withoutCounters.get(18));
        assertEquals("UNKNOWN", withoutCounters.get(19));
        assertEquals("UNKNOWN", withoutCounters.get(20));
        // A counter that read zero is the table's "0 / None recorded"; it is not collapsed into UNKNOWN either.
        var zero = cells(rows.get(3));
        assertEquals("0", zero.get(18));
        assertEquals("None recorded", zero.get(19));
    }

    @Test void aRuleNameStartingWithAFormulaCharacterIsNeutralised() {
        String csv = text(query.rulesCsv(checkPoint(), "", false, "", 90, "", ""));
        assertTrue(csv.contains("\"'=SUM(1+1)\""), csv);
        assertFalse(csv.contains("\"=SUM"));
        // The same writer as the hygiene and insight exports: no second escaper.
        assertEquals("\"'+1\"", PolicyQueryService.csvCell("+1"));
    }

    @Test void aMaskedCallerGetsPseudonymsAndNoRawNameAddressCommentOrUser() {
        var snapshot = checkPoint();
        String raw = text(query.rulesCsv(snapshot, "", false, "", 90, "", ""));
        String masked = text(query.rulesCsv(snapshot, "", true, "", 90, "", ""));
        for (String plant : List.of("HOST-PLANT-ALPHA", "NET-PLANT-BRAVO", "SVC-PLANT-HTTPS", "GW-PLANT-CHARLIE", "COMMENT-PLANT", "USER-PLANT", "ZONE-PLANT",
                "Rule PLANT", "POLICY-PLANT", "SECTION-PLANT", "SCHEDULE-PLANT", "192.0.2.8", "198.51.100", "=SUM"))
            assertFalse(masked.contains(plant), "masked file holds " + plant);
        for (String plant : List.of("HOST-PLANT-ALPHA", "COMMENT-PLANT-ONE", "USER-PLANT-DELTA", "POLICY-PLANT-ALPHA")) assertTrue(raw.contains(plant), plant);
        var rows = lines(masked);
        assertEquals(5, rows.size(), "one row per rule, as for the unmasked file");
        assertEquals(PolicyRulesCsv.HEADER.trim(), rows.get(0));
        assertEquals("Withheld in AIView", cells(rows.get(1)).get(17), "comments are withheld, as the list withholds them");
        assertEquals("12", cells(rows.get(1)).get(18), "counts are evidence, not identity");
        assertEquals(cells(rows.get(1)).get(6).split(" \\| ").length, 2);
        assertEquals(cells(rows.get(1)).get(0), cells(rows.get(4)).get(0), "one policy name, one pseudonym");
    }

    @Test void theQueryFilterNarrowsTheFileToExactlyTheRulesTheListReturns() {
        var snapshot = checkPoint();
        for (String[] request : new String[][] {{"", "", "", ""}, {"hits=0", "", "", ""}, {"action='accept' AND hits>1", "", "", ""}, {"PLANT four", "", "", ""},
                {"", "never", "", ""}, {"", "inactive", "", ""}, {"", "", "number", "desc"}, {"action='accept'", "", "name", "asc"}, {"enabled=false", "", "", ""}}) {
            var expected = ruleIdsOfList(snapshot, request[0], request[1], 90, request[2], request[3]);
            var csv = text(query.rulesCsv(snapshot, request[0], false, request[1], 90, request[2], request[3]));
            var numbers = numbersOf(csv);
            var byId = new HashMap<String, String>();
            snapshot.sections().forEach(s -> s.rules().forEach(r -> byId.put(r.id(), String.valueOf(r.number()))));
            assertEquals(expected.stream().map(byId::get).toList(), numbers, Arrays.toString(request));
        }
        assertEquals(List.of("1"), numbersOf(text(query.rulesCsv(snapshot, "name='=SUM(1+1)'", false, "", 90, "", ""))));
        // A masked caller's query runs against the masked snapshot, as the list's does: the raw name matches nothing.
        assertEquals(List.of(), numbersOf(text(query.rulesCsv(snapshot, "Rule PLANT two", true, "", 90, "", ""))));
        assertEquals(List.of("2"), numbersOf(text(query.rulesCsv(snapshot, "Rule PLANT two", false, "", 90, "", ""))));
    }

    @Test void anInvalidQueryOrSortIsRefusedAsTheListRefusesIt() {
        var snapshot = checkPoint();
        for (String bad : List.of("action=", "nosuchfield='x' AND (", "(((")) {
            assertThrows(IllegalArgumentException.class, () -> query.page(snapshot, 0, bad, false), bad);
            assertThrows(IllegalArgumentException.class, () -> query.rulesCsv(snapshot, bad, false, "", 90, "", ""), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> query.rulesCsv(snapshot, "", false, "", 90, "colour", "asc"));
    }

    @Test void aboveTheCapTheFileEndsWithTheCapLineAndSaysSo() {
        var snapshot = checkPoint();
        var capped = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips).rulesCsvCap(3).rulesCsv(snapshot, "", false, "", 90, "", "");
        assertTrue(capped.capped());
        var rows = lines(text(capped));
        assertEquals(1 + 3 + 1, rows.size());
        assertEquals("\"capped at 3 rules; narrow the query\"", rows.get(rows.size() - 1));
        assertEquals(List.of("1", "2", "3"), numbersOf(String.join("\r\n", rows.subList(0, 4))));
        var exact = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips).rulesCsvCap(4).rulesCsv(snapshot, "", false, "", 90, "", "");
        assertFalse(exact.capped(), "a file that holds every matching rule is not capped");
        assertEquals(5, lines(text(exact)).size());
        assertEquals(20_000, PolicyRulesCsv.MAX_ROWS);
        assertEquals("capped at 20000 rules; narrow the query", PolicyRulesCsv.cappedLine(PolicyRulesCsv.MAX_ROWS));
    }

    @Test void aCiscoAsaPolicyExportsEveryRuleWithItsZonesAndUnknownHitCounts() {
        var asa = AsaFortiGatePolicyMaskingTest.asa("dev-asa-rules-csv");
        int rules = asa.sections().stream().mapToInt(s -> s.rules().size()).sum();
        assertTrue(rules > 3);
        String raw = text(query.rulesCsv(asa, "", false, "", 90, "", ""));
        var rows = lines(raw);
        assertEquals(PolicyRulesCsv.HEADER.trim(), rows.get(0));
        assertEquals(rules + 1, rows.size());
        for (String row : rows.subList(1, rows.size())) {
            var cells = cells(row);
            assertEquals(22, cells.size(), row);
            assertEquals("UNKNOWN", cells.get(18), "ASA hit counters are not collected: UNKNOWN, never 0");
            assertEquals("UNKNOWN", cells.get(19));
            assertFalse(cells.get(5).isEmpty());
            assertEquals(asa.metadata().collectedAt(), cells.get(21));
        }
        assertTrue(raw.contains(AsaFortiGatePolicyMaskingTest.p("ASA-NETOBJ")), "object names, as the viewer prints them");
        assertTrue(rows.stream().skip(1).anyMatch(r -> !cells(r).get(11).isEmpty() && !cells(r).get(12).isEmpty()), "from / to zones");
        String masked = text(query.rulesCsv(asa, "", true, "", 90, "", ""));
        assertEquals(rules + 1, lines(masked).size());
        assertFalse(masked.contains("PLANT-"), "no planted name, interface, comment or address survives masking");
        assertFalse(masked.contains(AsaFortiGatePolicyMaskingTest.PLANTED_ADDRESS));
        assertEquals(numbersOf(raw), numbersOf(masked));
    }

    // ---------------------------------------------------------------------------------------------------------------- route

    PolicyController controller(PolicyQueryService service, PolicySnapshot snapshot) {
        var spied = spy(service);
        doReturn(Optional.of(snapshot)).when(spied).find("p1");
        doReturn(Optional.empty()).when(spied).find("nope");
        return new PolicyController(spied);
    }
    static MockHttpServletRequest masked() { var r = new MockHttpServletRequest(); r.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true); return r; }
    static String body(org.springframework.http.ResponseEntity<?> response) { return new String((byte[]) response.getBody(), StandardCharsets.UTF_8); }

    @Test void theRouteAnswersTheFileWithItsHeaders() {
        var controller = controller(query, checkPoint());
        var response = controller.rulesCsv("p1", "action='accept'", "", 90, "", "", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals("attachment; filename=policy-rules.csv", response.getHeaders().getFirst("Content-Disposition"));
        assertEquals("text/csv;charset=UTF-8", response.getHeaders().getContentType().toString());
        assertTrue(response.getHeaders().getCacheControl().contains("no-store"));
        assertNull(response.getHeaders().getFirst("X-Rows-Capped"));
        assertEquals(List.of("1", "3", "4"), numbersOf(body(response)));
    }

    @Test void theRouteMasksForAReplayViewerAndAnswers400And404AsTheListDoes() {
        var controller = controller(query, checkPoint());
        String masked = body(controller.rulesCsv("p1", "", "", 90, "", "", masked()));
        assertFalse(masked.contains("PLANT"));
        assertEquals(404, controller.rulesCsv("nope", "", "", 90, "", "", new MockHttpServletRequest()).getStatusCode().value());
        assertEquals(400, controller.rulesCsv("p1", "action=", "", 90, "", "", new MockHttpServletRequest()).getStatusCode().value());
        assertEquals(400, controller.rulesCsv("p1", "", "bogus", 90, "", "", new MockHttpServletRequest()).getStatusCode().value());
        assertEquals(400, controller.rulesCsv("p1", "", "inactive", 0, "", "", new MockHttpServletRequest()).getStatusCode().value());
        assertEquals(400, controller.rulesCsv("p1", "", "", 90, "colour", "", new MockHttpServletRequest()).getStatusCode().value());
        assertEquals(400, controller.rulesCsv("p1", "x".repeat(1001), "", 90, "", "", new MockHttpServletRequest()).getStatusCode().value());
    }

    @Test void aCappedFileCarriesTheRowsCappedHeader() {
        var small = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips).rulesCsvCap(2);
        var response = controller(small, checkPoint()).rulesCsv("p1", "", "", 90, "", "", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals("true", response.getHeaders().getFirst("X-Rows-Capped"));
        assertTrue(body(response).endsWith("\"capped at 2 rules; narrow the query\"\r\n"));
    }
}
