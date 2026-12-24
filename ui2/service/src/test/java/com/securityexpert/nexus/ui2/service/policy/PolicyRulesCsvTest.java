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
import java.time.Instant;
import java.util.*;

/**
 * The rules CSV export (backlog policy_insights_p2__rules_csv_export): the file of one synthetic Check Point snapshot and of the
 * synthetic Cisco ASA snapshot the masking test uses, the formula guard, the masked projection, the same matching as the list,
 * the row cap and the route's 400 / 404 / headers. Synthetic names only.
 */
class PolicyRulesCsvTest {
    static final String NOW = "2026-11-30T08:00:00Z";
    /** The 22 counter columns, the rulebase column and the three schedule columns (the file without a ledger). */
    static final String FILE_HEADER = PolicyRulesCsv.HEADER + PolicyRulesCsv.RULEBASE_HEADER + PolicyRulesCsv.SCHEDULE_HEADER;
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
        assertEquals(FILE_HEADER, rows.get(0));
        assertEquals(5, rows.size());
        assertEquals(27, FILE_HEADER.split(",").length);
        assertEquals(22, PolicyRulesCsv.HEADER.split(",").length, "the counter columns did not move");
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
        // The viewer's own words: a negated cell, an UNKNOWN enabled flag, the unnamed rule's comment, a user.
        var four = cells(rows.get(4));
        assertEquals("Until 1 Jan 2026 00:00 · UTC", four.get(14), "the viewer's schedule words");
        assertEquals("expired", four.get(15), "the schedule status the viewer prints");
        var two = cells(rows.get(2));
        assertEquals("NOT (HOST-PLANT-ALPHA)", two.get(6));
        assertEquals("UNKNOWN", two.get(4));
        assertEquals("Drop", two.get(5));
        var three = cells(rows.get(3));
        assertEquals("SECTION-PLANT-TWO", three.get(2));
        assertEquals("COMMENT-PLANT-THREE", three.get(3), "an empty name prints the comment, never an unnamed placeholder or a UID prefix");
        assertEquals("false", three.get(4));
        assertEquals("USER-PLANT-DELTA", three.get(10));
    }

    @Test void aRuleWithNeitherNameNorCommentHasAnEmptyNameCellAndNoPlaceholder() {
        var bare = rule("r9", 9, "  ", true, cell("any"), "Accept", " ", hits(1L, null), Map.of());
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(bare))), objects());
        String csv = text(query.rulesCsv(snapshot, "", false, "", 90, "", ""));
        assertEquals("", cells(lines(csv).get(1)).get(3));
        assertFalse(csv.toLowerCase().contains("unnamed"));
    }

    @Test void aMaskedFileNeverCarriesACommentTokenInTheNameCell() {
        var host = rule("r8", 8, "", true, cell("any"), "Accept", "see FW-PLANT-HOST.example.test 192.0.2.77", hits(1L, null), Map.of());
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(host))), objects());
        String masked = text(query.rulesCsv(snapshot, "", true, "", 90, "", ""));
        assertFalse(masked.contains("FW-PLANT-HOST"));
        assertFalse(masked.contains("192.0.2.77"));
        assertEquals("Withheld in AIView", cells(lines(masked).get(1)).get(3));
    }

    @Test void aMissingHitCountIsUnknownAndNeverZero() {
        var rows = lines(text(query.rulesCsv(checkPoint(), "", false, "", 90, "", "")));
        var withoutCounters = cells(rows.get(2));
        assertEquals("UNKNOWN", withoutCounters.get(18));
        assertEquals("UNKNOWN", withoutCounters.get(19));
        assertEquals("UNKNOWN", withoutCounters.get(20));
        // A counter that read zero is "0" and the zero-hit sentence; it is not collapsed into UNKNOWN either.
        var zero = cells(rows.get(3));
        assertEquals("0", zero.get(18));
        assertEquals(PolicyZeroHits.sentence(null), zero.get(19));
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
        assertEquals(FILE_HEADER, rows.get(0));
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
        assertEquals(FILE_HEADER, rows.get(0));
        assertEquals(rules + 1, rows.size());
        for (String row : rows.subList(1, rows.size())) {
            var cells = cells(row);
            assertEquals(27, cells.size(), row);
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

    // ---------------------------------------------------------------------------------------------------------------- seen in logs (usage ledger)

    static final int LEDGER_FIRST = 22, LEDGER_COLUMNS = 12, RULEBASE_COLUMN = 1, SCHEDULE_COLUMNS = 4;
    static final String LEDGER_HEADER_TEXT = "Seen in logs state,Seen in logs last day (UTC),Seen in logs first day (UTC),Log days with traffic,"
        + "Log flows counted,Covered log days,Log calendar span days,Latest log coverage word,Latest log coverage day,Seen in logs reason,Rule identified by name only,Never in an upload";

    /** The cells of one row as a CSV reader sees them (quoted cells, doubled quotes, empty cells). */
    static List<String> parse(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cell = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quoted) {
                if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cell.append('"'); i++; }
                else if (c == '"') quoted = false;
                else cell.append(c);
            } else if (c == '"') quoted = true;
            else if (c == ',') { out.add(cell.toString()); cell.setLength(0); }
            else cell.append(c);
        }
        out.add(cell.toString());
        return out;
    }
    static RouRuleLedgerView.RuleLedger entry(String id, RouRuleLedgerView.State state, RouRuleLedgerView.Reason reason, String last, String first, long flows,
            int daysSeen, int covered, int span, RouLedgerWord word, String wordDay, boolean fallback) {
        return new RouRuleLedgerView.RuleLedger(id, state, reason, last == null ? null : java.time.Instant.parse(last), first == null ? null : java.time.Instant.parse(first),
            flows, daysSeen, covered, span, word == null ? null : word.word(), wordDay == null ? null : java.time.LocalDate.parse(wordDay), 0, fallback, false);
    }
    /** A tiny alias so the fixture rows stay on one line. */
    record RouLedgerWord(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord word) {}
    static RouLedgerWord covered() { return new RouLedgerWord(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord.COVERED); }
    static RouLedgerWord notLogged() { return new RouLedgerWord(com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord.NOT_LOGGED); }

    /** r1 SEEN, r2 NOT_SEEN_IN_COVERED_PERIOD, r3 NOT_EVALUABLE, r4 NO_LEDGER_DAYS: one entry per rule of {@link #checkPoint()}. */
    static List<RouRuleLedgerView.RuleLedger> fourStates() {
        return List.of(
            entry("r1", RouRuleLedgerView.State.SEEN, null, "2026-11-29T23:59:59Z", "2026-11-28T00:00:01Z", 42, 2, 2, 3, covered(), "2026-11-30", false),
            entry("r2", RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD, null, null, null, 0, 0, 3, 3, covered(), "2026-11-30", true),
            entry("r3", RouRuleLedgerView.State.NOT_EVALUABLE, null, null, null, 0, 0, 0, 2, notLogged(), "2026-11-29", false),
            entry("r4", RouRuleLedgerView.State.NO_LEDGER_DAYS, null, null, null, 0, 0, 0, 0, null, null, false));
    }
    static String ledgerFile(PolicyQueryService service, PolicySnapshot snapshot, boolean masked, java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        return text(service.rulesCsv(snapshot, "", masked, "", 90, "", "", ledger));
    }
    static List<String> ledgerCellsOf(String line) { var cells = parse(line); return cells.subList(LEDGER_FIRST, LEDGER_FIRST + LEDGER_COLUMNS); }

    @Test void theLedgerColumnsFollowTheCountersAndEveryStateHasItsCells() {
        String csv = ledgerFile(query, checkPoint(), false, ids -> fourStates());
        var rows = lines(csv);
        assertEquals(PolicyRulesCsv.HEADER + "," + LEDGER_HEADER_TEXT + PolicyRulesCsv.RULEBASE_HEADER + PolicyRulesCsv.SCHEDULE_HEADER, rows.get(0), "the counter header is unchanged, the ledger header follows, then the rulebase column, and the schedule columns close the file");
        assertEquals(LEDGER_FIRST + LEDGER_COLUMNS + RULEBASE_COLUMN + SCHEDULE_COLUMNS, parse(rows.get(0)).size());
        for (String row : rows.subList(1, rows.size())) assertEquals(LEDGER_FIRST + LEDGER_COLUMNS + RULEBASE_COLUMN + SCHEDULE_COLUMNS, parse(row).size(), row);
        // The counters did not move and are not merged with the ledger.
        assertEquals("12", parse(rows.get(1)).get(18));
        assertEquals("UNKNOWN", parse(rows.get(2)).get(18));
        assertEquals(List.of("SEEN", "2026-11-29", "2026-11-28", "2", "42", "2", "3", "COVERED", "2026-11-30", "", "no", "no"), ledgerCellsOf(rows.get(1)));
        assertEquals(List.of("NOT_SEEN_IN_COVERED_PERIOD", "", "", "0", "0", "3", "3", "COVERED", "2026-11-30", "", "yes", "no"), ledgerCellsOf(rows.get(2)));
        assertEquals(List.of("NOT_EVALUABLE", "", "", "0", "0", "0", "2", "NOT_LOGGED", "2026-11-29", "", "no", "no"), ledgerCellsOf(rows.get(3)));
        assertEquals(List.of("NO_LEDGER_DAYS", "", "", "", "", "", "", "", "", "", "no", "no"), ledgerCellsOf(rows.get(4)),
            "nothing uploaded is not zero traffic: the numbers are empty");
    }

    static RouRuleLedgerView.RuleLedger withId(RouRuleLedgerView.RuleLedger e, String id) {
        return new RouRuleLedgerView.RuleLedger(id, e.state(), e.reason(), e.lastSeen(), e.firstSeen(), e.flowCount(), e.daysSeen(), e.coveredDays(),
            e.calendarSpanDays(), e.latestCoverageWord(), e.latestCoverageDay(), e.missingGateways(), e.identityFallback(), e.neverInExport());
    }

    @Test void theNeverInAnUploadCellIsYesNoOrEmptyAndOnlyTheFlaggedRuleSaysYes() {
        var flagged = new RouRuleLedgerView.RuleLedger("r2", RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD, null, null, null, 0L, 0, 90, 90,
            com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord.COVERED, java.time.LocalDate.parse("2026-11-30"), 0, false, true);
        var notFlagged = new RouRuleLedgerView.RuleLedger("r2", RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD, null, null, null, 0L, 0, 89, 89,
            com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord.COVERED, java.time.LocalDate.parse("2026-11-30"), 0, false, false);
        var unknown = entry("r1", RouRuleLedgerView.State.UNKNOWN, RouRuleLedgerView.Reason.SHARED_LEDGER_KEY, null, null, 0, 0, 0, 0, null, null, false);
        String[] cells = PolicyRulesCsv.ledgerCells(flagged);
        assertEquals(12, cells.length);
        assertEquals("yes", cells[11]);
        assertEquals("NOT_SEEN_IN_COVERED_PERIOD", cells[0], "the state word is the same as for a rule that was merely not seen");
        assertEquals("no", PolicyRulesCsv.ledgerCells(notFlagged)[11]);
        assertEquals("", PolicyRulesCsv.ledgerCells(unknown)[11]);
        assertEquals("", PolicyRulesCsv.ledgerCells(null)[11]);
        var four = fourStates();
        var entries = List.of(withId(flagged, "r1"), withId(notFlagged, "r2"), withId(four.get(2), "r3"), withId(four.get(3), "r4"));
        String file = ledgerFile(query, checkPoint(), false, ids -> entries);
        var rows = lines(file);
        assertEquals("Never in an upload", parse(rows.get(0)).get(LEDGER_FIRST + LEDGER_COLUMNS - 1));
        assertEquals(List.of("yes", "no", "no", "no"), rows.subList(1, rows.size()).stream().map(r -> ledgerCellsOf(r).get(LEDGER_COLUMNS - 1)).toList());
        assertEquals(List.of("NOT_SEEN_IN_COVERED_PERIOD", "NOT_SEEN_IN_COVERED_PERIOD", "NOT_EVALUABLE", "NO_LEDGER_DAYS"),
            rows.subList(1, rows.size()).stream().map(r -> ledgerCellsOf(r).get(0)).toList(), "the log-state column is unchanged");
    }

    @Test void anUnknownRuleHasEmptyNumbersAndItsClosedReason() {
        var unknown = entry("r1", RouRuleLedgerView.State.UNKNOWN, RouRuleLedgerView.Reason.SHARED_LEDGER_KEY, null, null, 0, 0, 0, 0, null, null, false);
        assertEquals(List.of("UNKNOWN", "", "", "", "", "", "", "", "", "SHARED_LEDGER_KEY", "no", ""), List.of(PolicyRulesCsv.ledgerCells(unknown)));
        var unreadable = entry("r1", RouRuleLedgerView.State.UNKNOWN, RouRuleLedgerView.Reason.LEDGER_UNREADABLE, null, null, 0, 0, 0, 0, null, null, false);
        assertEquals(List.of("UNKNOWN", "", "", "", "", "", "", "", "", "LEDGER_UNREADABLE", "", ""), List.of(PolicyRulesCsv.ledgerCells(unreadable)),
            "when the ledger could not be read the rule's identity kind is not known either");
        assertEquals(List.of("UNKNOWN", "", "", "", "", "", "", "", "", "LEDGER_UNREADABLE", "", ""), List.of(PolicyRulesCsv.ledgerCells(null)), "no answer is UNKNOWN, never 0");
    }

    @Test void theLedgerCellsGoThroughTheFormulaGuardOfTheOtherCells() {
        String csv = ledgerFile(query, checkPoint(), false, ids -> fourStates());
        assertTrue(csv.contains("\"'=SUM(1+1)\""), "the formula-shaped rule name is still neutralised with the ledger columns present");
        for (String row : lines(csv).subList(1, 5)) {
            // every ledger cell is written by the shared writer: quoted, none loose
            assertTrue(row.endsWith("\""), row);
            assertFalse(row.contains(",,"), row);
        }
    }

    @Test void theOldOverloadStillWritesTheTwentyTwoCounterColumnsAndTheThreeScheduleColumnsOnly() {
        var rows = lines(text(query.rulesCsv(checkPoint(), "", false, "", 90, "", "")));
        assertEquals(22 + RULEBASE_COLUMN + SCHEDULE_COLUMNS, parse(rows.get(0)).size());
        for (String row : rows) assertEquals(22 + RULEBASE_COLUMN + SCHEDULE_COLUMNS, parse(row).size());
        assertFalse(rows.get(0).contains("Seen in logs"));
    }

    @Test void aFailedLedgerReadGivesUnknownLedgerUnreadableOnEveryRowAndTheFileStillRenders() {
        for (java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>> broken : List.<java.util.function.Function<List<String>, List<RouRuleLedgerView.RuleLedger>>>of(
                ids -> { throw new IllegalStateException("synthetic ledger outage"); }, ids -> null, ids -> List.of(), ids -> fourStates().subList(0, 1))) {
            var rows = lines(ledgerFile(query, checkPoint(), false, broken));
            assertEquals(5, rows.size(), "the file still renders every rule");
            int unreadable = 0;
            for (String row : rows.subList(1, rows.size())) {
                var ledger = ledgerCellsOf(row);
                if (ledger.get(0).equals("SEEN")) continue;
                unreadable++;
                assertEquals(List.of("UNKNOWN", "", "", "", "", "", "", "", "", "LEDGER_UNREADABLE", "", ""), ledger, row);
            }
            assertTrue(unreadable >= 3);
        }
    }

    @Test void theLedgerIsAskedOnceForTheRuleIdsOfTheWrittenRowsOnly() {
        List<List<String>> asked = new ArrayList<>();
        ledgerFile(new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips), checkPoint(), false, ids -> { asked.add(ids); return List.of(); });
        assertEquals(List.of(List.of("r1", "r2", "r3", "r4")), asked);
        asked.clear();
        text(query.rulesCsv(checkPoint(), "action='accept'", false, "", 90, "", "", ids -> { asked.add(ids); return List.of(); }));
        assertEquals(List.of(List.of("r1", "r3", "r4")), asked, "only the rules the query matched");
    }

    @Test void aMaskedFileHasTheSameLedgerCellsAndNoRawIdentityInThem() {
        var snapshot = checkPoint();
        String raw = ledgerFile(query, snapshot, false, ids -> fourStates());
        String masked = ledgerFile(query, snapshot, true, ids -> fourStates());
        var rawRows = lines(raw);
        var maskedRows = lines(masked);
        assertEquals(rawRows.size(), maskedRows.size());
        for (int i = 1; i < rawRows.size(); i++) {
            assertEquals(ledgerCellsOf(rawRows.get(i)), ledgerCellsOf(maskedRows.get(i)), "row " + i);
            for (String cell : ledgerCellsOf(maskedRows.get(i))) {
                assertTrue(cell.matches("[A-Z_]*|\\d{4}-\\d{2}-\\d{2}|\\d*|yes|no"), "a closed word, a UTC day or a count: " + cell);
                assertFalse(cell.contains("PLANT") || cell.contains("p1") || cell.contains("MGR") || cell.contains("uid-"), cell);
            }
        }
        assertFalse(masked.contains("PLANT"), "the masked body is as before");
    }

    @Test void theRouteShowsTheSeededLedgerAndStillAnswers200WithUnknownWhenTheLedgerIsUnreadable() {
        var snapshot = checkPoint();
        var ledger = new RouRuleLedgerViewBulkTest.Counting();
        String key = com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref("cp", "p1", "uid-r1-0000");
        ledger.usage.add(new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow(key,
            com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension.RULE, "", java.time.Instant.parse("2026-11-28T09:00:00Z"),
            java.time.Instant.parse("2026-11-29T17:30:00Z"), 42, 2, null, null, false));
        ledger.coverage.add(new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow(key, java.time.LocalDate.parse("2026-11-29"),
            com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord.COVERED, 0,
            com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis.SNAPSHOT_IN_FORCE));
        var view = viewOf(ledger, snapshot);
        var response = controllerWith(query, snapshot, view).rulesCsv("p1", "", "", 90, "", "", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertNull(response.getHeaders().getFirst("X-Rows-Capped"));
        var rows = lines(body(response));
        assertEquals(List.of("SEEN", "2026-11-29", "2026-11-28", "2", "42", "1", "1", "COVERED", "2026-11-29", "", "no", "no"), ledgerCellsOf(rows.get(1)));
        assertEquals("NO_LEDGER_DAYS", ledgerCellsOf(rows.get(2)).get(0), "a rule with no log evidence is NO_LEDGER_DAYS, never 0 traffic");
        assertEquals("12", parse(rows.get(1)).get(18), "the counter columns are untouched");
        assertEquals(1, ledger.usageCalls);
        assertEquals(1, ledger.coverageCalls, "two repository reads for the whole file");

        ledger.failCoverage = true;
        var broken = controllerWith(query, snapshot, view).rulesCsv("p1", "", "", 90, "", "", new MockHttpServletRequest());
        assertEquals(200, broken.getStatusCode().value());
        for (String row : lines(body(broken)).subList(1, 5)) {
            assertEquals(List.of("UNKNOWN", "", "", "", "", "", "", "", "", "LEDGER_UNREADABLE", "", ""), ledgerCellsOf(row));
        }
    }

    @Test void aCappedLedgerFileKeepsTheCapHeaderAndLine() {
        var small = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips).rulesCsvCap(2);
        var snapshot = checkPoint();
        var view = viewOf(new RouRuleLedgerViewBulkTest.Counting(), snapshot);
        var response = controllerWith(small, snapshot, view).rulesCsv("p1", "", "", 90, "", "", new MockHttpServletRequest());
        assertEquals("true", response.getHeaders().getFirst("X-Rows-Capped"));
        String file = body(response);
        assertTrue(file.endsWith("\"capped at 2 rules; narrow the query\"\r\n"));
        assertEquals(4, lines(file).size(), "header, two rules and the cap line");
    }

    static RouRuleLedgerView viewOf(RouRuleLedgerViewBulkTest.Counting ledger, PolicySnapshot snapshot) {
        var coverage = new RouCoverageService(ledger.port(), id -> Optional.of(snapshot), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        return new RouRuleLedgerView(ledger.port(), coverage, id -> Optional.of(snapshot));
    }
    PolicyController controllerWith(PolicyQueryService service, PolicySnapshot snapshot, RouRuleLedgerView view) {
        var spied = spy(service);
        doReturn(Optional.of(snapshot)).when(spied).find("p1");
        return new PolicyController(spied, new PolicyBulkhead(), new PolicyHygieneFleetSummary(spied), null, view);
    }

    // ---- the rulebase column (PO 2026-12-09, section 9 item 4): access and NAT rows are never one undivided list ----
    @Test void everyRowNamesItsRulebaseSoAccessAndNatRulesAreCountedApart() {
        var access = rule("a1", 1, "Rule PLANT access", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of());
        var inline = rule("a2", 2, "Rule PLANT inline", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of());
        var nat = rule("n1", 1, "Rule PLANT nat", true, cell("host-a"), "Hide", "", null, Map.of());
        var nat2 = rule("n2", 2, "Rule PLANT nat two", true, cell("host-a"), "Hide", "", null, Map.of());
        var metadata = new Metadata("p9", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(
            new Section("sec-a", "SECTION-PLANT-ONE", "CP access layer", null, List.of(access)),
            new Section("sec-i", "SECTION-PLANT-INLINE", "CP access layer", "a1", List.of(inline)),
            new Section("sec-n", "NAT", "CP NAT rulebase", null, List.of(nat, nat2))), objects());
        var rows = lines(text(query.rulesCsv(snapshot, "", false, "", 90, "", "")));
        assertEquals("Rulebase", parse(rows.get(0)).get(22), "the column sits right after the 22 counter columns");
        assertEquals(List.of("ACCESS", "ACCESS", "NAT", "NAT"), rows.subList(1, rows.size()).stream().map(r -> parse(r).get(22)).toList());
    }

    @Test void aPaloAltoNatSectionAndADefaultSectionAreNotAccessRows() {
        var nat = rule("p1", 1, "Rule PLANT pan nat", true, cell("host-a"), "allow", "", null, Map.of());
        var access = rule("p2", 2, "Rule PLANT pan access", true, cell("host-a"), "allow", "", null, Map.of());
        var other = rule("p3", 3, "Rule PLANT pan default", true, cell("host-a"), "allow", "", null, Map.of());
        var metadata = new Metadata("p8", "s1", "MGR-PLANT-01", "PAN", "c1", "DG-PLANT-01", "DG-PLANT-01", NOW, "a1", List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(
            new Section("s1", PolicySnapshot.PAN_PRE_NAT, "Shared", null, List.of(nat)),
            new Section("s2", "Pre rules", "Shared", null, List.of(access)),
            new Section("s3", PolicySnapshot.PAN_POST_DEFAULT, "DG-PLANT-01", null, List.of(other))), objects());
        var rows = lines(text(query.rulesCsv(snapshot, "", false, "", 90, "", "")));
        assertEquals(List.of("NAT", "ACCESS", "OTHER"), rows.subList(1, rows.size()).stream().map(r -> parse(r).get(22)).toList());
    }

    // ---- the schedule judgement columns (PO 2026-12-01 decision 8, "print 'as of'") ----
    static final Instant FIXED = Instant.parse(NOW);
    static final List<String> SCHEDULE_NAMES = List.of("Schedule days left", "Schedule time zone known", "Schedule evaluated at", "Schedule recurring");
    final PolicyQueryService fixedQuery = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips, java.time.Clock.fixed(FIXED, java.time.ZoneOffset.UTC));

    static String endsIn(int days) { return FIXED.plus(days, java.time.temporal.ChronoUnit.DAYS).toString(); }
    /** Rules by schedule: five days, recurring weekdays, five and three days, no zone, and no schedule at all; every date comes from the fixed clock. */
    PolicySnapshot scheduled() {
        Map<String, PolicyObject> objects = objects();
        objects.put("t-five", new PolicyObject("t-five", "SCHEDULE-PLANT-FIVE", "time", List.of(), List.of(), "RESOLVED", new PolicySchedule("one-time", null, endsIn(5), List.of(), "UTC", true)));
        objects.put("t-three", new PolicyObject("t-three", "SCHEDULE-PLANT-THREE", "time", List.of(), List.of(), "RESOLVED", new PolicySchedule("one-time", null, endsIn(3), List.of(), "UTC", true)));
        objects.put("t-rec", new PolicyObject("t-rec", "SCHEDULE-PLANT-WEEKDAYS", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(1, 2, 3, 4, 5), List.of(), "08:00", "18:00", List.of())), "UTC", true)));
        objects.put("t-nozone", new PolicyObject("t-nozone", "SCHEDULE-PLANT-NOZONE", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", null, FIXED.plus(2, java.time.temporal.ChronoUnit.DAYS).toString().replace("Z", ""), List.of(), null, false)));
        var five = rule("s1", 1, "Rule PLANT five", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("t-five")));
        var recurring = rule("s2", 2, "Rule PLANT recurring", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("t-rec")));
        var two = rule("s3", 3, "Rule PLANT two alternatives", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("t-five", "t-three")));
        var mixed = rule("s4", 4, "Rule PLANT mixed", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("t-five", "t-rec")));
        var none = rule("s5", 5, "Rule PLANT none", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("any")));
        var nozone = rule("s6", 6, "Rule PLANT no zone", true, cell("host-a"), "Accept", "", hits(1L, null), Map.of("time", List.of("t-nozone")));
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, List.of(five, recurring, two, mixed, none, nozone))), objects);
    }
    /** The first three schedule cells (days left, time zone known, evaluated at); the recurring cell is the last column of the line, see {@link #recurringCell}. */
    static List<String> scheduleTail(String line) { var cells = parse(line); return cells.subList(cells.size() - 4, cells.size() - 1); }
    static String recurringCell(String line) { var cells = parse(line); return cells.get(cells.size() - 1); }

    @Test void theFileEndsWithTheThreeScheduleColumnsWithAndWithoutTheLedger() {
        var without = parse(lines(text(fixedQuery.rulesCsv(scheduled(), "", false, "", 90, "", ""))).get(0));
        assertEquals(SCHEDULE_NAMES, without.subList(without.size() - 4, without.size()));
        assertEquals("Evidence collected at", without.get(21), "no existing column moved");
        var with = parse(lines(ledgerFile(fixedQuery, scheduled(), false, ids -> List.of())).get(0));
        assertEquals(SCHEDULE_NAMES, with.subList(with.size() - 4, with.size()));
        assertEquals("Rule identified by name only", with.get(with.size() - 7), "the ledger block ends with the never-in-an-upload column, right before the rulebase column and the schedule columns");
        assertEquals("Never in an upload", with.get(with.size() - 6), "the new column is the last ledger column; the counter and the other ledger columns did not move");
        assertEquals("Rulebase", with.get(with.size() - 5));
        assertEquals("Schedule recurring", with.get(with.size() - 1), "the recurring column is the last column of the file");
        assertEquals(22 + LEDGER_COLUMNS + 1 + 4, with.size());
    }

    @Test void daysLeftComeFromTheJudgementPerAlternativeAndTheInstantIsTheRequestsOne() {
        var rows = lines(text(fixedQuery.rulesCsv(scheduled(), "", false, "", 90, "", "")));
        assertEquals(7, rows.size());
        assertEquals(List.of("5", "YES", NOW), scheduleTail(rows.get(1)), "a one-time schedule ending in five days");
        assertEquals(List.of("", "YES", NOW), scheduleTail(rows.get(2)), "a recurring schedule has no days left, never 0");
        assertEquals(List.of("5 | 3", "YES | YES", NOW), scheduleTail(rows.get(3)), "two alternatives, in the order of the Schedule cell");
        assertEquals(List.of("5 | ", "YES | YES", NOW), scheduleTail(rows.get(4)), "an alternative that is not expiring has an empty place");
        assertEquals(List.of("", "", ""), scheduleTail(rows.get(5)), "no schedule, nothing to judge: empty, not UNKNOWN");
        assertEquals(List.of("2", "NO", NOW), scheduleTail(rows.get(6)), "an unknown device time zone is said");
        assertEquals("NO", recurringCell(rows.get(1)), "a one-time schedule is NO");
        assertEquals("YES", recurringCell(rows.get(2)), "a recurring schedule is YES");
        assertEquals("NO | NO", recurringCell(rows.get(3)), "one place per alternative");
        assertEquals("NO | YES", recurringCell(rows.get(4)), "mixed alternatives keep their own words, in the order of the Schedule cell");
        assertEquals("", recurringCell(rows.get(5)), "no schedule: empty, never NO");
        assertEquals("NO", recurringCell(rows.get(6)), "a one-time schedule with an unknown zone is still readable as one-time");
        assertEquals(cells(rows.get(1)).get(14).split(" \\| ").length, 1);
        assertEquals(2, cells(rows.get(3)).get(14).split(" \\| ").length, "the Schedule cell has the same alternatives as the new cells");
        for (String row : rows.subList(1, 5)) assertEquals(NOW, scheduleTail(row).get(2), "one instant on every row");
        assertTrue(cells(rows.get(6)).get(14).contains("(device timezone unknown)"), "the existing zone label stays");
    }

    @Test void theScheduleStatusKeepsItsWordsAndNoClockIsReadByTheCsvClass() throws Exception {
        var rows = lines(text(fixedQuery.rulesCsv(scheduled(), "", false, "", 90, "", "")));
        assertEquals("active · expiring", cells(rows.get(1)).get(15));
        assertEquals("active", cells(rows.get(2)).get(15));
        var source = java.nio.file.Files.readString(java.nio.file.Path.of("src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyRulesCsv.java"));
        assertFalse(source.contains("Instant.now") || source.contains("Clock"), "the instant arrives in the rule data");
    }

    @Test void aScheduleRuleWithoutAJudgementSaysUnknownThreeTimesAndANoScheduleRuleStaysEmpty() {
        Map<String, Object> judged = new LinkedHashMap<>();
        judged.put("metadata", Map.of("name", "POLICY-PLANT-ALPHA", "collectedAt", NOW));
        Map<String, Object> bare = new LinkedHashMap<>(Map.of("id", "x1", "number", 1, "timeStatus", "active", "schedules", List.of(Map.of("kind", "one-time", "end", endsIn(5), "timezoneKnown", true, "timezone", "UTC"))));
        Map<String, Object> noSchedule = new LinkedHashMap<>(Map.of("id", "x2", "number", 2, "timeStatus", "always"));
        Map<String, Object> asked = new LinkedHashMap<>(bare); asked.put("id", "x3");
        asked.put("scheduleStates", List.of(Map.of("status", "active", "expiring", true, "daysLeft", 5, "timezoneKnown", true, "asOf", NOW)));
        Map<String, Object> noNumber = new LinkedHashMap<>(bare); noNumber.put("id", "x4");
        noNumber.put("scheduleStates", List.of(Map.of("status", "active", "expiring", true, "timezoneKnown", true, "asOf", NOW)));
        judged.put("sections", List.of(Map.of("name", "S", "rules", List.of(bare, noSchedule, asked, noNumber))));
        var rows = lines(new String(PolicyRulesCsv.render(judged, 4, 100).body(), StandardCharsets.UTF_8));
        assertEquals(List.of("UNKNOWN", "UNKNOWN", "UNKNOWN"), scheduleTail(rows.get(1)));
        assertEquals(List.of("", "", ""), scheduleTail(rows.get(2)));
        assertEquals(List.of("5", "YES", NOW), scheduleTail(rows.get(3)));
        assertEquals(List.of("UNKNOWN", "YES", NOW), scheduleTail(rows.get(4)), "expiring with no number is UNKNOWN, never 0");
        assertEquals(List.of("", "", "", ""), List.of(PolicyRulesCsv.scheduleCells(Map.of())));
        assertEquals("UNKNOWN", recurringCell(rows.get(1)), "no judgement: the recurring cell is UNKNOWN too");
        assertEquals("", recurringCell(rows.get(2)), "no schedule: empty, never NO");
        assertEquals("UNKNOWN", recurringCell(rows.get(3)), "a judgement without the recurring key is UNKNOWN, never NO");
    }

    @Test void theRecurringCellSaysYesNoAndUnknownPerAlternativeAndIsTheLastColumn() {
        Map<String, Object> judged = new LinkedHashMap<>();
        judged.put("metadata", Map.of("name", "POLICY-PLANT-ALPHA", "collectedAt", NOW));
        var schedule = Map.of("kind", "one-time", "end", endsIn(5), "timezoneKnown", true, "timezone", "UTC");
        Map<String, Object> yes = new LinkedHashMap<>(Map.of("id", "y1", "number", 1, "timeStatus", "active", "schedules", List.of(schedule, schedule)));
        Map<String, Object> stateYes = new LinkedHashMap<>(Map.of("status", "active", "expiring", false, "timezoneKnown", true, "asOf", NOW));
        stateYes.put("recurring", true);
        Map<String, Object> stateNo = new LinkedHashMap<>(stateYes); stateNo.put("recurring", false);
        Map<String, Object> stateNull = new LinkedHashMap<>(stateYes); stateNull.put("recurring", null);
        Map<String, Object> stateAbsent = new LinkedHashMap<>(stateYes); stateAbsent.remove("recurring");
        yes.put("scheduleStates", List.of(stateYes, stateNo));
        Map<String, Object> unknown = new LinkedHashMap<>(yes); unknown.put("id", "y2"); unknown.put("scheduleStates", List.of(stateNull, stateAbsent));
        Map<String, Object> none = new LinkedHashMap<>(Map.of("id", "y3", "number", 3, "timeStatus", "always"));
        judged.put("sections", List.of(Map.of("name", "S", "rules", List.of(yes, unknown, none))));
        var rows = lines(new String(PolicyRulesCsv.render(judged, 3, 100).body(), StandardCharsets.UTF_8));
        var header = parse(rows.get(0));
        assertEquals("Schedule recurring", header.get(header.size() - 1), "the new header is the last column");
        assertEquals("Schedule evaluated at", header.get(header.size() - 2), "the three existing schedule columns did not move");
        assertEquals("YES | NO", recurringCell(rows.get(1)));
        assertEquals("UNKNOWN | UNKNOWN", recurringCell(rows.get(2)), "null and an absent key are UNKNOWN, never NO");
        assertEquals("", recurringCell(rows.get(3)), "a rule with no schedule leaves the cell empty, never NO");
        for (String row : rows) assertEquals(header.size(), parse(row).size(), "every row has the same number of columns");
    }

    @Test void aMaskedFileCarriesTheSameScheduleCells() {
        var unmasked = lines(text(fixedQuery.rulesCsv(scheduled(), "", false, "", 90, "", "")));
        var masked = lines(text(fixedQuery.rulesCsv(scheduled(), "", true, "", 90, "", "")));
        for (int i = 1; i < unmasked.size(); i++) assertEquals(scheduleTail(unmasked.get(i)), scheduleTail(masked.get(i)), "row " + i);
    }

    @Test void theListBodyCarriesTheScheduleStatesOfTheRequestInstant() {
        JsonNode body = mapper.valueToTree(fixedQuery.page(scheduled(), 0, "", false, "", 90, "", "").body());
        var rules = body.path("sections").get(0).path("rules");
        assertEquals(6, rules.size());
        assertEquals(1, rules.get(0).path("scheduleStates").size());
        assertEquals(2, rules.get(2).path("scheduleStates").size());
        assertEquals(0, rules.get(4).path("scheduleStates").size());
        assertEquals(FIXED.toString(), rules.get(0).path("scheduleStates").get(0).path("asOf").asText());
        assertEquals(5, rules.get(0).path("scheduleStates").get(0).path("daysLeft").asInt());
        assertTrue(rules.get(1).path("scheduleStates").get(0).path("daysLeft").isNull());
    }
}
