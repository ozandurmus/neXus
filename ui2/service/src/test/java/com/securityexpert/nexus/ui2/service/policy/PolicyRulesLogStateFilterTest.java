package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * The "Seen in logs" rule filter (backlog rule_recertification_campaigns__rules_filter_seen_in_logs): {@code logState} on the
 * rule list and on rules.csv narrows the rules to one usage-ledger state after the query and usage filters and before sorting
 * and paging, from ONE ledger call; an unreadable or absent ledger narrows nothing and says so; the answer carries what it
 * counted. Synthetic names only.
 */
class PolicyRulesLogStateFilterTest {
    static final String NOW = "2026-11-30T08:00:00Z";
    static final RouRuleLedgerView.State SEEN = RouRuleLedgerView.State.SEEN, NOT_SEEN = RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD,
        NOT_EVALUABLE = RouRuleLedgerView.State.NOT_EVALUABLE, NO_DAYS = RouRuleLedgerView.State.NO_LEDGER_DAYS, UNKNOWN = RouRuleLedgerView.State.UNKNOWN;
    final ObjectMapper mapper = new ObjectMapper();
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper,
        new TopologyNamePseudonymizer(new byte[32]), null, new SubnetPreservingIpMasker(new byte[32]));

    static Rule rule(String id, int number, HitCounts hits) {
        return PolicyRulesCsvTest.rule(id, number, "Rule PLANT " + id, true, PolicyRulesCsvTest.cell("host-a"), "Accept", "", hits, Map.of());
    }
    static PolicySnapshot snapshot(List<Rule> rules) {
        var metadata = new Metadata("p1", "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-ALPHA", NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT-ONE", "CP access layer", null, rules)), PolicyRulesCsvTest.objects());
    }
    /** r1 SEEN, r2 NOT_SEEN, r3 NOT_EVALUABLE, r4 NO_LEDGER_DAYS, r5 UNKNOWN, r6 has no ledger entry (counts as UNKNOWN). r2 and r5 never had a hit. */
    PolicySnapshot sixRules() {
        return snapshot(List.of(rule("r1", 1, PolicyRulesCsvTest.hits(12L, "2026-11-20T10:00:00Z")), rule("r2", 2, PolicyRulesCsvTest.hits(0L, null)),
            rule("r3", 3, PolicyRulesCsvTest.hits(3L, "2026-11-25T10:00:00Z")), rule("r4", 4, PolicyRulesCsvTest.hits(4L, "2026-11-25T10:00:00Z")),
            rule("r5", 5, PolicyRulesCsvTest.hits(0L, null)), rule("r6", 6, PolicyRulesCsvTest.hits(5L, "2026-11-26T10:00:00Z"))));
    }
    static RouRuleLedgerView.RuleLedger of(String id, RouRuleLedgerView.State state, RouRuleLedgerView.Reason reason) {
        return new RouRuleLedgerView.RuleLedger(id, state, reason, null, null, 0L, 0, 0, 0, null, null, 0, false, false);
    }
    static List<RouRuleLedgerView.RuleLedger> sixEntries() {
        return List.of(of("r1", SEEN, null), of("r2", NOT_SEEN, null), of("r3", NOT_EVALUABLE, null), of("r4", NO_DAYS, null),
            of("r5", UNKNOWN, RouRuleLedgerView.Reason.SHARED_LEDGER_KEY));
    }
    /** A ledger function over the fixed answer that counts its calls and keeps what it was asked. */
    static final class Counting implements Function<List<String>, List<RouRuleLedgerView.RuleLedger>> {
        final AtomicInteger calls = new AtomicInteger();
        final List<List<String>> asked = new ArrayList<>();
        final List<RouRuleLedgerView.RuleLedger> answer;
        Counting(List<RouRuleLedgerView.RuleLedger> answer) { this.answer = answer; }
        public List<RouRuleLedgerView.RuleLedger> apply(List<String> ids) { calls.incrementAndGet(); asked.add(ids); return answer; }
    }

    JsonNode list(PolicySnapshot snapshot, int page, String q, String hitFilter, String sort, String logState, Function<List<String>, List<RouRuleLedgerView.RuleLedger>> ledger) {
        return mapper.valueToTree(query.page(snapshot, page, q, false, hitFilter, 90, sort, sort.isEmpty() ? "" : "asc", logState, ledger).body());
    }
    static List<String> ids(JsonNode body) {
        List<String> ids = new ArrayList<>();
        for (JsonNode section : body.path("sections")) for (JsonNode rule : section.path("rules")) ids.add(rule.path("id").asText());
        return ids;
    }

    @Test void eachStateReturnsExactlyItsRulesAndTheAnswerSaysWhatItCounted() {
        var snapshot = sixRules();
        Map<String, List<String>> expected = Map.of("SEEN", List.of("r1"), "NOT_SEEN_IN_COVERED_PERIOD", List.of("r2"), "NOT_EVALUABLE", List.of("r3"),
            "NO_LEDGER_DAYS", List.of("r4"), "UNKNOWN", List.of("r5", "r6"));
        for (var state : expected.entrySet()) {
            var body = list(snapshot, 0, "", "", "", state.getKey(), new Counting(sixEntries()));
            assertEquals(state.getValue(), ids(body), state.getKey());
            assertEquals(state.getValue().size(), body.path("total").asInt(), state.getKey());
            var block = body.path("logFilter");
            assertEquals(state.getKey(), block.path("state").asText());
            assertEquals(state.getValue().size(), block.path("matched").asInt());
            assertEquals(6, block.path("evaluated").asInt());
            assertTrue(block.path("unreadable").isBoolean() && !block.path("unreadable").asBoolean());
            assertEquals(4, block.size(), "state, matched, evaluated, unreadable and nothing else");
        }
    }

    @Test void withoutALogStateTheAnswerIsAsBeforeAndTheLedgerIsNotAsked() {
        var ledger = new Counting(sixEntries());
        var body = list(sixRules(), 0, "", "", "", "", ledger);
        assertEquals(List.of("r1", "r2", "r3", "r4", "r5", "r6"), ids(body));
        assertTrue(body.path("logFilter").isMissingNode());
        assertEquals(0, ledger.calls.get());
        assertEquals(6, body.path("total").asInt());
    }

    @Test void theFilterIsTheIntersectionWithTheOtherFiltersAndAsksTheLedgerOnceForTheSurvivors() {
        var snapshot = sixRules();
        var ledger = new Counting(sixEntries());
        var body = list(snapshot, 0, "", "never", "", "NOT_SEEN_IN_COVERED_PERIOD", ledger);
        assertEquals(List.of("r2"), ids(body));
        assertEquals(1, ledger.calls.get(), "one ledger call per request");
        assertEquals(List.of(List.of("r2", "r5")), ledger.asked, "only the rules the other filters kept are looked up");
        assertEquals(2, body.path("logFilter").path("evaluated").asInt());
        assertEquals(1, body.path("logFilter").path("matched").asInt());
        // The typed query narrows first as well, and a sort does not change the count.
        var queried = new Counting(sixEntries());
        var sorted = list(snapshot, 0, "action='accept' AND hits>3", "", "number", "SEEN", queried);
        assertEquals(List.of("r1"), ids(sorted));
        assertEquals(List.of(List.of("r1", "r4", "r6")), queried.asked);
        assertEquals(1, queried.calls.get());
        assertEquals(3, sorted.path("logFilter").path("evaluated").asInt());
        assertEquals(List.of("r6"), ids(list(snapshot, 0, "hits>3", "", "number", "UNKNOWN", new Counting(sixEntries()))));
    }

    @Test void pagingAndTheTotalCountTheNarrowedList() {
        List<Rule> rules = new ArrayList<>();
        List<RouRuleLedgerView.RuleLedger> entries = new ArrayList<>();
        for (int i = 1; i <= 450; i++) {
            String id = "r" + i;
            rules.add(rule(id, i, PolicyRulesCsvTest.hits(1L, "2026-11-20T10:00:00Z")));
            entries.add(of(id, i % 2 == 0 ? NOT_SEEN : SEEN, null));
        }
        var snapshot = snapshot(rules);
        var first = list(snapshot, 0, "", "", "", "NOT_SEEN_IN_COVERED_PERIOD", new Counting(entries));
        var second = list(snapshot, 1, "", "", "", "NOT_SEEN_IN_COVERED_PERIOD", new Counting(entries));
        var third = list(snapshot, 2, "", "", "", "NOT_SEEN_IN_COVERED_PERIOD", new Counting(entries));
        assertEquals(200, ids(first).size());
        assertEquals(25, ids(second).size());
        assertEquals(0, ids(third).size());
        for (var body : List.of(first, second, third)) {
            assertEquals(225, body.path("total").asInt());
            assertEquals(225, body.path("logFilter").path("matched").asInt());
            assertEquals(450, body.path("logFilter").path("evaluated").asInt());
        }
        assertTrue(ids(first).stream().allMatch(id -> Integer.parseInt(id.substring(1)) % 2 == 0));
        assertEquals("r2", ids(first).get(0));
        assertEquals("r450", ids(second).get(24));
    }

    @Test void anUnreadableOrAbsentLedgerNarrowsNothingAndSaysSo() {
        var snapshot = sixRules();
        List<Function<List<String>, List<RouRuleLedgerView.RuleLedger>>> broken = new ArrayList<>();
        broken.add(null);
        broken.add(ids -> { throw new IllegalStateException("synthetic ledger outage"); });
        broken.add(ids -> null);
        broken.add(ids -> ids.stream().map(id -> of(id, UNKNOWN, RouRuleLedgerView.Reason.LEDGER_UNREADABLE)).toList());
        broken.add(ids -> ids.stream().map(id -> of(id, UNKNOWN, RouRuleLedgerView.Reason.SNAPSHOT_UNREADABLE)).toList());
        for (var ledger : broken) for (String state : List.of("SEEN", "NOT_SEEN_IN_COVERED_PERIOD", "UNKNOWN")) {
            var body = list(snapshot, 0, "", "", "", state, ledger);
            assertEquals(List.of("r1", "r2", "r3", "r4", "r5", "r6"), ids(body), "every rule stays: never an empty table that looks like 'nothing to see'");
            assertEquals(6, body.path("total").asInt());
            assertTrue(body.path("logFilter").path("unreadable").asBoolean());
            assertEquals(0, body.path("logFilter").path("matched").asInt());
            assertEquals(6, body.path("logFilter").path("evaluated").asInt());
        }
    }

    @Test void aLogStateThatMatchesNothingIsAnHonestEmptyListNotAWarning() {
        var body = list(sixRules(), 0, "name='NO-SUCH-RULE'", "", "", "SEEN", new Counting(sixEntries()));
        assertEquals(List.of(), ids(body));
        assertEquals(0, body.path("logFilter").path("evaluated").asInt());
        assertFalse(body.path("logFilter").path("unreadable").asBoolean());
    }

    @Test void anInvalidStateIsRefusedByTheServiceAndTheCsv() {
        for (String bad : List.of("seen", "NOT_SEEN", "UNUSED", "SEEN ", "1")) {
            assertThrows(IllegalArgumentException.class, () -> list(sixRules(), 0, "", "", "", bad, new Counting(sixEntries())), bad);
            assertThrows(IllegalArgumentException.class, () -> query.rulesCsv(sixRules(), "", false, "", 90, "", "", new Counting(sixEntries()), bad), bad);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------- route

    PolicyController controller(PolicyQueryService service, PolicySnapshot snapshot, RouRuleLedgerView view) {
        var spied = spy(service);
        doReturn(Optional.of(snapshot)).when(spied).find("p1");
        return new PolicyController(spied, new PolicyBulkhead(), new PolicyHygieneFleetSummary(spied), null, view);
    }
    RouRuleLedgerView viewOver(RouRuleLedgerViewBulkTest.Counting ledger, PolicySnapshot snapshot) { return PolicyRulesCsvTest.viewOf(ledger, snapshot); }
    @SuppressWarnings("unchecked")
    static JsonNode json(org.springframework.http.ResponseEntity<?> response) {
        return new ObjectMapper().valueToTree(((PolicyResponse) response.getBody()).body());
    }

    /** The real view over a counting repository: r1 SEEN (usage row), r2 NOT_SEEN (a covered day), the rest NO_LEDGER_DAYS. */
    RouRuleLedgerViewBulkTest.Counting seeded() {
        var ledger = new RouRuleLedgerViewBulkTest.Counting();
        String seen = PolicySnapshot.ref("cp", "p1", "uid-r1-0000"), quiet = PolicySnapshot.ref("cp", "p1", "uid-r2-0000");
        ledger.usage.add(new RouLedgerRepository.UsageRow(seen, RouLedgerRepository.Dimension.RULE, "", Instant.parse("2026-11-28T09:00:00Z"),
            Instant.parse("2026-11-29T17:30:00Z"), 42, 2, null, null, false));
        ledger.coverage.add(new RouLedgerRepository.CoverageRow(quiet, LocalDate.parse("2026-11-29"), RouLedgerRepository.CoverageWord.COVERED, 0,
            RouLedgerRepository.SnapshotBasis.SNAPSHOT_IN_FORCE));
        return ledger;
    }

    @Test void theListRouteNarrowsFromOneUsageReadAndOneCoverageRead() {
        var snapshot = sixRules();
        var ledger = seeded();
        var controller = controller(query, snapshot, viewOver(ledger, snapshot));
        var response = controller.filteredPage("p1", 0, "", "", 90, "", "", "NOT_SEEN_IN_COVERED_PERIOD", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(List.of("r2"), ids(json(response)));
        assertEquals(1, ledger.usageCalls, "one usage read for the whole request");
        assertEquals(1, ledger.coverageCalls, "one coverage read for the whole request, never one per rule or per page row");
        assertEquals(1, json(response).path("logFilter").path("matched").asInt());
        assertEquals(6, json(response).path("logFilter").path("evaluated").asInt());
        var seen = controller.filteredPage("p1", 0, "", "", 90, "", "", "SEEN", new MockHttpServletRequest());
        assertEquals(List.of("r1"), ids(json(seen)));
        var noDays = controller.filteredPage("p1", 0, "", "", 90, "", "", "NO_LEDGER_DAYS", new MockHttpServletRequest());
        assertEquals(List.of("r3", "r4", "r5", "r6"), ids(json(noDays)));
    }

    @Test void theListRouteRefusesAnInvalidStateAndKeepsTheOldCallsWorking() {
        var snapshot = sixRules();
        var controller = controller(query, snapshot, viewOver(seeded(), snapshot));
        for (String bad : List.of("bogus", "seen", "NOT_SEEN"))
            assertEquals(400, controller.filteredPage("p1", 0, "", "", 90, "", "", bad, new MockHttpServletRequest()).getStatusCode().value(), bad);
        assertEquals(400, controller.rulesCsv("p1", "", "", 90, "", "", "bogus", new MockHttpServletRequest()).getStatusCode().value());
        var old = controller.filteredPage("p1", 0, "", "", 90, "", "", new MockHttpServletRequest());
        assertEquals(200, old.getStatusCode().value());
        assertTrue(json(old).path("logFilter").isMissingNode());
        assertEquals(6, json(old).path("total").asInt());
    }

    @Test void anUnreadableLedgerThroughTheRouteIs200WithAllRulesAndTheFlag() {
        var snapshot = sixRules();
        var ledger = seeded();
        ledger.failCoverage = true;
        var response = controller(query, snapshot, viewOver(ledger, snapshot)).filteredPage("p1", 0, "", "", 90, "", "", "SEEN", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(6, ids(json(response)).size());
        assertTrue(json(response).path("logFilter").path("unreadable").asBoolean());
    }

    @Test void aControllerWithoutALedgerBehavesAsAllUnknown() {
        var snapshot = sixRules();
        var spied = spy(query);
        doReturn(Optional.of(snapshot)).when(spied).find("p1");
        var controller = new PolicyController(spied);
        var response = controller.filteredPage("p1", 0, "", "", 90, "", "", "NOT_SEEN_IN_COVERED_PERIOD", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals(6, ids(json(response)).size(), "not an error and not an empty list");
        assertTrue(json(response).path("logFilter").path("unreadable").asBoolean());
        var csv = controller.rulesCsv("p1", "", "", 90, "", "", "SEEN", new MockHttpServletRequest());
        assertEquals(200, csv.getStatusCode().value());
        assertEquals(7, new String((byte[]) csv.getBody(), StandardCharsets.UTF_8).split("\r\n").length, "the header and all six rules");
    }

    @Test void aMaskedCallerCanFilterAndGetsTheSameCountsAndNoRawText() {
        var snapshot = sixRules();
        var request = PolicyRulesCsvTest.masked();
        var controller = controller(query, snapshot, viewOver(seeded(), snapshot));
        var masked = controller.filteredPage("p1", 0, "", "", 90, "", "", "NOT_SEEN_IN_COVERED_PERIOD", request);
        var plain = controller.filteredPage("p1", 0, "", "", 90, "", "", "NOT_SEEN_IN_COVERED_PERIOD", new MockHttpServletRequest());
        assertEquals(json(plain).path("logFilter"), json(masked).path("logFilter"));
        assertEquals(ids(json(plain)), ids(json(masked)));
        var block = json(masked).path("logFilter").toString();
        assertFalse(block.contains("PLANT") || block.contains("MGR") || block.contains("p1"));
    }

    // ---------------------------------------------------------------------------------------------------------------- rules.csv

    @Test void theCsvWritesOnlyTheRowsOfTheStateFromTheSameOneCall() {
        var snapshot = sixRules();
        var ledger = new Counting(sixEntries());
        var csv = query.rulesCsv(snapshot, "", false, "", 90, "", "", ledger, "NOT_SEEN_IN_COVERED_PERIOD");
        var rows = PolicyRulesCsvTest.lines(PolicyRulesCsvTest.text(csv));
        assertEquals(2, rows.size());
        assertEquals("2", PolicyRulesCsvTest.parse(rows.get(1)).get(1));
        assertEquals("NOT_SEEN_IN_COVERED_PERIOD", PolicyRulesCsvTest.ledgerCellsOf(rows.get(1)).get(0));
        assertEquals(1, ledger.calls.get(), "the call that narrowed the list also fills the Seen in logs columns");
        assertFalse(csv.capped());
        var unknown = PolicyRulesCsvTest.lines(PolicyRulesCsvTest.text(query.rulesCsv(snapshot, "", false, "", 90, "", "", new Counting(sixEntries()), "UNKNOWN")));
        assertEquals(3, unknown.size());
        assertEquals(List.of("UNKNOWN", "UNKNOWN"), List.of(PolicyRulesCsvTest.ledgerCellsOf(unknown.get(1)).get(0), PolicyRulesCsvTest.ledgerCellsOf(unknown.get(2)).get(0)));
        // No state: the file is the whole policy, as before.
        assertEquals(7, PolicyRulesCsvTest.lines(PolicyRulesCsvTest.text(query.rulesCsv(snapshot, "", false, "", 90, "", "", new Counting(sixEntries()), ""))).size());
    }

    @Test void theCsvCapCountsTheNarrowedListAndAnUnreadableLedgerWritesEveryRuleUnknown() {
        var snapshot = sixRules();
        var capped = new PolicyQueryService(mock(TransactionBoundary.class), mapper, new TopologyNamePseudonymizer(new byte[32]), null,
            new SubnetPreservingIpMasker(new byte[32])).rulesCsvCap(1);
        var narrow = capped.rulesCsv(snapshot, "", false, "", 90, "", "", new Counting(sixEntries()), "UNKNOWN");
        assertTrue(narrow.capped(), "two rules matched and the file holds one");
        assertEquals(3, PolicyRulesCsvTest.lines(PolicyRulesCsvTest.text(narrow)).size());
        var exact = capped.rulesCsv(snapshot, "", false, "", 90, "", "", new Counting(sixEntries()), "SEEN");
        assertFalse(exact.capped(), "one matching rule fits the cap exactly: the count is of the narrowed list");
        var broken = query.rulesCsv(snapshot, "", false, "", 90, "", "", ids -> { throw new IllegalStateException("synthetic ledger outage"); }, "SEEN");
        var rows = PolicyRulesCsvTest.lines(PolicyRulesCsvTest.text(broken));
        assertEquals(7, rows.size());
        for (String row : rows.subList(1, rows.size()))
            assertEquals(List.of("UNKNOWN", "", "", "", "", "", "", "", "", "LEDGER_UNREADABLE", "", ""), PolicyRulesCsvTest.ledgerCellsOf(row));
    }

    @Test void theCsvRouteNarrowsFromOneUsageReadAndOneCoverageRead() {
        var snapshot = sixRules();
        var ledger = seeded();
        var response = controller(query, snapshot, viewOver(ledger, snapshot)).rulesCsv("p1", "", "", 90, "", "", "NOT_SEEN_IN_COVERED_PERIOD", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertNull(response.getHeaders().getFirst("X-Rows-Capped"));
        var rows = PolicyRulesCsvTest.lines(new String((byte[]) response.getBody(), StandardCharsets.UTF_8));
        assertEquals(2, rows.size());
        assertEquals("NOT_SEEN_IN_COVERED_PERIOD", PolicyRulesCsvTest.ledgerCellsOf(rows.get(1)).get(0));
        assertEquals(1, ledger.usageCalls);
        assertEquals(1, ledger.coverageCalls);
    }
}
