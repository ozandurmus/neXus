package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.csv;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.pan;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Limits;
import java.util.*;
import org.junit.jupiter.api.Test;

/** From an uploaded log and a stored policy to an answer that says no more than its evidence. The stored policy is of 2026-10-09T12:00Z. */
class RuleTighteningAnalysisTest {
    static final String HEADER = "src,dst,port,proto,rule,time,action\n", EARLY = "2026-10-01T10:00:00Z", LATE = "2026-10-02T10:00:00Z";
    static final Limits TWO_DAYS = new Limits(1000, 50, 200, 2);
    static Map<String, String> mapping() {
        return new HashMap<>(Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "rule", "rule", "time", "time", "action", "action"));
    }
    static Rule dated(Rule rule) { return edit(rule, rule.source(), Map.of("last-modified", List.of("2026-09-01T00:00:00Z"))); }
    static PolicySnapshot broad(Rule... later) {
        var rules = new ArrayList<Rule>(); rules.add(dated(rule("r1", "any", "any", "allow", true))); rules.addAll(List.of(later));
        return pan(rules.toArray(Rule[]::new));
    }
    static Map<String, Object> run(PolicySnapshot snapshot, String rows) throws Exception { return RuleTighteningAnalysis.analyze(snapshot, csv(HEADER + rows), mapping(), "r1", TWO_DAYS); }
    static String row(String source, String destination, int port, String time) { return source + "," + destination + "," + port + ",tcp,uuid-r1," + time + ",allow\n"; }
    static final String FOUR = row("192.0.2.10", "198.51.100.10", 443, EARLY) + row("192.0.2.11", "198.51.100.10", 443, LATE)
        + row("192.0.2.20", "198.51.100.20", 1521, EARLY) + row("192.0.2.30", "198.51.100.30", 22, LATE) + row("192.0.2.30", "198.51.100.30", 22, EARLY);
    static void refused(String reason, Map<String, Object> result) {
        assertEquals("NOT_ELIGIBLE", result.get("status")); assertEquals(List.of(reason), result.get("reasons")); assertFalse(result.containsKey("proposedRules"));
    }
    static void gap(String reason, Map<String, Object> result) {
        assertEquals("INSUFFICIENT_EVIDENCE", result.get("status"), result.toString()); assertEquals(List.of(reason), result.get("reasons"));
    }

    @Test void aBroadRuleBecomesExactRulesThatStayProvisional() throws Exception {
        var result = run(broad(), FOUR);
        assertEquals("PROVISIONAL_RECOMMENDATION", result.get("status"), result.toString());
        var rules = (List<?>) result.get("proposedRules"); assertEquals(3, rules.size());
        var first = (Map<?, ?>) rules.get(0);
        assertEquals(List.of("192.0.2.10-192.0.2.11"), first.get("source")); assertEquals(List.of("tcp/443"), first.get("service")); assertEquals(2L, first.get("distinctFlows"));
        assertEquals(EARLY, first.get("firstSeen")); assertEquals(LATE, first.get("lastSeen"));
        assertEquals("4", result.get("combinationsAfter")); assertEquals("2417851639229258349412352", result.get("combinationsBefore"));
        assertEquals(3L, result.get("flowsSeenOnOneDay"));
        // The same four relations in one rule: 4 sources x 3 destinations x 3 ports, so 32 combinations nobody was seen using.
        var single = (Map<?, ?>) result.get("singleRule");
        assertEquals(false, single.get("selectable")); assertEquals("36", single.get("combinations")); assertEquals("32", single.get("unobservedCombinations"));
        assertEquals(List.of("tcp/22", "tcp/443", "tcp/1521"), single.get("service"));
        assertEquals("NO_LATER_ALLOW", ((Map<?, ?>) result.get("afterRemoval")).get("outcome"));
        assertTrue(result.get("limitations").toString().contains("not authorized"));
        assertEquals(result, run(broad(), FOUR), "equal input gives an equal answer");
    }

    @Test void oneRuleMayBeChosenOnlyWhenItOpensNothingUnobserved() throws Exception {
        var result = run(broad(), row("192.0.2.10", "198.51.100.10", 443, EARLY) + row("192.0.2.15", "198.51.100.10", 443, LATE));
        assertEquals(1, result.get("rulesNeeded")); var single = (Map<?, ?>) result.get("singleRule");
        assertEquals(true, single.get("selectable")); assertEquals("0", single.get("unobservedCombinations"));
        assertEquals(((Map<?, ?>) ((List<?>) result.get("proposedRules")).get(0)).get("source"), single.get("source"));
    }

    @Test void onlyTheLogsOwnRuleIdentityGivesARowToTheRule() throws Exception {
        var snapshot = broad(rule("r2", "any", "any", "deny", true));
        var result = run(snapshot, FOUR + "203.0.113.1,198.51.100.10,443,tcp,uuid-r2," + LATE + ",allow\n" + "203.0.113.2,198.51.100.10,443,tcp,uuid-r2," + LATE + ",encrypt\n"
            + "bad,row,x,tcp,uuid-r2," + LATE + ",allow\n");
        assertEquals("PROVISIONAL_RECOMMENDATION", result.get("status"), result.toString());
        assertFalse(result.get("proposedRules").toString().contains("203.0.113"));
        var evidence = (Map<?, ?>) result.get("evidence"); assertEquals(3L, evidence.get("otherRuleRows")); assertEquals(0L, evidence.get("unknownRuleRows"));
        var none = mapping(); none.remove("rule");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> RuleTighteningAnalysis.analyze(snapshot, csv(HEADER + FOUR), none, "r1", TWO_DAYS)).getMessage().startsWith("CSV_MAPPING"));
        for (String missing : new String[]{null, " "}) assertTrue(assertThrows(IllegalArgumentException.class, () -> RuleTighteningAnalysis.analyze(snapshot, csv(HEADER + FOUR), mapping(), missing, TWO_DAYS)).getMessage().startsWith("RULE_REQUIRED"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> RuleTighteningAnalysis.analyze(snapshot, csv(HEADER + FOUR), mapping(), "r9", TWO_DAYS)).getMessage().startsWith("RULE_NOT_FOUND"));
    }

    @Test void everyEvidenceGapIsNamed() throws Exception {
        gap("INVALID_ROWS", run(broad(), FOUR + "bad,198.51.100.1,443,tcp,uuid-r1," + LATE + ",allow\n"));
        gap("ROWS_WITHOUT_RULE_IDENTITY", run(broad(), FOUR + "192.0.2.9,198.51.100.1,443,tcp,," + LATE + ",allow\n"));
        gap("FLOWS_NOT_IPV4_TCP_UDP", run(broad(), FOUR + "192.0.2.9,198.51.100.1,0,icmp,uuid-r1," + LATE + ",allow\n"));
        gap("FLOWS_NOT_IPV4_TCP_UDP", run(broad(), FOUR + "2001:db8::1,2001:db8::2,443,tcp,uuid-r1," + LATE + ",allow\n"));
        gap("OBSERVATION_TOO_SHORT", run(broad(), row("192.0.2.10", "198.51.100.10", 443, EARLY)));
        gap("POLICY_OLDER_THAN_LOG", run(broad(), FOUR + row("192.0.2.10", "198.51.100.10", 443, "2026-10-10T00:00:00Z")));
        gap("RULE_CHANGE_DATE_UNKNOWN", run(pan(rule("r1", "any", "any", "allow", true)), FOUR));
        gap("RULE_CHANGED_DURING_PERIOD", run(pan(edit(rule("r1", "any", "any", "allow", true), cell("any"), Map.of("last-modified", List.of(LATE)))), FOUR));
        // The stored rule is the /24; the log names it for a source outside.
        gap("FLOWS_OUTSIDE_STORED_RULE", run(pan(dated(rule("r1", "net", "any", "allow", true))), FOUR + row("203.0.113.7", "198.51.100.10", 443, LATE)));
    }

    @Test void blockedTrafficNeverBecomesARule() throws Exception {
        var result = run(broad(), FOUR + "192.0.2.99,198.51.100.99,23,tcp,uuid-r1," + LATE + ",deny\n");
        assertEquals("PROVISIONAL_RECOMMENDATION", result.get("status")); assertEquals(1L, ((Map<?, ?>) result.get("evidence")).get("notAcceptedRows"));
        assertFalse(result.get("proposedRules").toString().contains("192.0.2.99"));
        assertEquals("NO_TRAFFIC_OBSERVED", run(broad(), "192.0.2.99,198.51.100.99,23,tcp,uuid-r1," + LATE + ",deny\n").get("status"));
    }

    @Test void anActionThatIsNeitherAcceptedNorADropWordIsAGap() throws Exception {
        for (String action : new String[]{"Encrypt", "decrypt", "", "  "}) {
            var result = run(broad(), FOUR + "192.0.2.99,198.51.100.99,23,tcp,uuid-r1," + LATE + "," + action + "\n");
            gap("ACTION_VALUES_NOT_RECOGNISED", result);
            var evidence = (Map<?, ?>) result.get("evidence");
            assertEquals(1L, evidence.get("unrecognisedActionRows")); assertEquals(0L, evidence.get("notAcceptedRows"));
            assertFalse(result.get("proposedRules").toString().contains("192.0.2.99"));
            assertFalse(result.toString().toLowerCase(Locale.ROOT).contains("crypt"), "the raw value is never echoed");
        }
        var dropped = run(broad(), FOUR + "192.0.2.99,198.51.100.99,23,tcp,uuid-r1," + LATE + ", Dropped \n");
        assertEquals("PROVISIONAL_RECOMMENDATION", dropped.get("status"), dropped.toString());
        assertEquals(1L, ((Map<?, ?>) dropped.get("evidence")).get("notAcceptedRows"));
    }

    @Test void anUnknownRuleIdentityIsAGapUnlessItsFlowIsClearlyOutsideTheRule() throws Exception {
        for (String flow : new String[]{"203.0.113.2,198.51.100.10,443,tcp", "bad,198.51.100.10,443,tcp", "203.0.113.2,198.51.100.10,0,icmp",
                "2001:db8::1,2001:db8::2,443,tcp", "203.0.113.2,198.51.100.10,x,tcp"}) {
            var result = run(broad(), FOUR + flow + ",not-stored," + LATE + ",allow\n");
            gap("ROWS_WITH_UNKNOWN_RULE", result);
            var evidence = (Map<?, ?>) result.get("evidence");
            assertEquals(1L, evidence.get("unknownRuleRows")); assertEquals(1L, evidence.get("unknownRuleRowsInside"));
            assertFalse(result.get("proposedRules").toString().contains("203.0.113"));
        }
        var outside = run(pan(dated(rule("r1", "net", "any", "allow", true))), FOUR + "203.0.113.7,198.51.100.10,443,tcp,not-stored," + LATE + ",allow\n");
        assertEquals("PROVISIONAL_RECOMMENDATION", outside.get("status"), outside.toString());
        var evidence = (Map<?, ?>) outside.get("evidence");
        assertEquals(1L, evidence.get("unknownRuleRows")); assertEquals(0L, evidence.get("unknownRuleRowsInside"));
        var padded = run(broad(), FOUR.replace(",uuid-r1,", ", uuid-r1 ,"));
        assertEquals("PROVISIONAL_RECOMMENDATION", padded.get("status"), padded.toString());
        assertEquals(5L, ((Map<?, ?>) padded.get("evidence")).get("ruleRows"));
    }

    @Test void rulesThatCannotBeNarrowedSafelyAreRefusedWithTheirReason() throws Exception {
        refused("NOT_AN_ALLOW_RULE", run(pan(rule("r1", "any", "any", "deny", true)), FOUR));
        refused("RULE_NOT_ENABLED", run(pan(rule("r1", "any", "any", "allow", false)), FOUR));
        refused("RULE_NOT_ENABLED", run(pan(rule("r1", "any", "any", "allow", null)), FOUR));
        refused("RULE_NOT_RESOLVED: unresolved object", run(pan(rule("r1", "missing", "any", "allow", true)), FOUR));
        refused("RULE_NOT_RESOLVED: user or category constraint", run(pan(edit(rule("r1", "any", "any", "allow", true), cell("any"), Map.of("source-user", List.of("USER-GROUP-SYNTHETIC")))), FOUR));
        refused("RULE_NOT_RESOLVED: negated selector", run(pan(edit(rule("r1", "any", "any", "allow", true), new Cell(List.of("any"), true), Map.of())), FOUR));
        refused("UNSUPPORTED_VENDOR", run(sections("FGT", panSection("Shared", "pre-rulebase", rule("r1", "any", "any", "allow", true))), FOUR));
        var base = broad();
        refused("SNAPSHOT_INCOMPLETE", run(new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of(new CollectionFailure("layer", "TIMEOUT"))), FOUR));
    }

    @Test void limitsEndInManualReviewWithoutAProposal() throws Exception {
        var rules = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + FOUR), mapping(), "r1", TWO_DAYS.withMaxRules(2));
        assertEquals("MANUAL_REVIEW_REQUIRED", rules.get("status")); assertEquals(List.of("RULE_EXPANSION_LIMIT_EXCEEDED"), rules.get("reasons"));
        assertEquals(3, rules.get("rulesNeeded")); assertFalse(rules.containsKey("proposedRules"));
        var flows = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + FOUR), mapping(), "r1", new Limits(2, 50, 200, 2));
        assertEquals("MANUAL_REVIEW_REQUIRED", flows.get("status")); assertEquals(List.of("FLOW_LIMIT_EXCEEDED"), flows.get("reasons")); assertFalse(flows.containsKey("proposedRules"));
    }

    /** {@code count} relations no two of which agree in two cells, so each is a rule of its own. */
    static String apart(int count) {
        var rows = new StringBuilder();
        for (int i = 0; i < count; i++) rows.append(row(i < 256 ? "192.0.2." + i : "203.0.113." + (i - 256), "198.51.100.10", 1000 + i, EARLY));
        return rows.toString();
    }

    @Test void moreThanFiftyRulesAreProposedAndOnlyOverFiveHundredAreRefused() throws Exception {
        var sixty = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + apart(60)), mapping(), "r1", Limits.DEFAULT);
        assertNotEquals("MANUAL_REVIEW_REQUIRED", sixty.get("status"), sixty.get("reasons").toString());
        var rules = (List<?>) sixty.get("proposedRules");
        assertEquals(60, rules.size());
        for (Object rule : rules) assertEquals(1L, ((Map<?, ?>) rule).get("distinctFlows"));
        var over = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + apart(501)), mapping(), "r1", Limits.DEFAULT);
        assertEquals("MANUAL_REVIEW_REQUIRED", over.get("status")); assertEquals(List.of("RULE_EXPANSION_LIMIT_EXCEEDED"), over.get("reasons"));
        assertEquals(501, over.get("rulesNeeded")); assertFalse(over.containsKey("proposedRules"));
    }

    static final Limits LARGE = new Limits(10_000, 50, 200, 2);
    static Map<?, ?> narrowing(Map<String, Object> result) { return (Map<?, ?>) result.get("narrowing"); }
    static Map<?, ?> cellView(Map<String, Object> result, int index) { return (Map<?, ?>) ((List<?>) narrowing(result).get("cells")).get(index); }
    static List<String> ids(Map<String, Object> result) {
        return ((List<?>) narrowing(result).get("options")).stream().map(o -> (String) ((Map<?, ?>) o).get("id")).toList();
    }
    static Map<?, ?> option(Map<String, Object> result, String id) {
        return ((List<?>) narrowing(result).get("options")).stream().<Map<?, ?>>map(o -> (Map<?, ?>) o).filter(o -> id.equals(o.get("id"))).findFirst().orElseThrow();
    }
    static Map<?, ?> firstRule(Map<?, ?> option) { return (Map<?, ?>) ((List<?>) option.get("rules")).get(0); }
    static String day(int day) { return "2026-10-0" + day + "T10:00:00Z"; }

    @Test void anInternetFacingRuleCanStillNarrowItsDestination() throws Exception {
        var rows = new StringBuilder();
        // Every second address, so that no two sources share a range.
        for (int i = 0; i < 1200; i++) rows.append(row("10.0." + (i * 2 / 256) + "." + (i * 2 % 256), "198.51.100." + (10 * (1 + i % 3)), 443, EARLY));
        var snapshot = pan(dated(rule("r1", "any", "port", "allow", true)));
        var result = RuleTighteningAnalysis.analyze(snapshot, csv(HEADER + rows), mapping(), "r1", LARGE);
        assertEquals("MANUAL_REVIEW_REQUIRED", result.get("status"), result.get("reasons").toString());
        assertEquals(List.of("RULE_EXPANSION_LIMIT_EXCEEDED"), result.get("reasons")); assertFalse(result.containsKey("proposedRules"));
        assertEquals("18446744073709551616", result.get("combinationsBefore"));
        assertEquals("TOO_MANY_VALUES", cellView(result, 0).get("reason")); assertEquals(1200, cellView(result, 0).get("observedValues"));
        assertEquals(1200, cellView(result, 0).get("entries"));
        assertEquals("NARROW", cellView(result, 1).get("verdict")); assertEquals("ALREADY_NARROW", cellView(result, 2).get("reason"));
        assertEquals(List.of("SOURCE", "DESTINATION", "SOURCE+DESTINATION"), ids(result));
        assertEquals("DESTINATION", narrowing(result).get("recommended"));
        var best = option(result, "DESTINATION");
        assertEquals(true, best.get("available")); assertEquals(false, best.get("exact")); assertEquals("12884901888", best.get("combinationsAfter"));
        var rule = firstRule(best);
        assertTrue(rule.containsKey("source")); assertNull(rule.get("source")); assertTrue(rule.containsKey("service")); assertNull(rule.get("service"));
        assertEquals(List.of("198.51.100.10", "198.51.100.20", "198.51.100.30"), rule.get("destination"));
        assertEquals(1200L, rule.get("distinctFlows")); assertEquals(1200L, rule.get("flowCount"));
        var source = option(result, "SOURCE");
        assertEquals(false, source.get("available")); assertEquals("RULE_EXPANSION_LIMIT_EXCEEDED", source.get("reason"));
        assertFalse(source.containsKey("rules")); assertFalse(source.containsKey("combinationsAfter"));
        assertEquals(true, option(result, "SOURCE+DESTINATION").get("exact"));
    }

    /** Only the proposed rules say on how many days they were seen; the rules of an option do not. */
    private static List<Map<Object, Object>> withoutDays(Object rules) {
        return ((List<?>) rules).stream().map(rule -> {
            var copy = new LinkedHashMap<Object, Object>((Map<?, ?>) rule); assertNotNull(copy.remove("daysSeen"));
            return (Map<Object, Object>) copy;
        }).toList();
    }

    @Test void allThreeCellsAreNarrowedWhenEachCanBeAndPairsStayPairs() throws Exception {
        var result = run(broad(), FOUR);
        for (int i = 0; i < 3; i++) {
            assertEquals("NARROW", cellView(result, i).get("verdict"));
            // Fewer than eight days: growth is not known and blocks nothing.
            assertEquals("UNKNOWN", cellView(result, i).get("growth")); assertEquals(0L, cellView(result, i).get("lateValues"));
        }
        assertEquals(List.of("SOURCE", "DESTINATION", "SERVICE", "SOURCE+DESTINATION", "SOURCE+SERVICE", "DESTINATION+SERVICE",
            "SOURCE+DESTINATION+SERVICE"), ids(result));
        assertEquals("SOURCE+DESTINATION+SERVICE", narrowing(result).get("recommended"));
        var all = option(result, "SOURCE+DESTINATION+SERVICE");
        assertEquals(true, all.get("exact")); assertEquals(result.get("combinationsAfter"), all.get("combinationsAfter"));
        assertEquals(withoutDays(result.get("proposedRules")), all.get("rules"));
        var pairs = option(result, "DESTINATION+SERVICE");
        assertEquals(3, pairs.get("rulesNeeded")); assertEquals("12884901888", pairs.get("combinationsAfter"));
        for (Object value : (List<?>) pairs.get("rules")) {
            var rule = (Map<?, ?>) value;
            assertNull(rule.get("source")); assertEquals(1, ((List<?>) rule.get("destination")).size()); assertEquals(1, ((List<?>) rule.get("service")).size());
        }
        assertEquals(2L, firstRule(pairs).get("distinctFlows"));
    }

    @Test void aCellThatStillGrowsIsKept() throws Exception {
        var rows = new StringBuilder();
        for (int day = 1; day <= 8; day++) rows.append(row("192.0.2.1", "198.51.100.10", 443, day(day)));
        rows.append(row("192.0.2.11", "198.51.100.10", 443, day(7))).append(row("192.0.2.13", "198.51.100.10", 443, day(8)))
            .append(row("192.0.2.15", "198.51.100.10", 443, day(8)));
        var result = run(broad(), rows.toString());
        assertEquals("GROWING", cellView(result, 0).get("growth")); assertEquals("STILL_GROWING", cellView(result, 0).get("reason"));
        assertEquals("KEEP", cellView(result, 0).get("verdict")); assertEquals(3L, cellView(result, 0).get("lateValues"));
        assertEquals("STABLE", cellView(result, 1).get("growth"));
        assertEquals("DESTINATION+SERVICE", narrowing(result).get("recommended"));
        var noTime = mapping(); noTime.remove("time");
        var untimed = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + rows), noTime, "r1", TWO_DAYS);
        assertEquals("UNKNOWN", cellView(untimed, 0).get("growth")); assertEquals("NARROW", cellView(untimed, 0).get("verdict"));
    }

    @Test void nothingIsRecommendedWhenNoCellShouldBeNarrowed() throws Exception {
        var result = RuleTighteningAnalysis.analyze(pan(dated(rule("r1", "any", "port", "allow", true))),
            csv(HEADER + row("192.0.2.1", "198.51.100.1", 443, EARLY) + row("192.0.2.3", "198.51.100.3", 443, LATE)), mapping(), "r1", new Limits(1000, 50, 1, 2));
        assertEquals("", narrowing(result).get("recommended"));
        for (int i = 0; i < 2; i++) assertEquals("TOO_MANY_VALUES", cellView(result, i).get("reason"));
        assertEquals(List.of("SOURCE", "DESTINATION", "SOURCE+DESTINATION"), ids(result));
        assertEquals(false, option(result, "SOURCE").get("available")); assertEquals(false, option(result, "DESTINATION").get("available"));
        // Two rules with one entry each are within the limits; it is not recommended because both cells are kept.
        var pairs = option(result, "SOURCE+DESTINATION");
        assertEquals(true, pairs.get("available")); assertEquals(2, pairs.get("rulesNeeded"));
    }

    @Test void anOptionOverTheRuleLimitIsNotAvailable() throws Exception {
        var result = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + FOUR), mapping(), "r1", TWO_DAYS.withMaxRules(2));
        var pairs = option(result, "DESTINATION+SERVICE");
        assertEquals(false, pairs.get("available")); assertEquals("RULE_EXPANSION_LIMIT_EXCEEDED", pairs.get("reason")); assertEquals(3, pairs.get("rulesNeeded"));
        assertEquals(true, option(result, "DESTINATION").get("available"));
        assertNotEquals("DESTINATION+SERVICE", narrowing(result).get("recommended"));
        assertFalse(run(broad(), "192.0.2.99,198.51.100.99,23,tcp,uuid-r1," + LATE + ",deny\n").containsKey("narrowing"));
    }

    @Test void aLongerListIsProposedOnlyWhenThePersonRaisesTheEntryLimit() throws Exception {
        // 201 destinations, every second address, so no two of them join into one range.
        var rows = new StringBuilder();
        for (int i = 0; i < 201; i++)
            rows.append(row("192.0.2.10", i < 128 ? "198.51.100." + 2 * i : "203.0.113." + 2 * (i - 128), 443, i % 2 == 0 ? EARLY : LATE));
        var held = option(run(broad(), rows.toString()), "DESTINATION");
        assertEquals(false, held.get("available")); assertEquals("RULE_EXPANSION_LIMIT_EXCEEDED", held.get("reason"));
        var raised = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + rows), mapping(), "r1", TWO_DAYS.withMaxEntries(Limits.MOST_ENTRIES));
        var destinations = option(raised, "DESTINATION");
        assertEquals(true, destinations.get("available"), destinations.toString()); assertEquals(1, destinations.get("rulesNeeded"));
        assertEquals(Limits.MOST_ENTRIES, ((Map<?, ?>) raised.get("limits")).get("maxEntries"));
        assertThrows(IllegalArgumentException.class, () -> TWO_DAYS.withMaxEntries(Limits.MOST_ENTRIES + 1));
        assertThrows(IllegalArgumentException.class, () -> TWO_DAYS.withMaxEntries(0));
    }

    /** Eight or more sources, every second address, on one destination; the ports are taken in turn. */
    static String onPorts(String... services) {
        var rows = new StringBuilder();
        for (int i = 0; i < Math.max(8, services.length); i++) {
            String[] service = services[i % services.length].split("/");
            rows.append("192.0.2." + (1 + 2 * (i % 8)) + ",198.51.100.10," + service[1] + "," + service[0] + ",uuid-r1," + EARLY + ",allow\n");
        }
        return rows.toString();
    }
    static Map<?, ?> serviceCell(String... services) throws Exception { return cellView(run(broad(), onPorts(services)), 2); }
    static void dynamic(int ports, Map<?, ?> cell) {
        assertEquals(ports, cell.get("dynamicPorts"), cell.toString());
        assertEquals(ports > 0 ? "DYNAMIC_PORTS" : "", cell.get("reason"), cell.toString());
        assertEquals(ports > 0 ? "KEEP" : "NARROW", cell.get("verdict"), cell.toString());
    }

    @Test void scatteredMediaPortsAreNotRecommendedAsSinglePorts() throws Exception {
        // Eight sources are over five entries, so the source is kept; three or four ports are within them.
        var limits = new Limits(1000, 50, 5, 2);
        var scattered = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + onPorts("udp/24000", "udp/24003", "udp/24005")), mapping(), "r1", limits);
        assertEquals("TOO_MANY_VALUES", cellView(scattered, 0).get("reason")); assertEquals("NARROW", cellView(scattered, 1).get("verdict"));
        dynamic(3, cellView(scattered, 2));
        assertFalse(cellView(scattered, 0).containsKey("dynamicPorts")); assertFalse(cellView(scattered, 1).containsKey("dynamicPorts"));
        assertEquals("DESTINATION", narrowing(scattered).get("recommended"));
        // Still to be chosen by the person.
        assertEquals(true, option(scattered, "DESTINATION+SERVICE").get("available"));
        var two = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + onPorts("udp/24000", "udp/24003", "tcp/443")), mapping(), "r1", limits);
        dynamic(0, cellView(two, 2));
        assertEquals("DESTINATION+SERVICE", narrowing(two).get("recommended"));
    }

    @Test void theOptionThatNarrowsEverythingStaysAvailableWithDynamicPorts() throws Exception {
        var result = run(broad(), onPorts("udp/24000", "udp/24003", "udp/24005", "udp/52418"));
        dynamic(4, cellView(result, 2));
        assertEquals("SOURCE+DESTINATION", narrowing(result).get("recommended"));
        var all = option(result, "SOURCE+DESTINATION+SERVICE");
        assertEquals(true, all.get("available")); assertEquals(true, all.get("exact"));
        assertEquals(withoutDays(result.get("proposedRules")), all.get("rules"));
        assertTrue(all.get("rules").toString().contains("udp/52418"));
    }

    @Test void aRangeOfConsecutivePortsIsOneRun() throws Exception {
        var range = new String[100];
        for (int i = 0; i < range.length; i++) range[i] = "udp/" + (24000 + i);
        dynamic(0, serviceCell(range));
        var more = Arrays.copyOf(range, 102); more[100] = "udp/30000"; more[101] = "udp/31000";
        dynamic(102, serviceCell(more));
    }

    @Test void dynamicPortsStartAtTheNamedBoundaries() throws Exception {
        dynamic(0, serviceCell("udp/16383", "udp/16390", "udp/16400"));
        dynamic(3, serviceCell("udp/16384", "udp/16390", "udp/16400"));
        dynamic(0, serviceCell("tcp/49151", "tcp/49200", "tcp/49300"));
        dynamic(3, serviceCell("tcp/49152", "tcp/49200", "tcp/49300"));
        // Neighbouring numbers of different protocols are separate runs, counted together.
        dynamic(3, serviceCell("tcp/50000", "udp/50001", "tcp/50002"));
    }

    @Test void tooManyValuesComesBeforeDynamicPortsAndDynamicPortsBeforeGrowth() throws Exception {
        var many = RuleTighteningAnalysis.analyze(broad(), csv(HEADER + onPorts("udp/24000", "udp/24003", "udp/24005")), mapping(), "r1", new Limits(1000, 50, 2, 2));
        assertEquals("TOO_MANY_VALUES", cellView(many, 2).get("reason")); assertEquals(3, cellView(many, 2).get("dynamicPorts"));
        var rows = new StringBuilder();
        for (int day = 1; day <= 8; day++) rows.append(row("192.0.2.1", "198.51.100.10", 443, day(day)));
        String scattered = rows + row("192.0.2.1", "198.51.100.10", 50000, day(7)) + row("192.0.2.1", "198.51.100.10", 50003, day(8))
            + row("192.0.2.1", "198.51.100.10", 50005, day(8));
        var cell = cellView(run(broad(), scattered), 2);
        assertEquals("GROWING", cell.get("growth")); dynamic(3, cell);
        String oneRun = rows + row("192.0.2.1", "198.51.100.10", 50000, day(7)) + row("192.0.2.1", "198.51.100.10", 50001, day(8))
            + row("192.0.2.1", "198.51.100.10", 50002, day(8));
        var growing = cellView(run(broad(), oneRun), 2);
        assertEquals("STILL_GROWING", growing.get("reason")); assertEquals(0, growing.get("dynamicPorts"));
    }

    @Test void aServiceThatIsAlreadyExactlyTheDynamicPortsStaysSo() throws Exception {
        var base = pan(dated(rule("r1", "any", "media", "allow", true)));
        var objects = new HashMap<>(base.objects());
        for (String port : List.of("24000", "24003", "24005")) objects.put(port, object(port, "service", "protocol: udp", "port: " + port));
        objects.put("media", new PolicyObject("media", "OBJ-GROUP-04", "service-group", List.of("24000", "24003", "24005"), List.of(), "RESOLVED"));
        var result = run(new PolicySnapshot(base.metadata(), base.sections(), objects, List.of()), onPorts("udp/24000", "udp/24003", "udp/24005"));
        assertEquals("ALREADY_NARROW", cellView(result, 2).get("reason"), result.toString()); assertEquals(3, cellView(result, 2).get("dynamicPorts"));
    }

    static final String ANSWERS = "src,dst,port,proto,rule,time,action,back\n";
    static String answered(String source, String destination, int port, String protocol, String time, String back) {
        return source + "," + destination + "," + port + "," + protocol + ",uuid-r1," + time + ",allow," + back + "\n";
    }
    static Map<String, Object> withReplies(PolicySnapshot snapshot, String rows, boolean leaveOut) throws Exception {
        var mapping = mapping(); mapping.put("replies", "back");
        if (leaveOut) mapping.put("leaveOutUnanswered", "true");
        return RuleTighteningAnalysis.analyze(snapshot, csv(ANSWERS + rows), mapping, "r1", TWO_DAYS);
    }
    static Map<?, ?> replies(Map<String, Object> result) { return (Map<?, ?>) result.get("replies"); }
    static Map<?, ?> evidence(Map<String, Object> result) { return (Map<?, ?>) result.get("evidence"); }
    static final String MIXED = answered("192.0.2.1", "198.51.100.1", 443, "tcp", EARLY, "5")
        + answered("192.0.2.1", "198.51.100.2", 443, "tcp", EARLY, "0") + answered("192.0.2.2", "198.51.100.2", 443, "tcp", LATE, "3")
        + answered("192.0.2.1", "198.51.100.3", 443, "tcp", EARLY, "0") + answered("192.0.2.2", "198.51.100.3", 443, "tcp", LATE, "0")
        + answered("192.0.2.1", "198.51.100.4", 443, "tcp", EARLY, "0") + answered("192.0.2.2", "198.51.100.4", 443, "tcp", LATE, "")
        + answered("192.0.2.1", "198.51.100.5", 443, "tcp", LATE, "n/a")
        + answered("192.0.2.1", "198.51.100.6", 53, "udp", LATE, "0");

    @Test void destinationsThatNeverAnsweredAreToldApart() throws Exception {
        var result = withReplies(broad(), MIXED, false);
        assertEquals("PROVISIONAL_RECOMMENDATION", result.get("status"), result.toString());
        var replies = replies(result);
        assertEquals(false, replies.get("leftOut"));
        assertEquals(2L, replies.get("answered")); assertEquals(1L, replies.get("unanswered"));
        assertEquals(1L, replies.get("oneWay")); assertEquals(2L, replies.get("unknown"));
        assertEquals(2L, replies.get("unansweredFlows")); assertEquals(2L, replies.get("unansweredRows")); assertEquals(2L, replies.get("unansweredCount"));
        assertEquals(List.of(Map.of("destination", "198.51.100.3", "service", "tcp/443", "flowCount", 2L, "sources", 2L,
            "firstSeen", EARLY, "lastSeen", LATE)), replies.get("unansweredEndpoints"));
        assertEquals(1, replies.get("unansweredEndpointsTotal"));
        assertEquals(0L, evidence(result).get("leftOutRows")); assertEquals(9L, evidence(result).get("ruleRows"));
        assertEquals(0L, evidence(result).get("invalidRows"));
    }

    @Test void leavingThemOutRemovesExactlyTheirFlows() throws Exception {
        var kept = withReplies(broad(), MIXED, false);
        var result = withReplies(broad(), MIXED, true);
        assertEquals("INSUFFICIENT_EVIDENCE", result.get("status"), result.toString());
        assertEquals(List.of("UNANSWERED_LEFT_OUT"), result.get("evidenceGaps"));
        assertEquals(9, kept.get("distinctFlows")); assertEquals(7, result.get("distinctFlows"));
        assertEquals(7L, evidence(result).get("ruleRows")); assertEquals(2L, evidence(result).get("leftOutRows"));
        assertEquals(List.of("198.51.100.1-198.51.100.6"), firstRule(option(kept, "DESTINATION")).get("destination"));
        assertEquals(List.of("198.51.100.1-198.51.100.2", "198.51.100.4-198.51.100.6"), firstRule(option(result, "DESTINATION")).get("destination"));
        var shown = new LinkedHashMap<Object, Object>(replies(result)); shown.put("leftOut", false);
        assertEquals(replies(kept), shown);
    }

    @Test void daysAndPeriodAreThoseOfTheRemainingRows() throws Exception {
        String rows = answered("192.0.2.1", "198.51.100.1", 443, "tcp", LATE, "5")
            + answered("203.0.113.1", "198.51.100.9", 23, "tcp", EARLY, "0") + answered("203.0.113.1", "198.51.100.9", 23, "tcp", LATE, "0");
        assertEquals("PROVISIONAL_RECOMMENDATION", withReplies(broad(), rows, false).get("status"));
        var result = withReplies(broad(), rows, true);
        assertEquals(List.of("OBSERVATION_TOO_SHORT", "UNANSWERED_LEFT_OUT"), result.get("evidenceGaps"));
        assertEquals(1, evidence(result).get("observedDays"));
        assertEquals(LATE, evidence(result).get("periodStart")); assertEquals(LATE, evidence(result).get("periodEnd"));
    }

    @Test void nothingLeftIsSaidAsSuch() throws Exception {
        var result = withReplies(broad(), answered("203.0.113.1", "198.51.100.9", 23, "tcp", EARLY, "0"), true);
        assertEquals("NO_TRAFFIC_OBSERVED", result.get("status")); assertEquals(List.of("ONLY_UNANSWERED_FLOWS"), result.get("reasons"));
        assertEquals(1L, replies(result).get("unanswered")); assertFalse(result.containsKey("proposedRules"));
        assertFalse(result.containsKey("narrowing"));
    }

    @Test void atMostTwoHundredUnansweredDestinationsAreListed() throws Exception {
        var rows = new StringBuilder(answered("192.0.2.1", "198.51.100.1", 443, "tcp", EARLY, "1"));
        for (int i = 0; i < 205; i++) rows.append(answered("203.0.113.1", "10.0." + (i / 100) + "." + (i % 100), 23, "tcp", EARLY, "0"));
        rows.append(answered("203.0.113.2", "10.0.2.4", 23, "tcp", LATE, "0"));
        var replies = replies(withReplies(broad(), rows.toString(), false));
        var list = (List<?>) replies.get("unansweredEndpoints");
        assertEquals(200, list.size()); assertEquals(205, replies.get("unansweredEndpointsTotal"));
        // The most seen first, then by address.
        assertEquals("10.0.2.4", ((Map<?, ?>) list.get(0)).get("destination"));
        assertEquals("10.0.0.0", ((Map<?, ?>) list.get(1)).get("destination"));
    }

    @Test void theDestinationProposalOfAnInternetFacingRuleLosesTheSilentOnes() throws Exception {
        var rows = new StringBuilder();
        for (int i = 0; i < 500; i++) rows.append(answered("10.0." + (i * 2 / 256) + "." + (i * 2 % 256), "198.51.100." + (10 + 10 * (i % 2)), 443, "tcp", EARLY, i % 2 == 0 ? "4" : "0"));
        var snapshot = pan(dated(rule("r1", "any", "port", "allow", true)));
        var mapping = mapping(); mapping.put("replies", "back");
        var all = RuleTighteningAnalysis.analyze(snapshot, csv(ANSWERS + rows), mapping, "r1", LARGE);
        assertEquals(List.of("198.51.100.10", "198.51.100.20"), firstRule(option(all, "DESTINATION")).get("destination"));
        mapping.put("leaveOutUnanswered", "true");
        var left = RuleTighteningAnalysis.analyze(snapshot, csv(ANSWERS + rows), mapping, "r1", LARGE);
        assertEquals("DESTINATION", narrowing(left).get("recommended"));
        assertEquals(List.of("198.51.100.10"), firstRule(option(left, "DESTINATION")).get("destination"));
    }

    @Test void theRepliesKeysAreAsStrictAsTheRestOfTheMapping() throws Exception {
        String rows = ANSWERS + answered("192.0.2.1", "198.51.100.1", 443, "tcp", EARLY, "1");
        for (var bad : List.of(Map.of("replies", "back", "leaveOutUnanswered", "false"), Map.of("leaveOutUnanswered", "true"),
                Map.of("replies", "missing"), Map.of("replies", "src"))) {
            var mapping = mapping(); mapping.putAll(bad);
            var refused = assertThrows(IllegalArgumentException.class, () -> RuleTighteningAnalysis.analyze(broad(), csv(rows), mapping, "r1", TWO_DAYS));
            assertTrue(refused.getMessage().startsWith("CSV_MAPPING: "), refused.getMessage());
        }
        // A byte order mark before the first header, which is the replies column here.
        var mapping = mapping(); mapping.put("replies", "back");
        var marked = RuleTighteningAnalysis.analyze(broad(), csv("\uFEFFback,src,dst,port,proto,rule,time,action\n7,192.0.2.1,198.51.100.1,443,tcp,uuid-r1,"
            + EARLY + ",allow\n"), mapping, "r1", TWO_DAYS);
        assertEquals(1L, replies(marked).get("answered")); assertEquals("back", mapping.get("replies"), "the caller's mapping is left as it was");
    }

    @Test void withoutARepliesColumnTheAnswerIsAsBefore() throws Exception {
        var plain = run(broad(), FOUR);
        var extra = RuleTighteningAnalysis.analyze(broad(), csv(ANSWERS + FOUR.replace(",allow\n", ",allow,0\n")), mapping(), "r1", TWO_DAYS);
        assertEquals(plain, extra); assertFalse(plain.containsKey("replies")); assertFalse(evidence(plain).containsKey("leftOutRows"));
    }

    static Map<?, ?> removal(PolicySnapshot snapshot) throws Exception { return (Map<?, ?>) run(snapshot, FOUR).get("afterRemoval"); }
    static Rule third(Rule r) { return new Rule("r3", "uuid-r3", 3, "OBJ-RULE-r3", r.enabled(), r.source(), r.destination(), r.service(), r.application(), r.action(), r.log(), r.comment(), r.extras()); }

    @Test void aLaterAllowRuleThatKeepsTheTrafficOpenIsReported() throws Exception {
        var open = removal(broad(rule("r2", "any", "any", "allow", true)));
        assertEquals("LATER_ALLOW_OVERLAPS", open.get("outcome")); assertEquals(true, open.get("coveredByLaterAllow")); assertEquals(List.of("r2"), open.get("laterAllowRuleIds"));
        var part = removal(broad(rule("r2", "net", "port", "allow", true)));
        assertEquals("LATER_ALLOW_OVERLAPS", part.get("outcome")); assertEquals(false, part.get("coveredByLaterAllow"));
        assertEquals("NO_LATER_ALLOW", removal(broad(rule("r2", "any", "any", "allow", false))).get("outcome"));
        // A deny rule that covers everything ends the walk: the allow rule below it is never reached.
        assertEquals("NO_LATER_ALLOW", removal(broad(rule("r2", "any", "any", "deny", true), third(rule("r3", "any", "any", "allow", true)))).get("outcome"));
        // A deny rule that covers a part does not.
        assertEquals("LATER_ALLOW_OVERLAPS", removal(broad(rule("r2", "net", "any", "deny", true), third(rule("r3", "any", "any", "allow", true)))).get("outcome"));
        assertEquals("INDETERMINATE", removal(broad(rule("r2", "missing", "any", "allow", true))).get("outcome"));
    }

    @Test void checkPointRulesOfAnotherLayerAreNotRulesBelow() throws Exception {
        var modified = Map.of("last-modified", List.of("2026-09-01T00:00:00Z"));
        var broad = edit(cpLayerRule("r1", 1, "LAYER-ALPHA", "Accept"), cell("any"), modified);
        var same = sections("CP", cpSection("s1", null, broad, cpLayerRule("r2", 2, "LAYER-ALPHA", "Accept")));
        assertEquals("LATER_ALLOW_OVERLAPS", removal(same).get("outcome"));
        var other = sections("CP", cpSection("s1", null, broad), cpSection("s2", null, cpLayerRule("r2", 1, "LAYER-BRAVO", "Accept")));
        assertNotEquals("LATER_ALLOW_OVERLAPS", removal(other).get("outcome"));
    }
}
