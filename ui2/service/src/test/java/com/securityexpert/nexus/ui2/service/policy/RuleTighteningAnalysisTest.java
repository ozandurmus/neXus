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
        assertEquals(List.of("192.0.2.10/31"), first.get("source")); assertEquals(List.of("tcp/443"), first.get("service")); assertEquals(2L, first.get("distinctFlows"));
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
        refused("RULE_NOT_RESOLVED: negated selector", run(pan(edit(rule("r1", "any", "any", "allow", true), new Cell(List.of("net"), true), Map.of())), FOUR));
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
