package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyInsightsTest.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

/** Policy Insights cleanup step 3 (Flow 9a): the Broad queue's risk ranking, the closed five-service table, the Zone Matrix reasons and the wire/AIView shape. */
class PolicyBroadRiskTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    static Rule withService(Rule r, String serviceId) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), r.source(), r.destination(), PolicyHygieneTest.cell(serviceId),
            r.application(), r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }
    static PolicySnapshot withObjects(PolicySnapshot base, PolicyObject... more) {
        var objects = new HashMap<>(base.objects());
        for (var o : more) objects.put(o.id(), o);
        return new PolicySnapshot(base.metadata(), base.sections(), objects);
    }
    static PolicyObject tcp(String id, String port) {
        return PolicyHygieneTest.object(id, "service", "protocol: tcp", "port: " + port);
    }
    static PolicyBroadRisk.ZoneEvidence zone(String state, Map<String, List<PolicyBroadRisk.RuleFinding>> findings) {
        return new PolicyBroadRisk.ZoneEvidence(state, 3, Instant.parse("2026-12-18T08:00:00Z"), Instant.parse("2026-12-18T07:00:00Z"), findings);
    }
    static PolicyBroadRisk.RuleFinding finding(String outcome, String... flags) { return new PolicyBroadRisk.RuleFinding(outcome, Set.of(flags)); }
    static final Map<String, Object> BROAD = verdict("High", 6, "Any destination", "Any service");
    /** A High verdict that does not say Any service: the service cell is then read by the ranking itself. */
    static final Map<String, Object> NOSVC = verdict("High", 6, "Any source", "Any destination");

    PolicyBroadRisk.Ranking rank(PolicySnapshot snapshot, Map<String, Map<String, Object>> verdicts, PolicyBroadRisk.ZoneEvidence zone) {
        return PolicyBroadRisk.rank(snapshot, reportWith(snapshot, verdicts).insights(), zone);
    }
    List<PolicyInsights.Insight> i6(PolicyInsights.Report report) { return report.insights().stream().filter(i -> "I6".equals(i.type())).toList(); }

    @Test void theRiskTableIsExactlyTheFiveRatifiedServicesAndNothingElse() {
        assertEquals(List.of(21, 23, 80, 389, 8080), PolicyBroadRisk.RISKY_TCP_PORTS);
        assertEquals(Set.of("tcp/21 FTP", "tcp/23 Telnet", "tcp/80 HTTP", "tcp/389 LDAP", "tcp/8080 HTTP"), new HashSet<>(PolicyBroadRisk.RISKY_SERVICE_WORDS.values()));
        var base = cpSnapshot(cpSection("s1", null,
            withService(cp("ftp", 1, "Accept", "net"), "ftp"), withService(cp("ssh", 2, "Accept", "net"), "ssh"), withService(cp("rdp", 3, "Accept", "net"), "rdp"),
            withService(cp("smb", 4, "Accept", "net"), "smb"), withService(cp("db", 5, "Accept", "net"), "db"), withService(cp("many", 6, "Accept", "net"), "many")));
        var snapshot = withObjects(base, tcp("ftp", "21"), tcp("ssh", "22"), tcp("rdp", "3389"), tcp("smb", "445"), tcp("db", "1433"),
            tcp("p23", "23"), tcp("p80", "80"), tcp("p8080", "8080"),
            new PolicyObject("many", "OBJ-GROUP-02", "service-group", List.of("p23", "p80", "p8080"), List.of(), "RESOLVED"));
        var verdicts = verdicts("ftp", NOSVC, "ssh", NOSVC, "rdp", NOSVC, "smb", NOSVC, "db", NOSVC, "many", NOSVC);
        var ranking = rank(snapshot, verdicts, PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN));
        Map<String, List<String>> byRule = new HashMap<>();
        for (var r : ranking.byInsight().values())
            byRule.put(r.ruleId(), r.reasons().stream().filter(x -> PolicyBroadRisk.RISKY_SERVICE.equals(x.code())).map(PolicyBroadRisk.Reason::word).toList());
        assertEquals(List.of("tcp/21 FTP"), byRule.get("ftp"));
        assertEquals(List.of("tcp/23 Telnet", "tcp/80 HTTP", "tcp/8080 HTTP"), byRule.get("many"));
        for (String other : List.of("ssh", "rdp", "smb", "db")) assertEquals(List.of(), byRule.get(other), other + " is excluded by Q30");
        assertEquals("many", ranking.byInsight().values().stream().filter(r -> r.rank() == 1).findFirst().orElseThrow().ruleId(), "three risky services outrank one");
    }

    @Test void anAnyServiceIsABreadthFactAndNeverARiskyServiceEntry() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "net")));
        var ranking = rank(snapshot, verdicts("r1", verdict("High", 6, "Any destination", "Any service")), PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN));
        var row = ranking.byInsight().values().iterator().next();
        assertEquals(List.of("ANY_DESTINATION", "ANY_SERVICE", "HITS_UNKNOWN"), row.reasons().stream().map(PolicyBroadRisk.Reason::code).toList());
        assertEquals(PolicyBroadRisk.SERVICE_ANY, row.serviceState());
        assertEquals(2 * PolicyBroadRisk.POINTS_ANY_CELL, row.points());
    }

    @Test void zoneMatrixTiersOutrankBreadthWhichOutranksServicesWhichOutrankHits() {
        var base = cpSnapshot(cpSection("s1", null,
            cp("viol", 1, "Accept", "net"), cp("flag", 2, "Accept", "net"), cp("ne", 3, "Accept", "net"), cp("three", 4, "Accept", "net"),
            withService(cp("ftp", 5, "Accept", "net"), "ftp"), withService(cp("hit", 6, "Accept", "net"), "ssh")));
        var snapshot = withObjects(base, tcp("ftp", "21"), tcp("ssh", "22"));
        // The "hit" rule reports hits; every other rule reports none.
        var rules = new ArrayList<Rule>();
        for (var s : snapshot.sections()) for (var r : s.rules()) rules.add("hit".equals(r.id()) ? PolicyInsightsTest.withHits(r, 5L, "2026-12-01T00:00:00Z") : r);
        var withHits = new PolicySnapshot(snapshot.metadata(), List.of(new PolicySnapshot.Section("s1", "OBJ-SECTION-01", "CP access layer", null, rules)), snapshot.objects());
        var one = verdict("High", 6, "Any destination", "Any service");
        var all3 = verdict("High", 9, "Any source", "Any destination", "Any service");
        var verdicts = verdicts("viol", one, "flag", one, "ne", one, "three", all3, "ftp", NOSVC, "hit", NOSVC);
        var zone = zone(PolicyBroadRisk.ZM_CURRENT, Map.of("uuid-viol", List.of(finding("VIOLATION")), "uuid-flag", List.of(finding("VIOLATION", "TIME_IGNORED")),
            "uuid-ne", List.of(finding("NOT_EVALUABLE")), "uuid-three", List.of(finding("UNKNOWN"))));
        var ranking = rank(withHits, verdicts, zone);
        var order = ranking.byInsight().values().stream().sorted(Comparator.comparingInt(PolicyBroadRisk.Ranked::rank)).map(PolicyBroadRisk.Ranked::ruleId).toList();
        // viol (200+24) > flag (120+24) > ne (60+24) > three (3 Any cells, 36) > ftp (24 + 2) > hit (24 + 1 hit point)
        assertEquals(List.of("viol", "flag", "ne", "three", "ftp", "hit"), order);
        var viol = ranking.byInsight().values().stream().filter(r -> "viol".equals(r.ruleId())).findFirst().orElseThrow();
        assertEquals(PolicyBroadRisk.RULE_VIOLATION, viol.zoneRuleState());
        assertEquals(PolicyBroadRisk.POINTS_ZM_VIOLATION + 2 * PolicyBroadRisk.POINTS_ANY_CELL, viol.points());
        var three = ranking.byInsight().values().stream().filter(r -> "three".equals(r.ruleId())).findFirst().orElseThrow();
        assertEquals(PolicyBroadRisk.RULE_UNKNOWN, three.zoneRuleState(), "an UNKNOWN finding adds no Zone Matrix reason");
        assertTrue(three.reasons().stream().noneMatch(r -> r.code().startsWith("ZM_")));
        // The ranks are a total order 1..n over the PROVEN I6 rules.
        assertEquals(List.of(1, 2, 3, 4, 5, 6), ranking.byInsight().values().stream().map(PolicyBroadRisk.Ranked::rank).sorted().toList());
        assertEquals(6, ranking.rankedRules());
    }

    @Test void aRunOfAnotherCollectionOrNoRunAddsNothingAndNeverReadsAsCompliant() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "net")));
        var violation = Map.of("uuid-r1", List.of(finding("VIOLATION")));
        for (String state : List.of(PolicyBroadRisk.ZM_STALE, PolicyBroadRisk.ZM_NO_RUN, PolicyBroadRisk.ZM_UNREADABLE)) {
            var ranking = rank(snapshot, verdicts("r1", BROAD), zone(state, violation));
            var row = ranking.byInsight().values().iterator().next();
            assertTrue(row.reasons().stream().noneMatch(r -> r.code().startsWith("ZM_")), state);
            assertEquals(PolicyBroadRisk.RULE_NOT_ASSESSED, row.zoneRuleState(), state);
            assertEquals(state, PolicyBroadRisk.view(row, ranking).get("zoneMatrixState"));
        }
        var current = rank(snapshot, verdicts("r1", BROAD), zone(PolicyBroadRisk.ZM_CURRENT, Map.of()));
        assertEquals(PolicyBroadRisk.RULE_NO_FINDING, current.byInsight().values().iterator().next().zoneRuleState(), "no stored finding is not 'compliant'");
    }

    @Test void anUnreadableServiceCellClaimsNothingAndSaysSo() {
        var base = cpSnapshot(cpSection("s1", null, withService(cp("r1", 1, "Accept", "net"), "not-in-the-dictionary")));
        var ranking = rank(base, verdicts("r1", NOSVC), PolicyBroadRisk.ZoneEvidence.of(PolicyBroadRisk.ZM_NO_RUN));
        var row = ranking.byInsight().values().iterator().next();
        assertEquals(PolicyBroadRisk.SERVICE_NOT_READABLE, row.serviceState());
        assertTrue(row.reasons().stream().noneMatch(r -> PolicyBroadRisk.RISKY_SERVICE.equals(r.code())));
    }

    @Test void theStoredFindingsIdentityIsTheRuleUidExactly() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "net")));
        // A finding whose uid only resembles the rule's uid (case, padding) is not the rule's finding (identity law).
        var lookalike = Map.of("UUID-R1", List.of(finding("VIOLATION")), " uuid-r1", List.of(finding("VIOLATION")));
        var row = rank(snapshot, verdicts("r1", BROAD), zone(PolicyBroadRisk.ZM_CURRENT, lookalike)).byInsight().values().iterator().next();
        assertEquals(PolicyBroadRisk.RULE_NO_FINDING, row.zoneRuleState());
    }

    @Test void theQueryServiceCarriesTheRankingInTheCounterOrdersTheReportAndTheAiviewProjectionKeepsOnlyClosedWords() {
        var snapshot = cpSnapshot(cpSection("s1", null, cp("r1", 1, "Accept", "net"), cp("r2", 2, "Accept", "net"), cp("r3", 3, "Accept", "net")));
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips)
            .useZoneEvidence(s -> zone(PolicyBroadRisk.ZM_CURRENT, Map.of("uuid-r2", List.of(finding("VIOLATION")))));
        var page = mapper.valueToTree(query.insights(snapshot, 0, "I6", "", 90).body());
        Map<String, JsonNode> byRule = new HashMap<>();
        for (JsonNode row : page.path("insights")) byRule.put(row.path("rules").get(0).path("ruleId").asText(), row.path("counter").path("broadRisk"));
        assertEquals(1, byRule.get("r2").path("rank").asInt(), "the violating rule ranks first although it is rule 2");
        assertEquals(3, byRule.get("r2").path("of").asInt());
        assertEquals("CURRENT", byRule.get("r2").path("zoneMatrixState").asText());
        assertEquals("VIOLATION", byRule.get("r2").path("zoneMatrixRuleState").asText());
        assertEquals("NO_FINDING_STORED", byRule.get("r1").path("zoneMatrixRuleState").asText());
        assertEquals(List.of(2, 3), List.of(byRule.get("r1").path("rank").asInt(), byRule.get("r3").path("rank").asInt()), "equal points fall back to the rule number");
        // The queue report lists broad rules in rank order and its cap keeps the highest risk.
        var facts = mapper.valueToTree(query.reportFacts(snapshot, 90, Set.of("I6"), 2));
        assertEquals(List.of("r2", "r1"), List.of(facts.path("insights").get(0).path("rules").get(0).path("ruleId").asText(),
            facts.path("insights").get(1).path("rules").get(0).path("ruleId").asText()));
        // AIView: ranks, points, closed codes and words, state words and times only.
        var masked = mapper.valueToTree(PolicyPrivacy.mask(mapper.convertValue(query.insights(snapshot, 0, "I6", "", 90).body(), Map.class), "", names, ips));
        JsonNode risk = null;
        for (JsonNode row : masked.path("insights")) if (row.path("counter").path("broadRisk").path("rank").asInt() == 1) risk = row.path("counter").path("broadRisk");
        assertNotNull(risk);
        assertEquals("ZM_VIOLATION", risk.path("reasons").get(0).path("code").asText());
        assertEquals("Zone Matrix violation", risk.path("reasons").get(0).path("word").asText());
        assertEquals("CURRENT", risk.path("zoneMatrixState").asText());
        assertEquals("2026-12-18T08:00:00Z", risk.path("zoneMatrixRunAt").asText());
    }

    @Test void theAiviewProjectionDropsAnUnknownReasonAndReplacesAnOperatorWordWithItsCode() {
        Map<String, Object> hostile = new LinkedHashMap<>();
        hostile.put("rank", 1); hostile.put("of", 1); hostile.put("points", 5); hostile.put("zoneMatrixVersion", 3);
        hostile.put("reasons", List.of(
            Map.of("code", "ANY_SOURCE", "word", "FW-TANGO-04 host 192.0.2.8", "points", 12),
            Map.of("code", "NOT_A_REASON", "word", "x", "points", 99)));
        hostile.put("zoneMatrixState", "made up"); hostile.put("zoneMatrixRuleState", "COMPLIANT"); hostile.put("serviceState", "elsewhere");
        hostile.put("zoneMatrixRunAt", "not a time"); hostile.put("zoneMatrixSnapshotAt", "2026-12-18T07:00:00Z");
        var out = mapper.valueToTree(PolicyPrivacy.mask(hostile, "broadRisk", names, ips));
        assertEquals(1, out.path("reasons").size());
        assertEquals("ANY_SOURCE", out.path("reasons").get(0).path("word").asText(), "a word that is not the table's own reads as the code");
        assertEquals("UNREADABLE", out.path("zoneMatrixState").asText());
        assertEquals("NOT_ASSESSED", out.path("zoneMatrixRuleState").asText(), "an unlisted rule state never reads as compliant");
        assertEquals("NOT_READABLE", out.path("serviceState").asText());
        assertTrue(out.path("zoneMatrixRunAt").isNull());
        assertFalse(out.toString().contains("FW-TANGO-04"));
        assertTrue(PolicyPrivacy.mask("not a map", "broadRisk", names, ips) instanceof Map<?, ?> m && m.isEmpty());
    }
}
