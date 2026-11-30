package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/** ROU ledger L7 (amended ROU-8): whole-policy mode attributes by the log's rule identity, gives per-object states, and says a policy-wide reason once. */
class OfflineAnalysisWholePolicyIdentityTest {
    static final String HEADER = "src,dst,port,proto,rule,n\n";
    static Map<String, String> mapping() { var m = new HashMap<>(MAPPING); m.put("rule", "rule"); m.put("count", "n"); return m; }
    static Map<String, Object> run(PolicySnapshot snapshot, String rows) throws Exception { return OfflineAnalysis.analyze(snapshot, csv(HEADER + rows), mapping()); }
    static Map<String, Object> rule(Map<String, Object> result, String id) { return rules(result).stream().filter(r -> r.get("ruleId").equals(id)).findFirst().orElseThrow(); }
    static Rule withIdentity(Rule r, String uuid, String name) {
        return new Rule(r.id(), uuid, r.number(), name, r.enabled(), r.source(), r.destination(), r.service(), r.application(), r.action(), r.log(), r.comment(), r.extras());
    }
    /** r1 applies a layer whose child section was not collected: the engine cannot decide any flow. r2 and r3 share the name "SHARED". */
    static PolicySnapshot undecidable() {
        return sections("CP", cpSection("s1", null, withIdentity(cpRule("r1", "Apply Layer"), "u1", "NAME-ONE")),
            cpSection("s2", null, withIdentity(cpRule("r2", "Drop"), "u2", "SHARED"), withIdentity(cpRule("r3", "Drop"), "u3", "SHARED")));
    }
    @SuppressWarnings("unchecked") static List<Map<String, Object>> list(Object value) { return (List<Map<String, Object>>) value; }
    static Set<String> reasons(Object stats) { var out = new TreeSet<String>(); for (var s : list(stats)) out.add((String) s.get("statReason")); return out; }
    static long count(Object stats, String reason) { return list(stats).stream().filter(s -> s.get("statReason").equals(reason)).mapToLong(s -> (Long) s.get("count")).sum(); }

    @Test void rowsTheEngineCannotDecideAreAttributedByTheLogsRuleIdentity() throws Exception {
        var snapshot = undecidable();
        var result = run(snapshot, "192.0.2.8,198.51.100.8,443,tcp,u2,5\n"      // uuid
            + "192.0.2.9,198.51.100.8,80,tcp,r3,3\n"                           // rule id
            + "192.0.2.10,198.51.100.8,80,tcp,NAME-ONE,2\n"                    // rule name
            + "192.0.2.11,198.51.100.8,80,tcp,SHARED,7\n"                      // ambiguous name: no identity
            + "192.0.2.12,198.51.100.8,80,tcp,,1\n"                            // no identity
            + "2001:db8::5,198.51.100.8,80,tcp,u2,4\n");                       // identity, but no interval can be built
        assertEquals("WHOLE_POLICY", result.get("mode"));
        assertEquals(10L, result.get("attributedFlows"));
        // All ten attributed flows were named by the log's rule identity; the engine decided none of them.
        assertEquals(10L, result.get("attributedByLogRule"));
        assertEquals(5L, rule(result, "r2").get("flowCount")); assertEquals(3L, rule(result, "r3").get("flowCount")); assertEquals(2L, rule(result, "r1").get("flowCount"));
        // Rows the engine could not decide and the log named: changed for the rule they went to, weighted by the count column. No-identity rows change nothing.
        assertEquals(5L, rule(result, "r2").get("attributionChangedRows")); assertEquals(3L, rule(result, "r3").get("attributionChangedRows"));
        assertEquals(2L, rule(result, "r1").get("attributionChangedRows"));
        // The ambiguous-name row (7 flows) and the empty-rule row (1 flow) stay UNKNOWN; the IPv6 row is its own reason.
        assertEquals(4L, count(result.get("unknownStats"), "IPv6 unsupported"));
        // Every evaluated flow (5+3+2+7+1) carries the same engine reasons: said once, as a policy limitation, never repeated with a count.
        assertEquals(18L, result.get("policyLimitedFlows")); assertFalse(list(result.get("policyLimitations")).isEmpty());
        assertEquals(Set.of("IPv6 unsupported"), reasons(result.get("unknownStats")));
        for (var limit : list(result.get("policyLimitations"))) assertEquals(Set.of("statReason"), limit.keySet());
        for (var r : rules(result)) assertTrue(list(r.get("unknownStats")).isEmpty());
        assertEquals(1, rule(result, "r2").get("distinctSources"));
        // The row the log named for the rule whose flow could not be built blocks any NOT_SEEN call on that rule.
        var r2 = list(rule(result, "r2").get("objectUsage"));
        assertTrue(r2.stream().noneMatch(e -> e.get("state").equals("NOT_SEEN")), r2.toString());
    }
    @Test void reasonsOtherThanPolicyWideOnesStayPerFlowAndPerRule() throws Exception {
        // r1 (host, port) decides 192.0.2.8:443; for any other source r2's missing object keeps the engine from deciding.
        var snapshot = pan(rule3("r1", "u1", cell("host"), cell("any"), cell("port")), rule3("r2", "u2", cell("missing"), cell("any"), cell("port")), rule3("r3", "u3", cell("any"), cell("any"), cell("any")));
        var result = run(snapshot, "192.0.2.8,198.51.100.8,443,tcp,u1,4\n"      // engine decides r1, log agrees
            + "192.0.2.8,198.51.100.8,443,tcp,u3,2\n"                           // engine decides r1, log says r3: r3 gains, r1 loses
            + "203.0.113.8,198.51.100.8,443,tcp,u3,5\n"                         // engine cannot decide, log says r3
            + "203.0.113.9,198.51.100.8,443,tcp,,6\n");                         // engine cannot decide, no identity
        assertEquals(4L, rule(result, "r1").get("flowCount")); assertEquals(7L, rule(result, "r3").get("flowCount")); assertEquals(0L, rule(result, "r2").get("flowCount"));
        assertEquals(17L - 6L, result.get("attributedFlows"));
        assertEquals(2L, rule(result, "r1").get("attributionChangedRows")); assertEquals(7L, rule(result, "r3").get("attributionChangedRows")); assertEquals(0L, rule(result, "r2").get("attributionChangedRows"));
        // The reason is not on every evaluated flow (two rows were decided), so it is no policy limitation: it is listed for the unattributed flows and for the rule the log gave the others to.
        assertTrue(list(result.get("policyLimitations")).isEmpty()); assertEquals(0L, result.get("policyLimitedFlows"));
        assertEquals(6L, count(result.get("unknownStats"), "earlier rule could match"));
        assertEquals(6L, count(result.get("unknownStats"), "unresolved object"));
        assertEquals(Set.of("earlier rule could match", "unresolved object"), reasons(result.get("unknownStats")));
        assertEquals(5L, count(rule(result, "r3").get("unknownStats"), "earlier rule could match")); assertEquals(5L, count(rule(result, "r3").get("unknownStats"), "unresolved object"));
        assertTrue(list(rule(result, "r1").get("unknownStats")).isEmpty());
        // Object states: r1's host and port were used by the attributed flows.
        var usage = list(rule(result, "r1").get("objectUsage"));
        assertEquals("USED", OfflineAnalysisTest.entry(usage, "source", "host").get("state")); assertEquals("USED", OfflineAnalysisTest.entry(usage, "service", "port").get("state"));
        assertEquals(Map.of("used", 2L, "notSeen", 0L, "notAuditable", 1L, "unknown", 0L), rule(result, "r1").get("objectStates"));
        assertEquals(Boolean.FALSE, rule(result, "r1").get("objectUsageTruncated"));
        // Verdict statistics still describe the engine, not the attribution.
        assertEquals(6L + 5L, count(result.get("verdictStats"), "UNKNOWN"));
    }
    @Test void anInputWithoutARuleColumnKeepsTodaysRuleLevelResult() throws Exception {
        var snapshot = pan(rule3("r1", "u1", cell("host"), cell("any"), cell("port")), rule3("r2", "u2", cell("any"), cell("any"), cell("any")));
        String rows = "192.0.2.8,198.51.100.8,443,tcp,%s,4\n203.0.113.8,198.51.100.8,80,tcp,%s,3\n";
        var plain = OfflineAnalysis.analyze(snapshot, csv("src,dst,port,proto,n\n192.0.2.8,198.51.100.8,443,tcp,4\n203.0.113.8,198.51.100.8,80,tcp,3\n"),
            Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "count", "n"));
        // A rule column that never resolves leaves the engine in charge: same rule-level fields.
        var blank = run(snapshot, String.format(rows, "", ""));
        var unresolved = run(snapshot, String.format(rows, "nope", "nope"));
        // Today's result exactly: none of the L7 fields is added to an input without a rule column.
        assertFalse(plain.containsKey("policyLimitations") || plain.containsKey("policyLimitedFlows") || plain.containsKey("attributedByLogRule"));
        for (var r : rules(plain)) for (String key : List.of("attributionChangedRows", "objectStates", "objectStatesByCell", "objectUsage", "objectUsageTruncated", "unknownStats")) assertFalse(r.containsKey(key), key);
        for (var other : List.of(blank, unresolved)) {
            assertEquals(plain.get("attributedFlows"), other.get("attributedFlows")); assertEquals(plain.get("verdictStats"), other.get("verdictStats"));
            for (var r : rules(plain)) {
                var o = rule(other, (String) r.get("ruleId"));
                for (String key : List.of("flowCount", "firstTime", "lastTime", "distinctSources", "distinctDestinations", "distinctServices", "topObserved", "unseenMembers", "narrowing", "memberStatus", "zeroTraffic"))
                    assertEquals(r.get(key), o.get(key), key);
                assertEquals(0L, o.get("attributionChangedRows"));
            }
        }
        assertEquals(4L, rule(plain, "r1").get("flowCount")); assertEquals(3L, rule(plain, "r2").get("flowCount"));
    }
    @Test void everyRuleGetsCappedObjectStatesAndUnseenMembersAgreeWithThem() throws Exception {
        var objects = objects(); var members = new ArrayList<String>();
        for (int i = 0; i < 30; i++) { String id = "m" + i; members.add(id); objects.put(id, object(id, "address", "ipv4-address: 192.0.2." + (100 + i))); }
        objects.put("big", new PolicyObject("big", "OBJ-GROUP-BIG", "group", members, List.of(), "RESOLVED"));
        var snapshot = withObjects(pan(rule3("r1", "u1", cell("big"), cell("any"), cell("any")), rule3("r2", "u2", cell("any"), cell("any"), cell("any"))), objects);
        var result = run(snapshot, "198.51.100.9,198.51.100.8,443,tcp,,1\n192.0.2.100,198.51.100.8,443,tcp,u1,2\n");
        var r1 = rule(result, "r1");
        // 31 entries (the group and 30 members); m0 is used by the logged flow, the rest are not seen. Only 20 are kept, counts cover all.
        var states = (Map<?, ?>) r1.get("objectStates");
        assertEquals(2L, states.get("used")); assertEquals(29L, states.get("notSeen")); assertEquals(2L, states.get("notAuditable"), "destination and service are any"); assertEquals(0L, states.get("unknown"));
        // The same counts per cell cover every entry, kept or not: the source cell holds the group and its 30 members, the other two cells are any.
        assertEquals(List.of(
            Map.of("dimension", "source", "used", 2L, "notSeen", 29L, "notAuditable", 0L, "unknown", 0L),
            Map.of("dimension", "destination", "used", 0L, "notSeen", 0L, "notAuditable", 1L, "unknown", 0L),
            Map.of("dimension", "service", "used", 0L, "notSeen", 0L, "notAuditable", 1L, "unknown", 0L)), r1.get("objectStatesByCell"));
        assertEquals(OfflineAnalysis.MEMBER_CAP, list(r1.get("objectUsage")).size()); assertEquals(Boolean.TRUE, r1.get("objectUsageTruncated"));
        assertTrue(list(r1.get("objectUsage")).stream().allMatch(e -> e.get("state").equals("NOT_SEEN")), "the kept entries are the ones that matter first");
        // unseenMembers: the NOT_SEEN members, unchanged in meaning.
        assertEquals(29, list(r1.get("unseenMembers")).size());
        assertTrue(list(r1.get("unseenMembers")).stream().noneMatch(e -> e.get("memberId").equals("m0") || e.get("memberId").equals("big")));
        // r2 (any/any/any) has NOT_AUDITABLE entries only and nothing is truncated.
        var r2 = rule(result, "r2"); assertEquals(Boolean.FALSE, r2.get("objectUsageTruncated"));
        assertEquals(0L, ((Map<?, ?>) r2.get("objectStates")).get("notSeen"));
    }
}
