package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisObjectStatesIgnoreSelectionTest.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisWholePolicyIdentityTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * G1271: a member is judged on its own object. A group that holds a member the analysis cannot compute (a group with exclusion, a member missing from the snapshot, a
 * dynamic object) does not turn its resolvable siblings UNKNOWN ("enclosing group not resolved"); the member that cannot be computed says why, and the reasons are counted.
 * Synthetic Check Point shapes only (documentation addresses).
 */
class OfflineAnalysisEnclosingGroupTest {
    static PolicyObject group(String id, String... members) { return new PolicyObject(id, "OBJ-" + id, "group", List.of(members), List.of(), "RESOLVED"); }
    /** The mapper's shape of a group-with-exclusion: type group, UNSUPPORTED, the two operand references as values. */
    static PolicyObject exclusion(String id, String include, String except) { return new PolicyObject(id, "OBJ-" + id, "group", List.of(), List.of("include: " + include, "except: " + except), "UNSUPPORTED"); }
    static PolicyObject absent(String id) { return new PolicyObject(id, "uid-" + id, "unresolved", List.of(), List.of(), "UNRESOLVED"); }
    static PolicySnapshot snapshot(Cell source, Map<String, PolicyObject> extra) {
        var objects = snapshotObjects();
        objects.put("h8", object("h8", "address", "ipv4-address: 192.0.2.8")); objects.put("h9", object("h9", "address", "ipv4-address: 192.0.2.9"));
        objects.put("h50", object("h50", "address", "ipv4-address: 192.0.2.50"));
        objects.put("lan", object("lan", "address", "ip-netmask: 192.0.2.0/24")); objects.put("upper", object("upper", "address", "ip-netmask: 192.0.2.128/25"));
        objects.putAll(extra);
        return withObjects(sections("CP", cpSection("s1", null, cp("r1", "u1", source, cell("hostD"), cell("port"), "no-such-target"))), objects);
    }
    static String flow(String source) { return source + ",198.51.100.8,443,tcp,u1,1\n"; }
    static String state(List<Map<String, Object>> usage, String object) { return OfflineAnalysisObjectStatesIgnoreSelectionTest.state(usage, "source", object); }
    static String reason(List<Map<String, Object>> usage, String object) { return (String) entry(usage, "source", object).get("reason"); }
    static List<Map<String, Object>> usage(PolicySnapshot snapshot, String rows) throws Exception { return list(rule(run(snapshot, rows), "r1").get("objectUsage")); }
    static Map<String, Long> unknownReasons(Map<String, Object> rule) {
        var out = new TreeMap<String, Long>(); for (var r : list(rule.get("objectUnknownReasons"))) out.put((String) r.get("objectReason"), (Long) r.get("count")); return out;
    }

    @Test void groupWithExclusionIsIncludeMinusExceptAndEachMemberIsJudgedOutsideTheExcludedAddresses() throws Exception {
        // include 192.0.2.0/24, except 192.0.2.8 and 192.0.2.9; flows: .8 (in include and in except), .50 (include only), 198.51.100.5 (neither, in no operand).
        var snapshot = snapshot(cell("ex"), Map.of("exc", group("exc", "h8", "h9"), "ex", exclusion("ex", "lan", "exc")));
        var usage = usage(snapshot, flow("192.0.2.8") + flow("192.0.2.50") + flow("198.51.100.5") + flow("198.51.100.5"));
        assertEquals("USED", state(usage, "ex")); assertEquals(1L, entry(usage, "source", "ex").get("flowCount"));
        // The include operand is the member below it, judged against include minus except: the flow in both does not count for it.
        assertEquals("lan", entry(usage, "source", "lan").get("objectId")); assertEquals("ex", entry(usage, "source", "lan").get("parentId"));
        assertEquals("USED", state(usage, "lan")); assertEquals(1L, entry(usage, "source", "lan").get("flowCount"));
        // The except operand is applied, not listed.
        assertTrue(usage.stream().noneMatch(e -> e.get("objectId").equals("exc") || e.get("objectId").equals("h8")));
        // Only in the excluded addresses: nothing of the exclusion was seen.
        var onlyExcluded = usage(snapshot, flow("192.0.2.8") + flow("192.0.2.9"));
        assertEquals("NOT_SEEN", state(onlyExcluded, "ex")); assertEquals("NOT_SEEN", state(onlyExcluded, "lan"));
    }
    @Test void exclusionIntervalArithmeticIsExactAtTheEdges() throws Exception {
        // include 192.0.2.0/24 minus 192.0.2.128/25 leaves 192.0.2.0-127: .127 is inside, .128 and .255 are not.
        var snapshot = snapshot(cell("ex"), Map.of("ex", exclusion("ex", "lan", "upper")));
        assertEquals("USED", state(usage(snapshot, flow("192.0.2.127")), "ex"));
        assertEquals("NOT_SEEN", state(usage(snapshot, flow("192.0.2.128")), "ex")); assertEquals("NOT_SEEN", state(usage(snapshot, flow("192.0.2.255")), "ex"));
        assertEquals("USED", state(usage(snapshot, flow("192.0.2.0")), "ex"));
        // An except in the middle splits the include into two intervals that both count.
        var middle = snapshot(cell("ex"), Map.of("ex", exclusion("ex", "lan", "h50")));
        assertEquals("USED", state(usage(middle, flow("192.0.2.49")), "ex")); assertEquals("USED", state(usage(middle, flow("192.0.2.51")), "ex"));
        assertEquals("NOT_SEEN", state(usage(middle, flow("192.0.2.50")), "ex"));
    }
    @Test void aMemberThatCannotBeComputedDoesNotHideItsSiblings() throws Exception {
        // Group with an updatable object (dynamic), a group with exclusion whose operands are not in the snapshot, and two ordinary hosts.
        var snapshot = snapshot(cell("top"), Map.of("top", group("top", "h8", "h9", "dyn", "bare"), "bare", new PolicyObject("bare", "OBJ-bare", "group", List.of(), List.of(), "UNSUPPORTED")));
        var usage = usage(snapshot, flow("192.0.2.8"));
        assertEquals("USED", state(usage, "h8")); assertEquals("NOT_SEEN", state(usage, "h9"));
        assertEquals("UNKNOWN", state(usage, "dyn")); assertEquals("dynamic or unsupported object type", reason(usage, "dyn"));
        assertEquals("UNKNOWN", state(usage, "bare")); assertEquals("group with exclusion operands not in snapshot", reason(usage, "bare"));
        assertEquals("UNKNOWN", state(usage, "top")); assertEquals("a member is not resolved", reason(usage, "top"));
        assertTrue(usage.stream().noneMatch(e -> "enclosing group not resolved".equals(e.get("reason"))));
        assertEquals(new TreeMap<>(Map.of("a member is not resolved", 1L, "dynamic or unsupported object type", 1L, "group with exclusion operands not in snapshot", 1L)),
            unknownReasons(rule(run(snapshot, flow("192.0.2.8")), "r1")));
    }
    @Test void nestedGroupsThreeDeepResolveThroughTheSnapshotAndAMissingMemberIsNamedAndCounted() throws Exception {
        // g1 > g2 > g3 > {h8, gone}; g2 also holds h9, g1 also holds h50. "gone" is absent twice over: no entry at all (g3) and the mapper's placeholder (g2).
        var snapshot = snapshot(cell("g1"), Map.of("g1", group("g1", "g2", "h50"), "g2", group("g2", "g3", "h9", "placeholder"), "g3", group("g3", "h8", "gone"), "placeholder", absent("placeholder")));
        var usage = usage(snapshot, flow("192.0.2.8") + flow("192.0.2.50"));
        assertEquals("USED", state(usage, "h8")); assertEquals("NOT_SEEN", state(usage, "h9")); assertEquals("USED", state(usage, "h50"));
        assertEquals("member object not in snapshot", reason(usage, "gone")); assertEquals("member object not in snapshot", reason(usage, "placeholder"));
        for (String group : List.of("g1", "g2", "g3")) { assertEquals("UNKNOWN", state(usage, group)); assertEquals("a member is not resolved", reason(usage, group)); }
        assertEquals(new TreeMap<>(Map.of("a member is not resolved", 3L, "member object not in snapshot", 2L)), unknownReasons(rule(run(snapshot, flow("192.0.2.8")), "r1")));
        // Fully present, the same nesting resolves as a whole.
        var complete = snapshot(cell("g1"), Map.of("g1", group("g1", "g2", "h50"), "g2", group("g2", "g3", "h9"), "g3", group("g3", "h8")));
        var done = usage(complete, flow("192.0.2.8")); assertEquals("USED", state(done, "g1")); assertEquals(1L, entry(done, "source", "g1").get("flowCount"));
        assertEquals("NOT_SEEN", state(usage(complete, flow("198.51.100.5")), "g3"));
    }
    @Test void aCycleNamesItselfAndItsOtherMembersAreStillJudged() throws Exception {
        var snapshot = snapshot(cell("ga"), Map.of("ga", group("ga", "gb", "h8"), "gb", group("gb", "ga", "h9")));
        var usage = usage(snapshot, flow("192.0.2.8"));
        assertEquals("USED", state(usage, "h8")); assertEquals("NOT_SEEN", state(usage, "h9"));
        assertTrue(usage.stream().anyMatch(e -> "group cycle or depth limit".equals(e.get("reason"))));
        assertEquals("a member is not resolved", reason(usage, "gb"));
    }
    @Test void anExceptOperandThatCannotBeComputedStillAllowsNotSeenButNeverUsed() throws Exception {
        // The except operand holds a dynamic object: the excluded addresses are not known. No flow in the include is still no flow; a flow in it may be an excluded one.
        var snapshot = snapshot(cell("ex"), Map.of("exc", group("exc", "h8", "dyn"), "ex", exclusion("ex", "lan", "exc")));
        var seen = usage(snapshot, flow("192.0.2.50"));
        assertEquals("UNKNOWN", state(seen, "ex")); assertEquals("exclusion operand not resolved", reason(seen, "ex"));
        assertEquals("UNKNOWN", state(seen, "lan")); assertEquals("exclusion operand not resolved", reason(seen, "lan"));
        assertEquals("NOT_SEEN", state(usage(snapshot, flow("198.51.100.5")), "lan"));
    }
    @Test void aGroupWithExclusionHoldingGroupsAsOperandsListsTheIncludeMembers() throws Exception {
        var snapshot = snapshot(cell("ex"), Map.of("inc", group("inc", "h8", "h9", "h50"), "ex", exclusion("ex", "inc", "h9")));
        var usage = usage(snapshot, flow("192.0.2.8") + flow("192.0.2.9"));
        assertEquals("USED", state(usage, "h8")); assertEquals("NOT_AUDITABLE", state(usage, "h9")); assertEquals("excluded by an except operand", reason(usage, "h9")); assertEquals("NOT_SEEN", state(usage, "h50"));
        assertEquals("USED", state(usage, "inc")); assertEquals(1L, entry(usage, "source", "inc").get("flowCount")); assertEquals("USED", state(usage, "ex"));
    }
    @Test void oneRuleAndWholePolicyGiveTheSameStatesAndTheSameReasonCounts() throws Exception {
        var snapshot = snapshot(cell("top"), Map.of("exc", group("exc", "h9"), "ex", exclusion("ex", "lan", "exc"), "g3", group("g3", "h8", "gone"),
            "top", group("top", "ex", "g3", "dyn")));
        String rows = flow("192.0.2.8") + flow("192.0.2.9") + flow("192.0.2.50");
        var whole = rule(run(snapshot, rows), "r1");
        var one = rules(OfflineAnalysis.analyze(snapshot, csv(OfflineAnalysisWholePolicyIdentityTest.HEADER + rows), mapping(), "r1")).get(0);
        assertEquals(new HashSet<>(list(whole.get("objectUsage"))), new HashSet<>(list(one.get("objectUsage"))));
        assertEquals(list(whole.get("objectUsage")).size(), list(one.get("objectUsage")).size());
        assertEquals(whole.get("objectUnknownReasons"), one.get("objectUnknownReasons"));
        assertEquals(1L, unknownReasons(one).get("member object not in snapshot")); assertEquals(1L, unknownReasons(one).get("dynamic or unsupported object type"));
    }
    @Test void theReasonCountsCoverEveryObjectWhileTheListStaysCapped() throws Exception {
        // 40 hosts, none seen, plus 25 missing members: the list keeps MEMBER_CAP entries, the per-reason count covers all 25.
        var extra = new HashMap<String, PolicyObject>(); var members = new ArrayList<String>();
        for (int i = 0; i < 40; i++) { extra.put("x" + i, object("x" + i, "address", "ipv4-address: 192.0.2." + (100 + i))); members.add("x" + i); }
        for (int i = 0; i < 25; i++) members.add("lost" + i);
        extra.put("big", new PolicyObject("big", "OBJ-big", "group", members, List.of(), "RESOLVED"));
        var rule = rule(run(snapshot(cell("big"), extra), flow("198.51.100.5")), "r1");
        assertEquals(OfflineAnalysis.MEMBER_CAP, list(rule.get("objectUsage")).size()); assertEquals(Boolean.TRUE, rule.get("objectUsageTruncated"));
        assertEquals(25L, unknownReasons(rule).get("member object not in snapshot"));
    }
}
