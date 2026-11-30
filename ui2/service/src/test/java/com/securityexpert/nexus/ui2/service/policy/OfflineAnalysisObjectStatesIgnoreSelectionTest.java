package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisWholePolicyIdentityTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * ROU: a flow the log's rule identity gave to a rule was matched by the vendor, so a rule-level lookup reason about rule selection (install-on, an earlier rule, an ordered
 * layer, an identity constraint) must not turn the rule's objects UNKNOWN. Each object is judged on its own; UNKNOWN stays per object with its own reason.
 */
class OfflineAnalysisObjectStatesIgnoreSelectionTest {
    /** A Check Point rule whose install-on names an object the snapshot does not hold: the lookup engine cannot evaluate it. */
    static Rule cp(String id, String uuid, Cell source, Cell destination, Cell service, String installOn) {
        return new Rule(id, uuid, id.equals("r1") ? 1 : id.equals("r2") ? 2 : 3, "OBJ-RULE-" + id, true, source, destination, service, new Cell(List.of(), false), "Accept", "Log", "",
            Map.of("time", List.of("any"), "install-on", List.of(installOn), "layer-name", List.of("LAYER-ALPHA")));
    }
    static Map<String, PolicyObject> snapshotObjects() {
        var objects = objects();
        objects.put("hostA", object("hostA", "address", "ipv4-address: 192.0.2.8")); objects.put("hostB", object("hostB", "address", "ipv4-address: 192.0.2.9"));
        objects.put("netC", object("netC", "address", "ip-netmask: 203.0.113.0/24")); objects.put("hostD", object("hostD", "address", "ipv4-address: 198.51.100.8"));
        objects.put("dyn", object("dyn", "dynamic-object"));
        objects.put("pair", new PolicyObject("pair", "OBJ-PAIR", "group", List.of("hostA", "hostB"), List.of(), "RESOLVED"));
        objects.put("udp53", object("udp53", "service", "protocol: udp", "port: 53"));
        return objects;
    }
    static PolicySnapshot cpSnapshot(Rule... rules) { return withObjects(sections("CP", cpSection("s1", null, rules)), snapshotObjects()); }
    static PolicySnapshot main() {
        return cpSnapshot(cp("r1", "u1", new Cell(List.of("pair", "netC", "dyn"), false), cell("hostD"), new Cell(List.of("port", "ports", "udp53"), false), "no-such-target"),
            cp("r2", "u2", cell("hostB"), cell("any"), cell("port"), "no-such-target"));
    }
    static final String ROWS = "192.0.2.8,198.51.100.8,443,tcp,u1,3\n203.0.113.5,198.51.100.8,450,tcp,u1,2\n192.0.2.9,198.51.100.9,443,tcp,u2,4\n";
    static String state(List<Map<String, Object>> usage, String dimension, String object) { return (String) entry(usage, dimension, object).get("state"); }

    @Test void installOnIsIgnoredAndEachObjectIsJudgedOnItsOwnFlows() throws Exception {
        var result = run(main(), ROWS);
        assertEquals(9L, result.get("attributedFlows")); assertEquals(9L, result.get("attributedByLogRule"));
        var r1 = rule(result, "r1"); var usage = list(r1.get("objectUsage"));
        // The rule-level lookup still says the rule cannot be evaluated; that no longer decides the objects.
        assertEquals("UNKNOWN", r1.get("memberStatus")); assertEquals("dynamic or unsupported object type", r1.get("lookupReason"));
        assertEquals("unresolved install-on selector", rule(result, "r2").get("lookupReason"));
        // Source: group expanded to its members; hostB has no flow, netC has two, the dynamic object cannot be evaluated while its siblings resolve.
        assertEquals("USED", state(usage, "source", "pair")); assertEquals(3L, entry(usage, "source", "pair").get("flowCount"));
        assertEquals("USED", state(usage, "source", "hostA")); assertEquals("NOT_SEEN", state(usage, "source", "hostB")); assertEquals(0L, entry(usage, "source", "hostB").get("flowCount"));
        assertEquals("USED", state(usage, "source", "netC")); assertEquals(2L, entry(usage, "source", "netC").get("flowCount"));
        assertEquals("UNKNOWN", state(usage, "source", "dyn")); assertEquals("dynamic or unsupported object type", entry(usage, "source", "dyn").get("reason"));
        assertEquals("USED", state(usage, "destination", "hostD")); assertEquals(5L, entry(usage, "destination", "hostD").get("flowCount"));
        // Service: a single port, a range that holds both observed ports, a udp port nobody used.
        assertEquals(3L, entry(usage, "service", "port").get("flowCount")); assertEquals(5L, entry(usage, "service", "ports").get("flowCount"));
        assertEquals("NOT_SEEN", state(usage, "service", "udp53"));
        assertEquals(Map.of("used", 6L, "notSeen", 2L, "notAuditable", 0L, "unknown", 1L), r1.get("objectStates"));
        // The reason that made an object UNKNOWN is reported per object, once, not per flow.
        assertEquals(List.of(Map.of("objectReason", "dynamic or unsupported object type", "count", 1L)), r1.get("objectUnknownReasons"));
        // r2: its one source host is used by its own flows only; the any destination keeps its meaning.
        var r2 = list(rule(result, "r2").get("objectUsage"));
        assertEquals("USED", state(r2, "source", "hostB")); assertEquals(4L, entry(r2, "source", "hostB").get("flowCount")); assertEquals("NOT_AUDITABLE", state(r2, "destination", "any"));
        assertEquals(List.of(), rule(result, "r2").get("objectUnknownReasons"));
    }
    @Test void oneRuleAndWholePolicyGiveTheSameStatesForTheSameRule() throws Exception {
        var snapshot = main(); var whole = rule(run(snapshot, ROWS), "r1");
        var mapping = mapping();
        for (String id : List.of("r1", "u1")) {
            var one = rules(OfflineAnalysis.analyze(snapshot, csv(OfflineAnalysisWholePolicyIdentityTest.HEADER + ROWS), mapping, id)).get(0);
            // Whole-policy mode keeps the entries in state order; the entries themselves are the same.
            assertEquals(new HashSet<>(list(whole.get("objectUsage"))), new HashSet<>(list(one.get("objectUsage")))); assertEquals(list(whole.get("objectUsage")).size(), list(one.get("objectUsage")).size());
            assertEquals(whole.get("objectUnknownReasons"), one.get("objectUnknownReasons"));
            assertEquals(whole.get("flowCount"), one.get("flowCount"));
        }
    }
    @Test void aRuleTheLogNeverNamedKeepsTheRuleLevelReasonAndSoDoesAnInputWithoutRuleIdentities() throws Exception {
        // r3 is never named by the log: nothing proves it received no flow the engine could not attribute, so its objects stay UNKNOWN with the rule-level reason.
        var snapshot = cpSnapshot(cp("r1", "u1", cell("hostA"), cell("hostD"), cell("port"), "no-such-target"), cp("r3", "u3", cell("hostB"), cell("hostD"), cell("port"), "no-such-target"));
        var result = run(snapshot, "192.0.2.8,198.51.100.8,443,tcp,u1,3\n");
        assertEquals("USED", state(list(rule(result, "r1").get("objectUsage")), "source", "hostA"));
        var r3 = list(rule(result, "r3").get("objectUsage"));
        assertTrue(r3.stream().allMatch(e -> e.get("state").equals("UNKNOWN") && e.get("reason").equals("rule cannot be evaluated: unresolved install-on selector")), r3.toString());
        assertEquals(List.of(Map.of("objectReason", "rule cannot be evaluated: unresolved install-on selector", "count", 3L)), rule(result, "r3").get("objectUnknownReasons"));
        // Rows that carry no rule identity keep the engine path and its rule-level reason, even when the file has a rule column.
        var blank = rule(run(snapshot, "192.0.2.8,198.51.100.8,443,tcp,,3\n"), "r1");
        assertEquals(0L, blank.get("flowCount"));
        assertTrue(list(blank.get("objectUsage")).stream().allMatch(e -> e.get("state").equals("UNKNOWN")));
        // One-rule mode without a rule column: the engine alone attributes, and it cannot evaluate the rule.
        var plain = usage(one(snapshot, "r1", "192.0.2.8,198.51.100.8,443,tcp,3\n"));
        assertTrue(plain.stream().allMatch(e -> e.get("state").equals("UNKNOWN") && e.get("reason").equals("rule cannot be evaluated: unresolved install-on selector")), plain.toString());
    }
    @Test void aFlowTheLogNamedButCouldNotBeAttributedStillBlocksNotSeenAndIncompleteCollectionStaysUnknown() throws Exception {
        var snapshot = cpSnapshot(cp("r1", "u1", new Cell(List.of("hostA", "hostB"), false), cell("hostD"), cell("port"), "no-such-target"));
        var gap = list(rule(run(snapshot, "192.0.2.8,198.51.100.8,443,tcp,u1,1\n2001:db8::5,198.51.100.8,443,tcp,u1,2\n"), "r1").get("objectUsage"));
        assertEquals("USED", state(gap, "source", "hostA")); assertEquals("UNKNOWN", state(gap, "source", "hostB"));
        var failed = new PolicySnapshot(snapshot.metadata(), snapshot.sections(), snapshot.objects(), List.of(new PolicySnapshot.CollectionFailure("layer", "reason", "name", 0, null)));
        assertTrue(list(rule(run(failed, "192.0.2.8,198.51.100.8,443,tcp,u1,1\n"), "r1").get("objectUsage")).stream().allMatch(e -> e.get("reason").equals("snapshot collection incomplete")));
    }
    @Test void theUnknownObjectReasonsPassTheMaskedProjectionAsClosedWords() {
        var names = new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(new byte[32]); var ips = new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]);
        var rule = new LinkedHashMap<String, Object>(); rule.put("ruleId", "r1");
        rule.put("objectUnknownReasons", List.of(Map.of("objectReason", "dynamic or unsupported object type", "count", 2L), Map.of("objectReason", "free text SYNTHETIC-LEAK", "count", 1L)));
        var masked = (Map<?, ?>) PolicyPrivacy.mask(Map.of("rules", List.of(rule)), "", names, ips);
        var reasons = (List<?>) ((Map<?, ?>) ((List<?>) masked.get("rules")).get(0)).get("objectUnknownReasons");
        assertEquals("dynamic or unsupported object type", ((Map<?, ?>) reasons.get(0)).get("objectReason")); assertEquals(2L, ((Map<?, ?>) reasons.get(0)).get("count"));
        assertEquals("UNKNOWN", ((Map<?, ?>) reasons.get(1)).get("objectReason"));
    }
}
