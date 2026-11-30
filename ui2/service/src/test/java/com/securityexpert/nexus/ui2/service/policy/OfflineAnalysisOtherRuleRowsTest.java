package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/** ROU-10: a row the log gives to another rule while the lookup engine decides the chosen rule is set aside and makes the objects it could have hit UNKNOWN, never NOT_SEEN. */
class OfflineAnalysisOtherRuleRowsTest {
    static final Map<String, String> RULE_MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "count", "n", "rule", "rule");
    static final String RULE_HEADER = "src,dst,port,proto,n,rule\n", PLAIN_HEADER = "src,dst,port,proto,n\n";
    static final String REASON = "the log gives 4 rows to another rule while the lookup engine decides this rule";
    /** r1: source group of three hosts, destination any, service group of tcp/443 and tcp/80; r2 denies everything else. */
    static PolicySnapshot snapshot() {
        var objects = objects();
        objects.put("other", object("other", "address", "ipv4-address: 192.0.2.9")); objects.put("spare", object("spare", "address", "ipv4-address: 192.0.2.10"));
        objects.put("port80", object("port80", "service", "protocol: tcp", "port: 80"));
        objects.put("pair", new PolicyObject("pair", "OBJ-PAIR-01", "group", List.of("host", "other", "spare"), List.of(), "RESOLVED"));
        objects.put("svc", new PolicyObject("svc", "OBJ-SVC-01", "service-group", List.of("port", "port80"), List.of(), "RESOLVED"));
        return withObjects(pan(rule3("r1", "u1", cell("pair"), cell("any"), cell("svc")), rule("r2", "any", "any", "deny", true)), objects);
    }
    static Map<String, Object> ruled(PolicySnapshot snapshot, String chosen, String rows) throws Exception {
        return OfflineAnalysis.analyze(snapshot, csv(RULE_HEADER + rows), RULE_MAPPING, chosen);
    }
    static final String OWN = "192.0.2.8,198.51.100.8,443,tcp,3,r1\n";
    static final String ENGINE_OWN_LOG_OTHER = "192.0.2.9,198.51.100.8,80,tcp,4,r2\n";
    static final String ENGINE_OTHER_LOG_OTHER = "203.0.113.8,198.51.100.8,53,udp,5,r2\n";

    @Test void objectsAnOtherRuleRowCouldHaveHitAreUnknownNeverNotSeenAndNothingBecomesUsedFromIt() throws Exception {
        var result = ruled(snapshot(), "r1", OWN + ENGINE_OWN_LOG_OTHER);
        // The row stays set aside and in the disagreement counts exactly as before.
        assertEquals(4L, result.get("otherRuleRows")); assertEquals(4L, result.get("otherRuleRowsEngineThisRule"));
        assertEquals(4L, result.get("disagreementCount")); assertEquals(3L, result.get("agreementCount")); assertEquals(3L, result.get("attributedFlows"));
        var usage = usage(result);
        assertEquals("USED", entry(usage, "source", "host").get("state")); assertEquals("USED", entry(usage, "service", "port").get("state"));
        for (var hit : List.of(entry(usage, "source", "other"), entry(usage, "service", "port80"))) {
            assertEquals("UNKNOWN", hit.get("state")); assertEquals(REASON, hit.get("reason")); assertEquals(0L, hit.get("flowCount"));
        }
        // The tuple does not fall inside the third host: it keeps NOT_SEEN.
        assertEquals("NOT_SEEN", entry(usage, "source", "spare").get("state"));
        // The per-reason count covers the two objects, per object and not per row.
        assertEquals(List.of(Map.of("objectReason", REASON, "count", 2L)), rules(result).get(0).get("objectUnknownReasons"));
        assertEquals(3L, rules(result).get(0).get("flowCount"));
    }
    @Test void theSameFileWithoutARuleColumnIsUnchanged() throws Exception {
        var rows = OWN.replaceAll(",r1\n", "\n") + ENGINE_OWN_LOG_OTHER.replaceAll(",r2\n", "\n");
        var mapping = new HashMap<>(RULE_MAPPING); mapping.remove("rule");
        var result = OfflineAnalysis.analyze(snapshot(), csv(PLAIN_HEADER + rows), mapping, "r1");
        assertEquals(0L, result.get("otherRuleRows")); assertFalse(result.containsKey("otherRuleRowsEngineThisRule"));
        var usage = usage(result);
        assertEquals("USED", entry(usage, "source", "other").get("state")); assertEquals(4L, entry(usage, "source", "other").get("flowCount"));
        assertEquals("NOT_SEEN", entry(usage, "source", "spare").get("state"));
    }
    @Test void aRowTheLogAndTheEngineBothGiveToAnotherRuleStaysPlainlySetAside() throws Exception {
        var result = ruled(snapshot(), "r1", OWN + ENGINE_OTHER_LOG_OTHER);
        assertEquals(5L, result.get("otherRuleRows")); assertFalse(result.containsKey("otherRuleRowsEngineThisRule"));
        var usage = usage(result);
        assertEquals("NOT_SEEN", entry(usage, "source", "other").get("state")); assertEquals("NOT_SEEN", entry(usage, "service", "port80").get("state"));
        assertTrue(usage.stream().noneMatch(e -> "UNKNOWN".equals(e.get("state"))));
    }
    @Test void aMixCountsEveryOtherRuleRowButOnlyTheEngineOwnOnesMakeObjectsUnknown() throws Exception {
        var result = ruled(snapshot(), "r1", OWN + ENGINE_OWN_LOG_OTHER + ENGINE_OTHER_LOG_OTHER);
        assertEquals(9L, result.get("otherRuleRows")); assertEquals(4L, result.get("otherRuleRowsEngineThisRule"));
        var usage = usage(result);
        assertEquals(REASON, entry(usage, "source", "other").get("reason")); assertEquals("NOT_SEEN", entry(usage, "source", "spare").get("state"));
        assertEquals(List.of("UNKNOWN", "UNKNOWN"), List.of(entry(usage, "source", "other").get("state"), entry(usage, "service", "port80").get("state")));
    }
    @Test void aGroupWhoseMembersCouldHaveBeenHitReadsUnknownWhenNothingInItWasSeen() throws Exception {
        // Chosen r1, but the log gives its only rows to r2: the group and its members could all have been hit by the 4 rows; the file shows no flow of r1.
        var result = ruled(snapshot(), "r1", ENGINE_OWN_LOG_OTHER);
        var usage = usage(result);
        assertEquals("UNKNOWN", entry(usage, "source", "pair").get("state")); assertEquals(REASON, entry(usage, "source", "pair").get("reason"));
        assertEquals("NOT_SEEN", entry(usage, "source", "host").get("state"));
        assertEquals("UNKNOWN", entry(usage, "service", "svc").get("state"));
    }
    @Test void wholePolicyModeDoesNotChange() throws Exception {
        var result = OfflineAnalysis.analyze(snapshot(), csv(RULE_HEADER + OWN + ENGINE_OWN_LOG_OTHER + ENGINE_OTHER_LOG_OTHER), RULE_MAPPING, (String) null);
        assertEquals("WHOLE_POLICY", result.get("mode")); assertFalse(result.containsKey("otherRuleRows")); assertFalse(result.containsKey("otherRuleRowsEngineThisRule"));
        assertTrue(rules(result).stream().noneMatch(r -> r.toString().contains("while the lookup engine decides this rule")));
    }
}
