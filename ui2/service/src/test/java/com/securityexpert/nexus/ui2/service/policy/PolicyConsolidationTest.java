package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.object;
import static org.junit.jupiter.api.Assertions.*;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Cleanup workflows step 4: k-rule consolidation discovery and preview (design 6.2-6.6, PO Q8-Q15, Q22). Check Point
 * fixtures with documentation addresses and masked names only.
 */
class PolicyConsolidationTest {
    static PolicySnapshot snapshot(Section... sections) {
        var base = PolicyMergeTest.snapshot(sections);
        var objects = new HashMap<>(base.objects());
        objects.put("svc-alt", object("svc-alt", "service-tcp", "protocol: tcp", "port: 8443"));
        objects.put("role-alpha", object("role-alpha", "access-role"));
        objects.put("role-beta", object("role-beta", "access-role"));
        return new PolicySnapshot(base.metadata(), base.sections(), objects, base.failures());
    }

    static Rule rule(String id, int number, String action, String source, String destination, String service) {
        return PolicyMergeTest.ruleWithCells(id, number, action, source, destination, service, "any");
    }

    static Rule named(Rule r, String name, String comment) {
        return new Rule(r.id(), r.uuid(), r.number(), name, r.enabled(), r.source(), r.destination(), r.service(), r.application(),
            r.action(), r.log(), comment, r.extras(), r.hitCounts());
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> cells(Map<String, Object> shape) { return (List<Map<String, Object>>) shape.get("mergeCells"); }

    @Test
    void threeAdjacentRulesDifferingInServiceFormOneGroupOfThree() {
        var snap = snapshot(cpSection("s1", null,
            named(rule("r1", 1, "Accept", "lo", "other", "svc-http"), "OBJ-RULE-A", "CHG-100"),
            named(rule("r2", 2, "Accept", "lo", "other", "svc-https"), "OBJ-RULE-B", "CHG-200"),
            named(rule("r3", 3, "Accept", "lo", "other", "svc-alt"), "OBJ-RULE-C", "CHG-100")));
        var result = PolicyConsolidation.analyze(snap);
        assertEquals(1, result.offered());
        var group = result.groups().get(0);
        assertEquals(PolicyConsolidation.OFFERED, group.status());
        assertEquals(3, group.members().size(), "no fixed cap: the exact group size is shown");
        assertEquals("service", group.differingCell());
        assertEquals(PolicyConsolidation.ADJACENT, group.placement());
        assertFalse(group.identityBased());
        var shape = group.shape();
        assertEquals("3 rules can merge", shape.get("groupSentence"));
        assertEquals("OBJ-RULE-A OBJ-RULE-B OBJ-RULE-C", shape.get("carriedName"));
        assertEquals("CHG-100 CHG-200", shape.get("carriedComment"), "an exact duplicate is written once");
        assertEquals("", shape.get("carriedDescription"));
        assertEquals(List.of("svc-http", "svc-https", "svc-alt"), cells(shape).get(2).get("refs"));
        assertEquals(List.of("lo"), cells(shape).get(0).get("refs"));
        assertFalse(shape.toString().contains("Merged from"), "no provenance line is written for the device (Q13)");
    }

    @Test
    void nonAdjacentMembersNeedACrossingProofAndAnUnprovenCrossingDropsTheMember() {
        // A disjoint source (lo vs hi) between the members is proven; an overlapping, differently-acting rule is not.
        var proven = snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "hi", "other", "svc-http"),
            rule("r2", 2, "Drop", "lo", "other", "svc-http"),
            rule("r3", 3, "Accept", "hi", "other", "svc-https")));
        var group = PolicyConsolidation.analyze(proven).groups().get(0);
        assertEquals(PolicyConsolidation.OFFERED, group.status());
        assertEquals(PolicyConsolidation.CROSSING_PROVEN, group.placement());
        assertEquals(1, group.crossedRules());

        var unproven = snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "hi", "other", "svc-http"),
            rule("r2", 2, "Drop", "hi", "other", "svc-https"),
            rule("r3", 3, "Accept", "hi", "other", "svc-https")));
        var result = PolicyConsolidation.analyze(unproven);
        assertEquals(0, result.offered());
        assertEquals(PolicyConsolidation.CROSSING_NOT_PROVEN, result.groups().get(0).reason());
        assertNull(result.groups().get(0).shape());
    }

    @Test
    void ruleWithDifferentActionOrTwoDifferingCellsOrTimeConstraintIsNeverAMember() {
        var differentAction = snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "lo", "other", "svc-http"), rule("r2", 2, "Drop", "lo", "other", "svc-https")));
        assertEquals(0, PolicyConsolidation.analyze(differentAction).groups().size());
        var twoCells = snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "lo", "other", "svc-http"), rule("r2", 2, "Accept", "hi", "other", "svc-https")));
        assertEquals(0, PolicyConsolidation.analyze(twoCells).groups().size());
        var timed = edit(rule("r2", 2, "Accept", "lo", "other", "svc-https"), cellOf("lo"), Map.of("time", List.of("time-window-unknown")));
        var withTimed = snapshot(cpSection("s1", null, rule("r1", 1, "Accept", "lo", "other", "svc-http"), timed,
            rule("r3", 3, "Accept", "lo", "other", "svc-alt")));
        var result = PolicyConsolidation.analyze(withTimed);
        assertEquals(1, result.excluded().get(PolicyConsolidation.TIMED_RULE), "a timed rule is excluded and counted");
        var group = result.groups().get(0);
        assertEquals(List.of("r1", "r3"), group.members().stream().map(m -> m.rule().id()).toList());
    }

    @Test
    void identityBasedRulesMergeOnlyWithUserBasedRules() {
        var snap = snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "role-alpha", "other", "svc-http"),
            rule("r2", 2, "Accept", "role-beta", "other", "svc-http"),
            rule("r3", 3, "Accept", "lo", "other", "svc-http")));
        var result = PolicyConsolidation.analyze(snap);
        for (var g : result.groups()) {
            boolean anyPlain = g.members().stream().anyMatch(m -> !PolicyConsolidation.identityBased(snap, "CP", m.rule()));
            assertFalse(g.identityBased() && anyPlain, "a user-based group holds no plain rule");
        }
        assertTrue(result.groups().stream().noneMatch(g -> g.members().stream().anyMatch(m -> m.rule().id().equals("r3")) && g.identityBased()));
    }

    @Test
    void carriedTextIsDeduplicatedExactlyAndNeverTrimmed() {
        assertEquals("a b", PolicyConsolidation.carriedUnique(List.of("a", "b", "a")));
        assertEquals("A a", PolicyConsolidation.carriedUnique(List.of("A", "a")), "no case normalization");
        assertEquals("x  y", PolicyConsolidation.carriedUnique(Arrays.asList(null, "x  y", "", "x  y")));
    }

    @Test
    void aiviewProjectionWithholdsCarriedTextAndKeepsTheGroupCount() {
        var snap = snapshot(cpSection("s1", null,
            named(rule("r1", 1, "Accept", "lo", "other", "svc-http"), "OBJ-RULE-A", "CHG-100"),
            named(rule("r2", 2, "Accept", "lo", "other", "svc-https"), "OBJ-RULE-B", "CHG-200")));
        var view = PolicyProposalView.compute(snap, 5, 10, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK,
            PolicyProposalMerges.TOTAL_WORK, PolicyProposalMerges.RULE_WORK, false).fields().get("consolidation");
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) PolicyPrivacy.mask(view, "consolidation", names, ips);
        assertEquals(1, masked.get("offered"));
        @SuppressWarnings("unchecked")
        var groups = (List<Map<String, Object>>) masked.get("groups");
        assertEquals(2, groups.get(0).get("memberCount"));
        @SuppressWarnings("unchecked")
        var shape = (Map<String, Object>) groups.get(0).get("shape");
        assertEquals("Withheld in AIView", shape.get("carriedName"));
        assertEquals("Withheld in AIView", shape.get("carriedComment"));
        assertEquals("2 rules can merge", shape.get("groupSentence"));
        assertFalse(masked.toString().contains("CHG-100"));
        assertFalse(masked.toString().contains("OBJ-RULE-A"));
    }

    private static Cell cellOf(String ref) { return new Cell(List.of(ref), false); }
}
