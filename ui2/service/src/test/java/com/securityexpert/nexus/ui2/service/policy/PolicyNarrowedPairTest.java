package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyConsolidationTest.rule;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.object;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Product Owner 2026-12-30 (design section 6.3): a rule that lies entirely inside the wider rule directly below it is a
 * narrowing of that rule, never a merge candidate. It stays an I5 finding with its own word and counter, and leaves
 * every surface that proposes or counts a merge. Documentation addresses and masked names only.
 */
class PolicyNarrowedPairTest {
    private static final String NARROW = PolicyMerge.NARROW_ABOVE_WIDE;

    static PolicySnapshot snapshot(Section... sections) {
        var base = PolicyConsolidationTest.snapshot(sections);
        var objects = new HashMap<>(base.objects());
        objects.put("svc-web", object("svc-web", "service-tcp", "protocol: tcp", "port: 80-443"));
        objects.put("range-a", object("range-a", "address", "ipv4-address-first: 192.0.2.10", "ipv4-address-last: 192.0.2.100"));
        objects.put("range-b", object("range-b", "address", "ipv4-address-first: 192.0.2.50", "ipv4-address-last: 192.0.2.200"));
        return new PolicySnapshot(base.metadata(), base.sections(), objects, base.failures());
    }

    private static PolicySnapshot pair(Rule first, Rule second) { return snapshot(cpSection("s1", null, first, second)); }

    private static PolicySnapshot narrowSource() {
        return pair(rule("r1", 1, "Accept", "lo", "other", "svc-http"), rule("r2", 2, "Accept", "net", "other", "svc-http"));
    }

    private static String word(PolicySnapshot snapshot) { return PolicyMerge.analyze(snapshot).pairs().get("r1").result(); }

    @Test void aNarrowRuleAboveItsWideRuleGetsTheNewWordInEveryMatchCellAndIsNoCandidate() {
        var cases = Map.of(
            "source", narrowSource(),
            "destination", pair(rule("r1", 1, "Accept", "lo", "lo", "svc-http"), rule("r2", 2, "Accept", "lo", "net", "svc-http")),
            "service", pair(rule("r1", 1, "Accept", "lo", "other", "svc-http"), rule("r2", 2, "Accept", "lo", "other", "svc-web")));
        for (var entry : cases.entrySet()) {
            String cell = entry.getKey();
            var merge = PolicyMerge.analyze(entry.getValue());
            PolicyMergeTest.assertPartsSumToEvaluated(merge);
            assertEquals(1, merge.evaluated(), cell);
            assertEquals(1, merge.narrowAboveWide(), cell);
            assertEquals(0, merge.candidates(), cell);
            assertEquals(NARROW, merge.pairs().get("r1").result(), cell);
            assertEquals(cell, merge.pairs().get("r1").differingCell(), cell);
            assertFalse(PolicyMerge.OFFERED.contains(NARROW));

            var report = PolicyMergeTest.report(entry.getValue());
            var found = PolicyInsightsTest.of(report, "I5");
            assertEquals(1, found.size(), cell);
            assertEquals("PROVEN", found.get(0).grade(), cell);
            assertEquals(List.of("r1", "r2"), PolicyMergeTest.ids(found.get(0)), cell);
            assertEquals(List.of(PolicyInsights.I5_NARROW), found.get(0).evidence(), cell);
            assertEquals(Map.of("mergeResult", NARROW, "differingCell", cell), found.get(0).counter(), cell);
            assertEquals(0, report.merge().candidates(), cell);
            assertEquals(1, report.merge().narrowAboveWide(), cell);
            assertFalse(PolicyInsights.I5_NARROW.contains("safe"), "nothing says that disabling the wider rule is safe");
        }
    }

    @Test void theOtherShapesStayAsTheyWere() {
        // Wide above narrow, and equal boxes: already shadowed.
        assertEquals(PolicyMerge.ALREADY_SHADOWED, word(pair(rule("r1", 1, "Accept", "net", "other", "svc-http"),
            rule("r2", 2, "Accept", "lo", "other", "svc-http"))));
        assertEquals(PolicyMerge.ALREADY_SHADOWED, word(pair(rule("r1", 1, "Accept", "lo", "other", "svc-http"),
            rule("r2", 2, "Accept", "lo", "other", "svc-http"))));
        // Overlapping but not contained, and disjoint: merge candidates.
        assertEquals(PolicyMerge.MERGE_CANDIDATE, word(pair(rule("r1", 1, "Accept", "range-a", "other", "svc-http"),
            rule("r2", 2, "Accept", "range-b", "other", "svc-http"))));
        assertEquals(PolicyMerge.MERGE_CANDIDATE, word(pair(rule("r1", 1, "Accept", "lo", "other", "svc-http"),
            rule("r2", 2, "Accept", "hi", "other", "svc-http"))));
        // Inside the second rule but differing in several cells: unchanged.
        assertEquals(PolicyMerge.DIFFERS_IN_SEVERAL_CELLS, word(pair(rule("r1", 1, "Accept", "lo", "lo", "svc-http"),
            rule("r2", 2, "Accept", "net", "net", "svc-http"))));
        // A different effect is decided before containment.
        assertEquals(PolicyMerge.DIFFERENT_EFFECT, word(pair(rule("r1", 1, "Drop", "lo", "other", "svc-http"),
            rule("r2", 2, "Accept", "net", "other", "svc-http"))));
        // Words in a name or a comment decide nothing.
        assertEquals(PolicyMerge.MERGE_CANDIDATE, word(pair(
            PolicyConsolidationTest.named(rule("r1", 1, "Accept", "lo", "other", "svc-http"), "OBJ-RULE-narrowed", "narrowed, temporary"),
            rule("r2", 2, "Accept", "hi", "other", "svc-http"))));
    }

    @Test void aNamedApplicationIsNotEvaluatedByTheMergeAnalysisSoNeitherWordIsGiven() {
        var merge = PolicyMerge.analyze(PolicyUnionCoverTest.panSnapshot(PolicyUnionCoverTest.panSection("DG-TANGO-01", "pre-rulebase",
            PolicyUnionCoverTest.panRuleCells("r1", 1, true, "allow", "start=no, end=yes", List.of(PolicyUnionCoverTest.ZA),
                List.of(PolicyUnionCoverTest.ZB), List.of("lo"), List.of("any"), List.of("svc-p1"),
                List.of(PolicyUnionCoverTest.panContentAppRef()), Map.of("profile-setting/group", List.of("PROF-ALPHA"))),
            PolicyUnionCoverTest.panRule("r2", 2, "allow", List.of(PolicyUnionCoverTest.ZA), List.of(PolicyUnionCoverTest.ZB),
                "lo", "any", "svc-p1", Map.of("profile-setting/group", List.of("PROF-ALPHA"))))));
        assertEquals(0, merge.candidates());
        assertEquals(0, merge.narrowAboveWide());
        assertEquals(1, merge.anchorBlocked());
    }

    @Test void paloAltoSaysTheSameWord() {
        var merge = PolicyMerge.analyze(PolicyUnionCoverTest.panSnapshot(PolicyUnionCoverTest.panSection("DG-TANGO-01", "pre-rulebase",
            PolicyUnionCoverTest.panRule("r1", 1, "allow", List.of(PolicyUnionCoverTest.ZA), List.of(PolicyUnionCoverTest.ZB),
                "lo", "any", "svc-p1", Map.of("profile-setting/group", List.of("PROF-ALPHA"))),
            PolicyUnionCoverTest.panRule("r2", 2, "allow", List.of(PolicyUnionCoverTest.ZA), List.of(PolicyUnionCoverTest.ZB),
                "lo", "any", "svc-p12", Map.of("profile-setting/group", List.of("PROF-ALPHA"))))));
        assertEquals(1, merge.narrowAboveWide());
        assertEquals(0, merge.candidates());
        assertEquals(NARROW, merge.pairs().get("r1").result());
    }

    @Test void inAChainOfNarrowWideAndAnotherOnlyTheNarrowPairChanges() {
        var snapshot = snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "lo", "other", "svc-http"),
            rule("r2", 2, "Accept", "net", "other", "svc-http"),
            rule("r3", 3, "Accept", "other", "other", "svc-http")));
        var merge = PolicyMerge.analyze(snapshot);
        assertEquals(NARROW, merge.pairs().get("r1").result());
        assertEquals(PolicyMerge.MERGE_CANDIDATE, merge.pairs().get("r2").result());
        assertEquals(1, merge.candidates());
        assertEquals(1, merge.narrowAboveWide());
        assertEquals(List.of(new PolicyProposalMerges.Candidate("r2", "r3")), PolicyProposalMerges.candidatesOf(snapshot));
    }

    @Test void theMaskedViewTheExportAndTheStoredCountsKeepTheSameSplit() {
        var mapper = new ObjectMapper();
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        var snapshot = narrowSource();

        JsonNode body = mapper.valueToTree(query.insights(snapshot, 0, "I5", "", 90).body());
        assertEquals(1, body.path("merge").path("narrowAboveWide").asInt());
        assertEquals(0, body.path("merge").path("candidates").asInt());
        JsonNode masked = mapper.valueToTree(PolicyPrivacy.mask(
            mapper.convertValue(query.insights(snapshot, 0, "I5", "", 90).body(), Map.class), "", names, ips));
        assertEquals(1, masked.path("merge").path("narrowAboveWide").asInt());
        var row = masked.path("insights").get(0);
        assertEquals(NARROW, row.path("counter").path("mergeResult").asText());
        assertEquals(PolicyInsights.I5_NARROW, row.path("evidence").get(0).asText());
        assertEquals(NARROW, PolicyPrivacy.mask(NARROW, "mergeResult", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("NARROW_SOMETHING", "mergeResult", names, ips));
        assertFalse(masked.toString().contains("192.0.2"));

        for (boolean asViewer : new boolean[]{false, true}) {
            String csv = new String(query.insightsCsv(snapshot, "I5", "", 90, asViewer), java.nio.charset.StandardCharsets.UTF_8);
            assertTrue(csv.contains("it is a narrowing of the wider rule, not a merge candidate"), csv);
            assertFalse(csv.contains(PolicyInsights.I5_MERGE), csv);
        }

        var report = PolicyMergeTest.report(snapshot);
        PolicyInsightCountsTest.assertParity(snapshot, report);
        var reorder = PolicyInsightCounts.cards(PolicyInsightCounts.rows(snapshot, report), PolicyInsightCounts.facts(snapshot, report))
            .stream().filter(card -> card.queue().equals("reorder")).findFirst().orElseThrow();
        assertEquals(0, reorder.breakdown().get("merges"));
        assertEquals(1, reorder.breakdown().get("narrowed"));
    }

    @Test void consolidationNeverGroupsANarrowRuleWithAWiderMemberBelowIt() {
        var two = PolicyConsolidation.analyze(narrowSource());
        assertEquals(0, two.offered());
        assertEquals(1, two.groups().size());
        assertEquals(PolicyConsolidation.NARROW_ABOVE_WIDE, two.groups().get(0).reason());
        assertNull(two.groups().get(0).shape());

        var three = PolicyConsolidation.analyze(snapshot(cpSection("s1", null,
            rule("r1", 1, "Accept", "lo", "other", "svc-http"),
            rule("r2", 2, "Accept", "net", "other", "svc-http"),
            rule("r3", 3, "Accept", "other", "other", "svc-http"))));
        assertEquals(1, three.offered());
        var group = three.groups().get(0);
        assertEquals(List.of("r2", "r3"), group.members().stream().map(m -> m.rule().id()).toList());
        assertEquals(1, group.narrowedMembers());
    }
}
