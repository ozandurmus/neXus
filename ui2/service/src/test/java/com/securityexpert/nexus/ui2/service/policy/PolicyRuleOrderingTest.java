package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

/**
 * Policy Insights cleanup step 6 (Flow 12, Q33): read-only rule ordering recommendations over synthetic Check Point and
 * Palo Alto snapshots. Documentation addresses (192.0.2.x, 198.51.100.x) and synthetic names only.
 */
class PolicyRuleOrderingTest {

    private static HitCounts hits(long count) {
        return new HitCounts(count, "2026-10-01T00:00:00Z", "2026-12-19T00:00:00Z", "mds", "2026-12-20T00:00:00Z", "low", List.of());
    }

    private static Rule withHits(Rule base, Long count) {
        return base.withHitCounts(count == null ? null : hits(count));
    }

    private static Rule withLog(Rule base, String log) {
        return new Rule(base.id(), base.uuid(), base.number(), base.name(), base.enabled(),
            base.source(), base.destination(), base.service(), base.application(), base.action(),
            log, base.comment(), base.extras(), base.hitCounts());
    }

    private static Rule withDisabled(Rule base) {
        return new Rule(base.id(), base.uuid(), base.number(), base.name(), false,
            base.source(), base.destination(), base.service(), base.application(), base.action(),
            base.log(), base.comment(), base.extras(), base.hitCounts());
    }

    private static Rule withName(Rule base, String name) {
        return new Rule(base.id(), base.uuid(), base.number(), name, base.enabled(),
            base.source(), base.destination(), base.service(), base.application(), base.action(),
            base.log(), base.comment(), base.extras(), base.hitCounts());
    }

    private static PolicyReorder.Result reorder(PolicySnapshot snapshot) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        return PolicyReorder.analyze(snapshot, partial);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> counts(Map<String, Object> body) {
        return (Map<String, Object>) body.get("counts");
    }

    @Test void highHitRuleBelowDisjointLowHitRuleIsRecommendedSafe() {
        var r1 = withHits(withName(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), "FW-TANGO-04-LOW"), 5L);
        var r2 = withHits(withName(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "hi", "other", "svc-http", "any"), "FW-TANGO-04-HIGH"), 5000L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertEquals(true, result.get("supported"));
        assertEquals("FLOW_12_RULE_ORDERING_RECOMMENDATION", result.get("flow"));
        assertEquals("READ_ONLY_RECOMMENDATION", result.get("mode"));
        assertEquals(PolicyRuleOrdering.RESEARCH_REF, result.get("researchRef"));
        assertNotNull(result.get("digest"));
        assertEquals(64, String.valueOf(result.get("digest")).length());

        var recs = list(result, "recommendations");
        assertEquals(1, recs.size());
        var rec = recs.get(0);
        assertEquals("HIGH_HIT_PROMOTE", rec.get("category"));
        assertEquals("SAFE", rec.get("result"));
        assertEquals("EQUIVALENT", rec.get("equivalence"));
        assertEquals("PROVEN", rec.get("grade"));
        assertEquals("r2", rec.get("ruleId"));
        assertEquals("r1", rec.get("targetRuleId"));
        assertEquals(4995L, rec.get("hitDelta"));
        assertEquals(List.of("CP-1", "CP-4"), rec.get("citationIds"));
        assertEquals(1, counts(result).get("highHitPromote"));
        assertEquals(1, counts(result).get("safe"));
        assertEquals(0, counts(result).get("blocked"));
    }

    @Test void highHitRuleBlockedByOverlappingConflictIsNeverRecommendedSafe() {
        var r1 = withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Drop", "net", "other", "svc-http", "any"), 10L);
        var r2 = withHits(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "lo", "other", "svc-http", "any"), 9000L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertTrue(list(result, "recommendations").isEmpty());
        var blocked = list(result, "blocked");
        assertEquals(1, blocked.size());
        assertEquals("HIGH_HIT_PROMOTE", blocked.get(0).get("category"));
        assertEquals("UNSAFE_DIFFERENT_EFFECT", blocked.get(0).get("blocker"));
        assertEquals("r2", blocked.get(0).get("ruleId"));
        assertEquals(1, counts(result).get("blocked"));
    }

    @Test void overlappingSameVerdictWithDifferentLogIsMarkedSafeInspectionChanges() {
        var r1 = withLog(withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "net", "other", "svc-http", "any"), 12L), "Log");
        var r2 = withLog(withHits(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "lo", "other", "svc-http", "any"), 1200L), "None");
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        var recs = list(result, "recommendations");
        assertEquals(1, recs.size());
        assertEquals("SAFE_INSPECTION_CHANGES", recs.get(0).get("result"));
        assertEquals("CHANGES", recs.get(0).get("equivalence"));
        assertEquals(1, counts(result).get("safeInspectionChanges"));
    }

    @Test void exclusionsCountDisabledZeroHitsAndMissingCounters() {
        var r1 = withDisabled(withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), 1L));
        var r2 = withHits(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "lo", "other", "svc-http", "any"), null);
        var r3 = withHits(PolicyMergeTest.ruleWithCells("r3", 3, "Accept", "hi", "other", "svc-http", "any"), 200L);
        var r4 = withHits(PolicyMergeTest.ruleWithCells("r4", 4, "Accept", "hi", "other", "svc-http", "any"), 0L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2, r3, r4));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        var c = counts(result);
        assertEquals(1, c.get("excludedDisabled"));
        assertEquals(1, c.get("excludedNoHits"));
        assertEquals(1, c.get("excludedZeroHits"));
        assertTrue(list(result, "recommendations").isEmpty(), "r3 has no lower-hit rule above it");
        assertEquals(1, c.get("excludedTopOrNoLower"));
    }

    @Test void aMoveNeverPassesARuleWithMoreHits() {
        var r1 = withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), 5L);
        var r2 = withHits(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "net", "other", "svc-https", "any"), 9000L);
        var r3 = withHits(PolicyMergeTest.ruleWithCells("r3", 3, "Accept", "hi", "other", "svc-http", "any"), 100L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2, r3));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertTrue(list(result, "recommendations").stream().noneMatch(r -> "r3".equals(r.get("ruleId"))));
        var r2Move = list(result, "recommendations").stream().filter(r -> "r2".equals(r.get("ruleId"))).findFirst().orElseThrow();
        assertEquals("r1", r2Move.get("targetRuleId"));
    }

    @Test void theMoveGoesAsHighAsTheFirstBlockerAllows() {
        var r1 = withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "hi", "other", "svc-https", "any"), 1L);
        var r2 = withHits(PolicyMergeTest.ruleWithCells("r2", 2, "Drop", "net", "other", "svc-http", "any"), 2L);
        var r3 = withHits(PolicyMergeTest.ruleWithCells("r3", 3, "Accept", "hi", "other", "svc-https", "any"), 3L);
        var r4 = withHits(PolicyMergeTest.ruleWithCells("r4", 4, "Accept", "lo", "other", "svc-http", "any"), 4000L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2, r3, r4));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        var move = list(result, "recommendations").stream().filter(r -> "r4".equals(r.get("ruleId"))).findFirst().orElseThrow();
        assertEquals("r3", move.get("targetRuleId"), "r2 conflicts, so the move stops below it");
        assertEquals(1, move.get("crossedCount"));
    }

    @Test void anUnknownEnabledStateStaysAnAnchor() {
        var r1 = withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), 5L);
        var base = PolicyMergeTest.ruleWithCells("r2", 2, "Drop", "net", "other", "svc-http", "any");
        var unknown = new Rule(base.id(), base.uuid(), base.number(), base.name(), null, base.source(), base.destination(),
            base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras(), base.hitCounts());
        var r3 = withHits(PolicyMergeTest.ruleWithCells("r3", 3, "Accept", "hi", "other", "svc-http", "any"), 500L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, unknown, r3));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertTrue(list(result, "recommendations").isEmpty());
        assertEquals("ANCHOR_BLOCKED", list(result, "blocked").get(0).get("blocker"));
    }

    @Test void aCounterSomeTargetDidNotAnswerIsUnknown() {
        var r1 = withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), 5L);
        var r2 = PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "hi", "other", "svc-http", "any").withHitCounts(new HitCounts(5000L,
            null, null, "mds", "2026-12-20T00:00:00Z", "low", List.of(new FirewallHits("dev-1", null, null, null, null, null, null, null))));
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2));

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertTrue(list(result, "recommendations").isEmpty());
        assertEquals(1, counts(result).get("excludedNoHits"));
    }

    @Test void anApplicationRuleIsNeverMovedAboveNetworkRules() {
        var r1 = withHits(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), 5L);
        var r2 = withHits(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "hi", "other", "app-site", "any"), 5000L);
        var base = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2));
        var objects = new HashMap<>(base.objects());
        objects.put("app-site", PolicyHygieneTest.object("app-site", "application"));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), objects, base.failures());

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertTrue(list(result, "recommendations").isEmpty());
        assertEquals("ANCHOR_BLOCKED", list(result, "blocked").get(0).get("blocker"));
    }

    @Test void inheritedPaloAltoRulesAreNeverMoved() {
        var r1 = withHits(PolicyHygieneTest.rule("r1", "host", "port", "allow", true), 5L);
        var r2 = withHits(PolicyHygieneTest.rule("r2", "other", "port", "allow", true), 5000L);
        var snapshot = PolicyHygieneTest.snapshot(List.of(r1, r2), PolicyHygieneTest.objects());

        var result = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        assertEquals("PAN", result.get("vendor"));
        assertTrue(list(result, "recommendations").isEmpty());
        assertTrue(list(result, "blocked").isEmpty());
        assertEquals(2, counts(result).get("excludedInherited"));
    }

    @Test void maskingPseudonymisesRuleLabelsAndPreservesClosedWords() {
        var r1 = withHits(withName(PolicyMergeTest.ruleWithCells("r1", 1, "Accept", "lo", "other", "svc-http", "any"), "corp-low-rule"), 3L);
        var r2 = withHits(withName(PolicyMergeTest.ruleWithCells("r2", 2, "Accept", "hi", "other", "svc-http", "any"), "corp-high-rule"), 300L);
        var snapshot = PolicyMergeTest.snapshot(cpSection("s1", null, r1, r2));

        var raw = PolicyRuleOrdering.assess(snapshot, reorder(snapshot));
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) PolicyPrivacy.mask(raw, "ruleOrdering", names, ips);

        assertEquals(raw.get("digest"), masked.get("digest"));
        assertEquals(raw.get("flow"), masked.get("flow"));
        var rec = list(masked, "recommendations").get(0);
        assertEquals("HIGH_HIT_PROMOTE", rec.get("category"));
        assertEquals("SAFE", rec.get("result"));
        assertFalse(String.valueOf(rec.get("ruleLabel")).contains("corp-high-rule"));
        assertFalse(String.valueOf(rec.get("targetRuleLabel")).contains("corp-low-rule"));

        String csv = new String(PolicyRuleOrdering.csv(masked, Instant.parse("2026-12-20T12:00:00Z")), java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.contains("POL-01 Flow 12 Rule Ordering Recommendation"));
        assertTrue(csv.contains("UNKNOWN"));
        assertTrue(csv.contains("RECOMMENDED"));
        assertFalse(csv.contains("corp-high-rule"));
    }

    @Test void unsupportedVendorReturnsUnsupportedWithEmptyLists() {
        var meta = new Metadata("pkg-1", "asa-1", "FW-TANGO-04", "ASA", "ctr-1", "asa-ctr", "pkg-1", "2026-12-20T00:00:00Z", "artefact", List.of());
        var snapshot = new PolicySnapshot(meta, List.of(), Map.of(), List.of());
        var result = PolicyRuleOrdering.assess(snapshot, null);
        assertEquals(false, result.get("supported"));
        assertTrue(list(result, "recommendations").isEmpty());
        assertTrue(list(result, "blocked").isEmpty());
    }
}
