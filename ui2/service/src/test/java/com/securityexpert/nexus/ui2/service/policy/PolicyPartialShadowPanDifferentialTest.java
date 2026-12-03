package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanPacket;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Design section 9, phase P2 gate, Palo Alto: the I4 pass ({@link PolicyPartialShadow}) against a brute-force enumeration
 * of packets over random small Panorama rulebases, fixed seed. Direction checked: exact on the full budget -- a rule is
 * PARTIAL exactly when an earlier readable rule shares a packet with it and no cover (one rule, or the union of earlier
 * rules, judged over the smallest zone universe that holds every zone the rules name, since a lone {@code any} zone cannot
 * be bounded) takes all of it -- and its overlapping list is exactly the earlier readable rules that share a packet, in
 * rule order, with {@code sameAction} true exactly when each has the subject's action. Anchors, disabled rules and
 * unreadable rules never appear in an overlapping list and are never subjects. A limited budget gives NOT_PROVEN (budget
 * reason, never offered as a same-action I4) or the full run's entry, never another. Synthetic data only; automated
 * validation, not real-environment.
 */
class PolicyPartialShadowPanDifferentialTest {
    @Test void i4IsExactlyTheBruteForceOverlapOnRandomPaloAltoRulebasesAndNeverMoreOptimisticUnderABudget() {
        var random = new Random(2026112902L);
        int same = 0, different = 0, stops = 0, anchorsSkipped = 0;
        for (int index = 0; index < 400; index++) {
            var t = PolicyPanDifferentialSupport.trial(random, index, index % 3 != 1);
            var hygiene = t.hygiene();
            var union = PolicyUnionCover.analyze(t.snapshot(), hygiene);
            var result = PolicyPartialShadow.analyze(t.snapshot(), hygiene, union);

            Map<String, PolicyPartialShadow.Partial> expected = new LinkedHashMap<>();
            for (int k = 0; k < t.items().size(); k++) {
                var subject = t.items().get(k);
                if (!subject.readable()) continue;
                String id = subject.rule().id();
                if (t.singleCovered(k) || t.unionCovered(k)) continue; // I1/I2 or I3, not I4
                List<Rule> overlapping = new ArrayList<>();
                for (int j = 0; j < k; j++) {
                    var prior = t.items().get(j);
                    if (prior.anchor()) anchorsSkipped++;
                    if (prior.readable() && !Collections.disjoint(t.pts().get(id), t.pts().get(prior.rule().id()))) overlapping.add(prior.rule());
                }
                if (overlapping.isEmpty()) continue;
                var minFrom = minZones(subject.rule().extras().get("from"), overlapping, "from");
                var minTo = minZones(subject.rule().extras().get("to"), overlapping, "to");
                Set<PanPacket> whole = PolicyUnionCoverTest.panRulePackets(subject.rule(), minFrom, minTo), taken = new HashSet<>();
                for (Rule o : overlapping) taken.addAll(PolicyUnionCoverTest.panRulePackets(o, minFrom, minTo));
                if (taken.containsAll(whole)) continue; // wholly covered over the smallest zone universe: not a partial overlap
                boolean sameAction = overlapping.stream().allMatch(o -> o.action().equals(subject.rule().action()));
                expected.put(id, new PolicyPartialShadow.Partial(PolicyPartialShadow.PARTIAL, null, List.copyOf(overlapping), sameAction));
                if (sameAction) same++; else different++;
            }
            assertEquals(expected, PolicyPartialShadowTest.withoutDimensions(result.rules()), "I4 differs from the enumeration in trial " + index);
            for (var e : result.rules().entrySet()) {
                assertTrue(t.byId().get(e.getKey()).readable(), "only a readable rule is a subject: trial " + index);
                for (Rule o : e.getValue().overlapping()) {
                    assertTrue(t.byId().get(o.id()).readable(), "an anchor never overlaps: " + o.id() + " in trial " + index);
                    assertTrue(t.position(o.id()) < t.position(e.getKey()));
                }
            }
            assertEquals(expected.values().stream().filter(PolicyPartialShadow.Partial::sameAction).count(), result.partial(), "trial " + index);
            assertEquals(expected.values().stream().filter(p -> !p.sameAction()).count(), result.differentAction(), "trial " + index);

            for (int[] b : PolicyPanDifferentialSupport.BUDGETS) {
                var limited = PolicyPartialShadow.analyze(t.snapshot(), hygiene, union, b[0], b[1]);
                for (var e : limited.rules().entrySet()) {
                    if (PolicyPartialShadow.NOT_PROVEN.equals(e.getValue().status())) {
                        stops++;
                        assertEquals(PolicyPartialShadow.BUDGET, e.getValue().reason());
                        assertFalse(e.getValue().sameAction());
                        assertTrue(e.getValue().overlapping().isEmpty());
                    } else assertEquals(expected.get(e.getKey()), PolicyPartialShadowTest.withoutDimensions(Map.of(e.getKey(), e.getValue())).get(e.getKey()), "wrong I4 " + e.getKey() + " at work " + b[0] + " in trial " + index);
                }
                assertTrue(limited.partial() <= result.partial() && limited.differentAction() <= result.differentAction(), "trial " + index);
            }
        }
        assertTrue(same >= 40, "same-action partials exercised: " + same);
        assertTrue(different >= 20, "different-action overlaps exercised: " + different);
        assertTrue(anchorsSkipped >= 100, "anchors before a subject: " + anchorsSkipped);
        assertTrue(stops >= 100, "budget stops exercised: " + stops);
    }

    /** The zones the rules name when the subject's side is a lone {@code any}: the least universe that still holds every named zone. */
    private static List<String> minZones(List<String> subject, List<Rule> overlapping, String key) {
        if (!subject.equals(List.of("any"))) return subject;
        Set<String> named = new TreeSet<>();
        for (Rule o : overlapping) if (!o.extras().get(key).equals(List.of("any"))) named.addAll(o.extras().get(key));
        return named.isEmpty() ? List.of(PolicyUnionCoverTest.ZA) : List.copyOf(named);
    }
}
