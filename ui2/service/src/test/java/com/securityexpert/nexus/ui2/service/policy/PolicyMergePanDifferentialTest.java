package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanPacket;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanSynthetic;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Design section 9, phase P2 gate, Palo Alto: the I5 pass ({@link PolicyMerge}) against a brute-force enumeration of
 * packets over random small Panorama rulebases, fixed seed. Direction checked: no false candidate (the engine may refuse a
 * pair the oracle could merge, never the reverse). Every MERGE_CANDIDATE is an adjacent pair of enabled readable rules of
 * one section (never across Pre / Local / Post or Shared / device group), with equal zones and install-on, an equal effect
 * signature (action, profile group, log type and log setting), and the merged rule matches exactly the union of the two
 * packet sets; replacing the pair by the merged rule at the survivor's place changes the first-match rule of no packet
 * to one of another signature, whether anchors match or not. A pair holding an anchor is ANCHOR_BLOCKED and never a
 * candidate; a pair of different effect signature is never a candidate. A limited budget gives NOT_PROVEN (budget reason)
 * or the full run's pair. Synthetic data only; automated validation, not real-environment.
 */
class PolicyMergePanDifferentialTest {
    @Test void everyMergeCandidateIsExactUnionAndFirstMatchSafeOnRandomPaloAltoRulebases() {
        var random = new Random(2026112903L);
        var universe = PolicyPanDifferentialSupport.universe();
        int candidates = 0, effectDiffers = 0, anchors = 0, profileOnly = 0, stops = 0, narrowed = 0;
        for (int index = 0; index < 1_600; index++) {
            var t = PolicyPanDifferentialSupport.trial(random, index, index % 4 != 1);
            var merge = PolicyMerge.analyze(t.snapshot());
            PolicyMergeTest.assertPartsSumToEvaluated(merge);
            List<PanSynthetic> enabled = t.items().stream().filter(PanSynthetic::enabled).toList();
            for (var pair : merge.pairs().values()) {
                var a = t.byId().get(pair.surviving().id()); var b = t.byId().get(pair.merged().id());
                assertEquals(a.sectionIndex(), b.sectionIndex(), "never across a phase or device group: trial " + index);
                assertEquals(enabled.indexOf(a) + 1, enabled.indexOf(b), "an adjacent enabled pair: trial " + index);
                switch (pair.result()) {
                    case PolicyMerge.ANCHOR_BLOCKED -> { anchors++; assertTrue(a.anchor() || b.anchor(), "trial " + index); }
                    case PolicyMerge.DIFFERENT_EFFECT -> {
                        effectDiffers++;
                        assertFalse(a.anchor() || b.anchor());
                        assertFalse(PolicyEffectSignature.sameFull("PAN", a.rule(), b.rule()), "trial " + index);
                    }
                    case PolicyMerge.MERGE_CANDIDATE -> {
                        candidates++;
                        assertTrue(a.readable() && b.readable(), "an anchor is never merged: trial " + index);
                        assertTrue(PolicyEffectSignature.sameFull("PAN", a.rule(), b.rule()), "trial " + index);
                        if (!a.rule().extras().getOrDefault("profile-setting/group", List.of()).equals(List.of("PROF-ALPHA"))) profileOnly++;
                        assertEquals(a.rule().extras().get("from"), b.rule().extras().get("from"));
                        assertEquals(a.rule().extras().get("to"), b.rule().extras().get("to"));
                        Rule merged = PolicyMerge.mergedRule("PAN", a.rule(), b.rule(), pair.differingDim());
                        Set<PanPacket> union = new HashSet<>(t.pts().get(a.rule().id()));
                        union.addAll(t.pts().get(b.rule().id()));
                        var mergedPts = PolicyUnionCoverTest.panRulePackets(merged, PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT);
                        assertEquals(union, mergedPts, "the merged rule is the union of the pair: trial " + index);
                        List<PanSynthetic> after = new ArrayList<>();
                        for (var x : enabled) {
                            if (x == a) after.add(new PanSynthetic(merged, PolicyUnionCoverTest.PanKind.READABLE, a.sectionIndex()));
                            else if (x != b) after.add(x);
                        }
                        Map<String, Set<PanPacket>> afterPts = new HashMap<>(t.pts());
                        afterPts.put(merged.id(), mergedPts);
                        for (boolean anchorsMatch : new boolean[]{false, true}) for (var packet : universe) {
                            Rule before = PolicyMergeTest.panFirstMatch(enabled, packet, anchorsMatch, t.pts());
                            Rule decided = PolicyMergeTest.panFirstMatch(after, packet, anchorsMatch, afterPts);
                            if (before == decided) continue;
                            assertNotNull(before); assertNotNull(decided);
                            assertTrue(PolicyEffectSignature.sameFull("PAN", before, decided), "a merge changed an effect: trial " + index);
                        }
                    }
                    case PolicyMerge.NARROW_ABOVE_WIDE -> {
                        narrowed++;
                        assertTrue(t.pts().get(b.rule().id()).containsAll(t.pts().get(a.rule().id())), "the first lies inside the second: trial " + index);
                        assertFalse(t.pts().get(a.rule().id()).containsAll(t.pts().get(b.rule().id())), "trial " + index);
                    }
                    default -> { /* ALREADY_SHADOWED, DIFFERS_IN_SEVERAL_CELLS, DIFFERENT_INSTALL_ON: refusals, counted */ }
                }
            }
            for (int[] limit : PolicyPanDifferentialSupport.BUDGETS) {
                var limited = PolicyMerge.analyze(t.snapshot(), limit[0], limit[1]);
                PolicyMergeTest.assertPartsSumToEvaluated(limited);
                assertTrue(limited.candidates() <= merge.candidates(), "trial " + index);
                for (var e : limited.pairs().entrySet()) {
                    if (PolicyMerge.NOT_PROVEN.equals(e.getValue().result())) { stops++; assertEquals(PolicyMerge.BUDGET, e.getValue().reason()); }
                    else if (PolicyMerge.OFFERED.contains(e.getValue().result())) assertEquals(merge.pairs().get(e.getKey()), e.getValue(), "false I5 at work " + limit[0] + " in trial " + index);
                }
            }
        }
        assertTrue(candidates >= 25, "merge candidates exercised: " + candidates);
        assertTrue(narrowed >= 1, "narrow-above-wide pairs exercised: " + narrowed);
        assertTrue(effectDiffers >= 30, "different-effect pairs exercised: " + effectDiffers);
        assertTrue(anchors >= 30, "anchor-blocked pairs exercised: " + anchors);
        assertTrue(profileOnly >= 3, "candidates whose profile group is not the common one: " + profileOnly);
        assertTrue(stops >= 100, "budget stops exercised: " + stops);
    }
}
