package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanPacket;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanSynthetic;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Design section 9, phase P2 gate, Palo Alto: the I7 pass ({@link PolicyReorder}) against a brute-force enumeration of
 * packets over random small Panorama rulebases, fixed seed. Direction checked: no false SAFE (the engine may refuse or
 * stop on a move the oracle could allow, never offer one the oracle denies). A promote is offered only inside one section
 * (never across Pre / Local / Post or Shared / device group), with no anchor between the blocker and the subject, and with
 * every readable rule it crosses that shares a packet of the same verdict. Moving the subject to just above its blocker
 * changes the first-match rule of a packet only to the subject, with the verdict of the rule that decided it before,
 * whether anchors match or not; SAFE additionally keeps profile group, log type and log setting, and SAFE_INSPECTION_CHANGES
 * is offered only when one of those changed. ANCHOR_BLOCKED has an enabled anchor in the crossed span, CROSSES_SECTION a
 * blocker in another section, UNSAFE_DIFFERENT_EFFECT a crossed overlapping rule of another verdict. A limited budget gives
 * NOT_PROVEN (budget reason) or the full run's result. Synthetic data only; automated validation, not real-environment.
 */
class PolicyReorderPanDifferentialTest {
    @Test void noOfferedPromoteChangesAVerdictOrCrossesAScopeOnRandomPaloAltoRulebases() {
        var random = new Random(2026112904L);
        var universe = PolicyPanDifferentialSupport.universe();
        int safe = 0, inspection = 0, anchorBlocked = 0, crossed = 0, stops = 0, kept = 0;
        for (int index = 0; index < 400; index++) {
            var t = PolicyPanDifferentialSupport.trial(random, index, index % 3 == 0);
            var hygiene = t.hygiene();
            var partial = PolicyPartialShadow.analyze(t.snapshot(), hygiene, PolicyUnionCover.analyze(t.snapshot(), hygiene));
            var result = PolicyReorder.analyze(t.snapshot(), partial);
            assertEquals(result.evaluated(), result.safe() + result.safeInspectionChanges() + result.unsafeDifferentEffect()
                + result.anchorBlocked() + result.crossesSection() + result.notProven(), "trial " + index);
            List<PanSynthetic> enabled = t.items().stream().filter(PanSynthetic::enabled).toList();
            for (var e : result.moves().entrySet()) {
                var move = e.getValue();
                var r = t.byId().get(e.getKey()); var blocker = t.byId().get(move.above().rule().id());
                int from = enabled.indexOf(blocker), to = enabled.indexOf(r);
                assertTrue(from >= 0 && from < to, "the subject is promoted above an earlier enabled rule: trial " + index);
                var between = enabled.subList(from + 1, to);
                boolean anchorBetween = between.stream().anyMatch(PanSynthetic::anchor) || blocker.anchor();
                boolean otherSection = blocker.sectionIndex() != r.sectionIndex();
                switch (move.result()) {
                    case PolicyReorder.ANCHOR_BLOCKED -> { anchorBlocked++; assertTrue(anchorBetween, "trial " + index); continue; }
                    case PolicyReorder.CROSSES_SECTION -> { crossed++; assertTrue(otherSection, "trial " + index); continue; }
                    case PolicyReorder.UNSAFE_DIFFERENT_EFFECT -> {
                        assertFalse(anchorBetween || otherSection);
                        assertTrue(between.stream().anyMatch(c -> c.readable() && !Collections.disjoint(t.pts().get(c.rule().id()), t.pts().get(r.rule().id()))
                            && !PolicyEffectSignature.sameVerdict(c.rule(), r.rule())), "trial " + index);
                        continue;
                    }
                    case PolicyReorder.NOT_PROVEN -> { fail("the full budget stops no move of a rulebase this small: trial " + index); continue; }
                    case PolicyReorder.SAFE -> safe++;
                    case PolicyReorder.SAFE_INSPECTION_CHANGES -> inspection++;
                    default -> fail("unexpected result " + move.result());
                }
                assertFalse(anchorBetween || otherSection, "an offered move crosses no anchor and no scope: trial " + index);
                for (var c : between) if (c.readable() && !Collections.disjoint(t.pts().get(c.rule().id()), t.pts().get(r.rule().id())))
                    assertTrue(PolicyEffectSignature.sameVerdict(c.rule(), r.rule()), "a crossed overlapping rule has another verdict: trial " + index);

                List<PanSynthetic> after = new ArrayList<>(enabled);
                after.remove(r); after.add(after.indexOf(blocker), r);
                boolean fullKept = true;
                for (boolean anchorsMatch : new boolean[]{false, true}) for (PanPacket packet : universe) {
                    Rule before = PolicyMergeTest.panFirstMatch(enabled, packet, anchorsMatch, t.pts());
                    Rule decided = PolicyMergeTest.panFirstMatch(after, packet, anchorsMatch, t.pts());
                    if (before == decided) continue;
                    assertNotNull(before); assertNotNull(decided);
                    assertSame(r.rule(), decided, "only the promoted rule takes over: trial " + index);
                    assertTrue(PolicyEffectSignature.sameVerdict(before, decided), "a verdict changed: trial " + index);
                    if (!PolicyEffectSignature.sameFull("PAN", before, decided)) fullKept = false;
                    if (PolicyReorder.SAFE.equals(move.result())) assertTrue(PolicyEffectSignature.sameFull("PAN", before, decided), "SAFE changed an effect: trial " + index);
                }
                if (PolicyReorder.SAFE.equals(move.result())) { kept++; assertEquals(PolicyReorder.EQUIVALENT, move.equivalence()); }
                else if (fullKept && PolicyReorder.EQUIVALENT.equals(move.equivalence())) kept++;
            }
            for (int[] b : PolicyPanDifferentialSupport.BUDGETS) {
                var limited = PolicyReorder.analyze(t.snapshot(), partial, b[0], b[1]);
                for (var e : limited.moves().entrySet()) {
                    var move = e.getValue();
                    if (PolicyReorder.NOT_PROVEN.equals(move.result())) {
                        stops++;
                        assertEquals(PolicyReorder.BUDGET, move.reason());
                        assertEquals(PolicyReorder.NOT_PROVEN, move.equivalence());
                    } else if (PolicyReorder.OFFERED.contains(move.result())) {
                        assertEquals(result.moves().get(e.getKey()).result(), move.result(), "wrong I7 " + e.getKey() + " at work " + b[0] + " in trial " + index);
                    }
                }
            }
        }
        assertTrue(safe >= 20, "SAFE moves exercised: " + safe);
        assertTrue(inspection >= 20, "inspection-change moves exercised: " + inspection);
        assertTrue(anchorBlocked >= 15, "anchor-blocked moves exercised: " + anchorBlocked);
        assertTrue(crossed >= 10, "section-crossing moves exercised: " + crossed);
        assertTrue(kept >= 20, "equivalent moves checked packet by packet: " + kept);
        assertTrue(stops >= 100, "budget stops exercised: " + stops);
    }
}
