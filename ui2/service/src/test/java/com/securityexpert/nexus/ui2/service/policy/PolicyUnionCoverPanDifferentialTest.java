package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PanPacket;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Design section 9, phase P2 gate, Palo Alto: the I3 pass ({@link PolicyUnionCover}) against a brute-force enumeration of
 * packets (zone, address, address, source port, destination port) over random small Panorama rulebases, fixed seed.
 * Direction checked: exact -- the COVERED set is exactly the readable rules the union of the earlier readable rules covers
 * while no single one does (the engine is deliberately not conservative here: an upper-bound match is either exact or an
 * anchor), and every covering set listed covers its subject alone. Anchors (application-default and content App-ID rules,
 * user, schedule, targeted, intrazone, mixed-zone and unresolved rules), disabled rules and every rule of a later phase
 * never appear in a covering set and are never a subject. A limited work budget gives NOT_PROVEN "analysis budget" or the
 * full run's verdict, never a COVERED the oracle denies. Synthetic data only; automated validation, not real-environment.
 */
class PolicyUnionCoverPanDifferentialTest {
    @Test void i3IsExactlyTheBruteForceUnionCoverOnRandomPaloAltoRulebasesAndNeverMoreOptimisticUnderABudget() {
        var random = new Random(2026112901L);
        int unions = 0, singles = 0, anchorsBetween = 0, stops = 0;
        for (int index = 0; index < 500; index++) {
            var t = PolicyPanDifferentialSupport.trial(random, index, index % 3 != 1);
            var hygiene = t.hygiene();
            var union = PolicyUnionCover.analyze(t.snapshot(), hygiene);
            Set<String> expected = new TreeSet<>(), single = new TreeSet<>();
            for (int k = 0; k < t.items().size(); k++) {
                var subject = t.items().get(k);
                if (!subject.readable()) continue;
                if (t.singleCovered(k)) single.add(subject.rule().id());
                else if (t.unionCovered(k)) expected.add(subject.rule().id());
                for (int j = 0; j < k; j++) if (t.items().get(j).anchor()) { anchorsBetween++; break; }
            }
            Set<String> actual = new TreeSet<>();
            for (var e : union.rules().entrySet()) {
                assertEquals(PolicyUnionCover.COVERED, e.getValue().status(), "full budget proves or says nothing: trial " + index);
                actual.add(e.getKey());
                var subject = t.byId().get(e.getKey());
                assertTrue(subject.readable(), "an anchor or disabled rule is never a subject: " + e.getKey() + " in trial " + index);
                Set<PanPacket> covered = new HashSet<>();
                for (var c : e.getValue().covering()) {
                    var prior = t.byId().get(c.id());
                    assertTrue(prior.readable(), "an anchor or disabled rule never covers: " + c.id() + " in trial " + index);
                    assertTrue(t.position(c.id()) < t.position(e.getKey()), "a covering rule is earlier: trial " + index);
                    assertFalse(t.pts().get(c.id()).containsAll(t.pts().get(e.getKey())), "no covering rule covers alone: trial " + index);
                    covered.addAll(t.pts().get(c.id()));
                }
                assertTrue(covered.containsAll(t.pts().get(e.getKey())), "the listed set covers the subject: trial " + index);
            }
            assertEquals(expected, actual, "I3 differs from the enumeration in trial " + index);
            for (String id : single) {
                assertTrue(Set.of("REDUNDANT", "CONFLICT").contains(hygiene.rules().get(id).shadowStatus()), "single cover belongs to I1/I2: " + id + " in trial " + index);
                assertFalse(union.rules().containsKey(id), id);
            }
            unions += expected.size(); singles += single.size();

            for (int[] b : PolicyPanDifferentialSupport.BUDGETS) {
                var limited = PolicyUnionCover.analyze(t.snapshot(), hygiene, b[0], b[1]);
                assertTrue(limited.covered() <= union.covered(), "trial " + index);
                assertEquals(limited.rules().size(), limited.covered() + limited.notProven(), "trial " + index);
                for (var e : limited.rules().entrySet()) {
                    if (PolicyUnionCover.NOT_PROVEN.equals(e.getValue().status())) {
                        stops++;
                        assertEquals(PolicyUnionCover.BUDGET, e.getValue().reason());
                        assertTrue(e.getValue().covering().isEmpty());
                    } else {
                        assertTrue(expected.contains(e.getKey()), "false PROVEN I3 " + e.getKey() + " at work " + b[0] + " in trial " + index);
                        assertEquals(union.rules().get(e.getKey()).covering().stream().map(r -> r.id()).toList(), e.getValue().covering().stream().map(r -> r.id()).toList());
                    }
                }
            }
        }
        assertTrue(unions >= 40, "union covers exercised: " + unions);
        assertTrue(singles >= 40, "single covers exercised: " + singles);
        assertTrue(anchorsBetween >= 100, "rulebases with an anchor before a subject: " + anchorsBetween);
        assertTrue(stops >= 100, "budget stops exercised: " + stops);
    }
}
