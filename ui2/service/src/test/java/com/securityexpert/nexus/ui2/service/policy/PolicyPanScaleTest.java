package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.support.CpuTimeGuard;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Design section 9, phase P2 gate, Palo Alto half: the I3, I4, I7 and I5 passes and the reorder proposal over a fully
 * resolvable 10,000-rule Palo Alto Panorama policy cut into six sections (Shared pre, two device groups pre, the child
 * group's post, the parent group's post, Shared post), with a profile group and a log setting that differ between rules, a
 * few anchors (user and targeted rules) and planted structures (an I3 trio, an I4/I7 pair, an I5 pair) in every section.
 * Check Point has the same guards in {@code Policy*ScaleTest}; no Palo Alto policy of this size had been timed.
 *
 * <p>Timing is thread CPU time ({@link CpuTimeGuard}) with growth-ratio guards against a 2,500-rule policy of the same
 * shape and generous absolute blow-up bounds; no wall-clock assertion. The planted structures give exact lower bounds, and
 * a deliberately tiny work budget must give NOT_PROVEN, never a verdict the full run does not give (decision record Q8).
 * Automated validation only; nothing here is real-environment evidence.
 */
class PolicyPanScaleTest {
    static final String ZA = "ZONE-ALPHA-01", ZC = "ZONE-CHARLIE-03", PROFILE = "profile-setting/group";
    /** Section layout of the Panorama chain: source, phase, share of the rules (sums to 100). */
    static final String[][] LAYOUT = {{"Shared", "pre-rulebase", "15"}, {"DG-ALPHA-01", "pre-rulebase", "20"}, {"DG-BRAVO-01", "pre-rulebase", "20"},
        {"DG-BRAVO-01", "post-rulebase", "20"}, {"DG-ALPHA-01", "post-rulebase", "15"}, {"Shared", "post-rulebase", "10"}};

    /** The large Palo Alto policy of {@link SyntheticPolicies}, re-cut into sections with effect signatures, anchors and planted structures. */
    static PolicySnapshot panPolicy(int size, long seed) {
        var base = SyntheticPolicies.large("PAN", size, seed);
        var rules = base.sections().get(0).rules();
        var objects = new HashMap<>(base.objects());
        String id = base.metadata().id();
        List<Section> sections = new ArrayList<>();
        int start = 0;
        for (int s = 0; s < LAYOUT.length; s++) {
            int end = s == LAYOUT.length - 1 ? size : start + size * Integer.parseInt(LAYOUT[s][2]) / 100, length = end - start;
            Map<Integer, Rule> planted = new HashMap<>();
            plant(planted, objects, s, length);
            List<Rule> own = new ArrayList<>(length);
            for (int i = 0; i < length; i++) {
                var r = planted.getOrDefault(i, rules.get(start + i));
                int global = start + i;
                var extras = new HashMap<>(r.extras());
                if (!planted.containsKey(i)) {
                    boolean inPlantedSpan = i >= length / 10 && i <= length / 10 + 40; // a moved-over anchor would block the planted promote
                    extras.put(PROFILE, List.of(global % 11 == 0 ? "PROFILE-BRAVO-02" : "PROFILE-ALPHA-01"));
                    if (global % 13 == 0) extras.put("log-setting", List.of("LOG-FWD-ALPHA-01"));
                    if (global % 501 == 0 && !inPlantedSpan) extras.put("source-user", List.of("OBJ-USER-01"));
                    if (global % 701 == 0 && !inPlantedSpan) extras.put("target-selectors", List.of("SERIAL-ALPHA-01"));
                }
                own.add(new Rule(r.id(), r.uuid(), i + 1, r.name(), r.enabled(), r.source(), r.destination(), r.service(), r.application(),
                    r.action(), "start=no, end=yes", r.comment(), extras));
            }
            String phase = LAYOUT[s][1];
            sections.add(new Section(ref(id, LAYOUT[s][0], phase), phase.startsWith("pre") ? "Pre rules" : "Post rules", LAYOUT[s][0], null, own));
            start = end;
        }
        return new PolicySnapshot(base.metadata(), sections, objects);
    }
    static Rule planted(String id, String source, String destination, Map<String, List<String>> extras, Rule slot) {
        var merged = new HashMap<>(slot.extras());
        merged.put("from", List.of(ZA)); merged.put("to", List.of(ZC)); merged.putAll(extras);
        merged.put(PROFILE, List.of("PROFILE-ALPHA-01"));
        return new Rule(id, "uuid-" + id, slot.number(), "OBJ-RULE-" + id, true, new Cell(List.of(source), false), new Cell(List.of(destination), false),
            new Cell(List.of("svc0"), false), new Cell(List.of("any"), false), "allow", "start=no, end=yes", "", merged);
    }
    /** Section {@code s}: an I3 trio, an I4/I7 pair and an I5 pair on addresses (198.18.0.0/15) no random rule uses. */
    private static void plant(Map<Integer, Rule> out, Map<String, PolicyObject> objects, int s, int length) {
        int third = 32 * s;
        objects.put("pl-lo-" + s, SyntheticPolicies.object("pl-lo-" + s, "address", "ip-netmask: 198.18." + third + ".0/25"));
        objects.put("pl-hi-" + s, SyntheticPolicies.object("pl-hi-" + s, "address", "ip-netmask: 198.18." + third + ".128/25"));
        objects.put("pl-all-" + s, SyntheticPolicies.object("pl-all-" + s, "address", "ip-netmask: 198.18." + third + ".0/24"));
        objects.put("pl-d-" + s, SyntheticPolicies.object("pl-d-" + s, "address", "ip-netmask: 198.19." + third + ".1/32"));
        objects.put("pl-nh-" + s, SyntheticPolicies.object("pl-nh-" + s, "address", "ip-netmask: 198.18." + (third + 1) + ".1/32"));
        objects.put("pl-nn-" + s, SyntheticPolicies.object("pl-nn-" + s, "address", "ip-netmask: 198.18." + (third + 1) + ".0/30"));
        objects.put("pl-d2-" + s, SyntheticPolicies.object("pl-d2-" + s, "address", "ip-netmask: 198.19." + (third + 1) + ".1/32"));
        objects.put("pl-ma-" + s, SyntheticPolicies.object("pl-ma-" + s, "address", "ip-netmask: 198.18." + (third + 2) + ".1/32"));
        objects.put("pl-mb-" + s, SyntheticPolicies.object("pl-mb-" + s, "address", "ip-netmask: 198.18." + (third + 2) + ".2/32"));
        objects.put("pl-d3-" + s, SyntheticPolicies.object("pl-d3-" + s, "address", "ip-netmask: 198.19." + (third + 2) + ".1/32"));
        var slot = new Rule("slot", "uuid-slot", 1, "OBJ-RULE-slot", true, new Cell(List.of("any"), false), new Cell(List.of("any"), false),
            new Cell(List.of("svc0"), false), new Cell(List.of("any"), false), "allow", "start=no, end=yes", "", Map.of());
        int i3 = length * 3 / 4, narrow = length / 10, broad = narrow + 40, merge = length / 2;
        out.put(i3, planted("pl" + s + "-lo", "pl-lo-" + s, "pl-d-" + s, Map.of(), slot));
        out.put(i3 + 3, planted("pl" + s + "-hi", "pl-hi-" + s, "pl-d-" + s, Map.of(), slot));
        out.put(i3 + 6, planted("pl" + s + "-all", "pl-all-" + s, "pl-d-" + s, Map.of(), slot));
        out.put(narrow, planted("pl" + s + "-narrow", "pl-nh-" + s, "pl-d2-" + s, Map.of(), slot));
        out.put(broad, planted("pl" + s + "-broad", "pl-nn-" + s, "pl-d2-" + s, Map.of(), slot));
        out.put(merge, planted("pl" + s + "-ma", "pl-ma-" + s, "pl-d3-" + s, Map.of(), slot));
        out.put(merge + 1, planted("pl" + s + "-mb", "pl-mb-" + s, "pl-d3-" + s, Map.of(), slot));
    }

    /** Every pass at full budget over one policy. */
    record Passes(PolicyHygiene.Result hygiene, PolicyUnionCover.Result union, PolicyPartialShadow.Result partial, PolicyReorder.Result reorder, PolicyMerge.Result merge) {
        static Passes of(PolicySnapshot s) {
            var hygiene = PolicyHygiene.analyze(s, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
            var union = PolicyUnionCover.analyze(s, hygiene);
            var partial = PolicyPartialShadow.analyze(s, hygiene, union);
            return new Passes(hygiene, union, partial, PolicyReorder.analyze(s, partial), PolicyMerge.analyze(s));
        }
    }

    @Test void tenThousandPaloAltoRulesRunEveryP2PassWithinBoundsAndPlantedStructuresAreFound() {
        var snapshot = panPolicy(10_000, 7);
        var small = panPolicy(2_500, 7);
        assertEquals(10_000, snapshot.sections().stream().mapToInt(s -> s.rules().size()).sum());
        assertEquals(LAYOUT.length, snapshot.sections().size());
        var h = PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
        var hs = PolicyHygiene.analyze(small, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
        var uc = PolicyUnionCover.analyze(snapshot, h);
        var ucs = PolicyUnionCover.analyze(small, hs);
        var ps = PolicyPartialShadow.analyze(snapshot, h, uc);
        var pss = PolicyPartialShadow.analyze(small, hs, ucs);
        for (int warm = 0; warm < 2; warm++) {
            PolicyUnionCover.analyze(snapshot, h); PolicyUnionCover.analyze(small, hs);
            PolicyPartialShadow.analyze(snapshot, h, uc); PolicyPartialShadow.analyze(small, hs, ucs);
            PolicyReorder.analyze(snapshot, ps); PolicyReorder.analyze(small, pss);
            PolicyMerge.analyze(snapshot); PolicyMerge.analyze(small);
        }
        long u = CpuTimeGuard.minNanos(3, () -> PolicyUnionCover.analyze(snapshot, h)), us = CpuTimeGuard.minNanos(3, () -> PolicyUnionCover.analyze(small, hs));
        long p = CpuTimeGuard.minNanos(3, () -> PolicyPartialShadow.analyze(snapshot, h, uc)), pss1 = CpuTimeGuard.minNanos(3, () -> PolicyPartialShadow.analyze(small, hs, ucs));
        long r = CpuTimeGuard.minNanos(3, () -> PolicyReorder.analyze(snapshot, ps)), rs = CpuTimeGuard.minNanos(3, () -> PolicyReorder.analyze(small, pss));
        long m = CpuTimeGuard.minNanos(3, () -> PolicyMerge.analyze(snapshot)), ms = CpuTimeGuard.minNanos(3, () -> PolicyMerge.analyze(small));
        var union = PolicyUnionCover.analyze(snapshot, h); var reorder = PolicyReorder.analyze(snapshot, ps); var merge = PolicyMerge.analyze(snapshot);
        System.out.println("SCALE PAN 10000 rules in " + snapshot.sections().size() + " sections (" + (CpuTimeGuard.cpuTimed() ? "thread CPU" : "wall clock") + "): I3 " + CpuTimeGuard.millis(u)
            + " ms (2500: " + CpuTimeGuard.millis(us) + "), I4 " + CpuTimeGuard.millis(p) + " ms (" + CpuTimeGuard.millis(pss1) + "), I7 " + CpuTimeGuard.millis(r) + " ms ("
            + CpuTimeGuard.millis(rs) + "), I5 " + CpuTimeGuard.millis(m) + " ms (" + CpuTimeGuard.millis(ms) + "); I3 evaluated " + union.evaluated() + " covered " + union.covered()
            + " notProven " + union.notProven() + " notEvaluable " + union.notEvaluable() + "; I4 evaluated " + ps.evaluated() + " partial " + ps.partial() + " differentAction "
            + ps.differentAction() + " notProven " + ps.notProven() + "; I7 evaluated " + reorder.evaluated() + " safe " + reorder.safe() + " inspection " + reorder.safeInspectionChanges()
            + " unsafe " + reorder.unsafeDifferentEffect() + " anchor " + reorder.anchorBlocked() + " crossesSection " + reorder.crossesSection() + " notProven " + reorder.notProven()
            + "; I5 evaluated " + merge.evaluated() + " candidates " + merge.candidates() + " notProven " + merge.notProven());

        // Exact lower bounds from the planted structures, and no budget stop at the production budget.
        for (int s = 0; s < LAYOUT.length; s++) {
            var cover = union.rules().get("pl" + s + "-all");
            assertNotNull(cover, "I3 trio of section " + s);
            assertEquals(PolicyUnionCover.COVERED, cover.status());
            assertEquals(List.of("pl" + s + "-lo", "pl" + s + "-hi"), cover.covering().stream().map(Rule::id).toList());
            var partial = ps.rules().get("pl" + s + "-broad");
            assertNotNull(partial, "I4 pair of section " + s);
            assertEquals(PolicyPartialShadow.PARTIAL, partial.status());
            assertTrue(partial.sameAction());
            assertEquals(List.of("pl" + s + "-narrow"), partial.overlapping().stream().map(Rule::id).toList());
            var move = reorder.moves().get("pl" + s + "-broad");
            assertNotNull(move, "I7 move of section " + s);
            assertEquals(PolicyReorder.SAFE, move.result());
            assertEquals(PolicyReorder.EQUIVALENT, move.equivalence());
            var pair = merge.pairs().get("pl" + s + "-ma");
            assertNotNull(pair, "I5 pair of section " + s);
            assertEquals(PolicyMerge.MERGE_CANDIDATE, pair.result());
            assertEquals(PolicyMerge.SOURCE, PolicyMerge.CELLS.get(pair.differingDim()));
        }
        assertEquals(0, union.notProven(), "no subject of this policy exhausts the I3 budget");
        assertEquals(0, ps.notProven(), "no subject of this policy exhausts the I4 budget");
        assertEquals(0, reorder.notProven(), "no move of this policy exhausts the I7 budget");
        assertEquals(0, merge.notProven(), "no pair of this policy exhausts the I5 budget");
        assertFalse(merge.notEvaluable().containsKey(PolicyUnionCover.ORDER_UNPROVEN), "the chain order is proven: " + merge.notEvaluable());
        assertFalse(union.notEvaluable().containsKey(PolicyUnionCover.ORDER_UNPROVEN), "the chain order is proven: " + union.notEvaluable());
        assertEquals(Set.of(PolicyUnionCover.NOT_RESOLVED), union.notEvaluable().keySet(), "only the planted user and targeted anchors are unreadable");
        assertTrue(reorder.anchorBlocked() >= 1, "an anchor between a candidate and its blocker blocks the promote: " + reorder.anchorBlocked());
        assertTrue(union.evaluated() > 8_000, "I3 subjects evaluated: " + union.evaluated());
        PolicyMergeTest.assertPartsSumToEvaluated(merge);
        assertEquals(reorder.evaluated(), reorder.safe() + reorder.safeInspectionChanges() + reorder.unsafeDifferentEffect() + reorder.anchorBlocked() + reorder.crossesSection() + reorder.notProven());

        // Absolute blow-up bounds and growth-ratio guards (4x the rules); thresholds sit well above what was measured.
        for (long nanos : new long[]{u, p, r, m}) assertTrue(CpuTimeGuard.millis(nanos) < 60_000, "took " + CpuTimeGuard.millis(nanos) + " ms CPU");
        // Measured on a laptop JVM (thread CPU, 4x the rules): I3 9.6x, I4 9x (the span scan over the earlier rules is
        // quadratic in the number of overlapping zone buckets, 16x at worst), I7 3.4x, I5 3.6x. The limits give about 2.5x
        // headroom over the measurement and still stop a super-quadratic regression.
        assertTrue(u < 25 * Math.max(1_000_000L, us), "I3: 4x rules must not cost 25x: " + us + " ns vs " + u + " ns");
        assertTrue(p < 25 * Math.max(1_000_000L, pss1), "I4: 4x rules must not cost 25x: " + pss1 + " ns vs " + p + " ns");
        assertTrue(r < 12 * Math.max(1_000_000L, rs), "I7: 4x rules must not cost 12x: " + rs + " ns vs " + r + " ns");
        assertTrue(m < 12 * Math.max(1_000_000L, ms), "I5: 4x rules must not cost 12x: " + ms + " ns vs " + m + " ns");
    }

    /**
     * An exhausted work budget gives NOT_PROVEN with the budget reason, never a verdict the full run does not give: every
     * COVERED / PARTIAL / offered move / merge candidate of a limited run equals the full run's (decision record Q8).
     */
    @Test void aTinyBudgetOnTenThousandPaloAltoRulesGivesNotProvenNeverAWrongProven() {
        var snapshot = panPolicy(10_000, 7);
        var full = Passes.of(snapshot);
        assertTrue(full.union().covered() >= LAYOUT.length && full.partial().partial() >= LAYOUT.length);
        int[][] budgets = {{0, 0}, {1, 1}, {50, 5}, {2_000, 50}, {200_000, 400}, {5_000_000, 5_000}};
        boolean unionStop = false, partialStop = false, reorderStop = false, mergeStop = false;
        for (int[] b : budgets) {
            String at = "work " + b[0] + " rule " + b[1];
            var union = PolicyUnionCover.analyze(snapshot, full.hygiene(), b[0], b[1]);
            for (var e : union.rules().entrySet()) {
                if (PolicyUnionCover.NOT_PROVEN.equals(e.getValue().status())) {
                    unionStop = true;
                    assertEquals(PolicyUnionCover.BUDGET, e.getValue().reason(), at);
                    assertTrue(e.getValue().covering().isEmpty(), at);
                } else {
                    var expected = full.union().rules().get(e.getKey());
                    assertNotNull(expected, "false I3 " + e.getKey() + " at " + at);
                    assertEquals(PolicyUnionCover.COVERED, expected.status(), at);
                    assertEquals(expected.covering().stream().map(Rule::id).toList(), e.getValue().covering().stream().map(Rule::id).toList(), at);
                }
            }
            assertTrue(union.covered() <= full.union().covered(), at);
            var partial = PolicyPartialShadow.analyze(snapshot, full.hygiene(), full.union(), b[0], b[1]);
            for (var e : partial.rules().entrySet()) {
                if (PolicyPartialShadow.NOT_PROVEN.equals(e.getValue().status())) {
                    partialStop = true;
                    assertEquals(PolicyPartialShadow.BUDGET, e.getValue().reason(), at);
                    assertFalse(e.getValue().sameAction(), "a stopped I4 subject is never offered: " + at);
                } else assertEquals(full.partial().rules().get(e.getKey()), e.getValue(), "wrong I4 " + e.getKey() + " at " + at);
            }
            var reorder = PolicyReorder.analyze(snapshot, full.partial(), b[0], b[1]);
            for (var e : reorder.moves().entrySet()) {
                if (PolicyReorder.NOT_PROVEN.equals(e.getValue().result())) {
                    reorderStop = true;
                    assertEquals(PolicyReorder.BUDGET, e.getValue().reason(), at);
                    assertEquals(PolicyReorder.NOT_PROVEN, e.getValue().equivalence(), at);
                } else if (PolicyReorder.OFFERED.contains(e.getValue().result())) {
                    assertEquals(full.reorder().moves().get(e.getKey()).result(), e.getValue().result(), "wrong I7 " + e.getKey() + " at " + at);
                    assertEquals(full.reorder().moves().get(e.getKey()).equivalence(), e.getValue().equivalence(), at);
                }
            }
            assertEquals(reorder.evaluated(), reorder.safe() + reorder.safeInspectionChanges() + reorder.unsafeDifferentEffect() + reorder.anchorBlocked() + reorder.crossesSection() + reorder.notProven(), at);
            var merge = PolicyMerge.analyze(snapshot, b[0], b[1]);
            PolicyMergeTest.assertPartsSumToEvaluated(merge);
            for (var e : merge.pairs().entrySet()) {
                if (PolicyMerge.NOT_PROVEN.equals(e.getValue().result())) {
                    mergeStop = true;
                    assertEquals(PolicyMerge.BUDGET, e.getValue().reason(), at);
                } else if (PolicyMerge.OFFERED.contains(e.getValue().result())) {
                    var expected = full.merge().pairs().get(e.getKey());
                    assertNotNull(expected, "false I5 " + e.getKey() + " at " + at);
                    assertEquals(PolicyMerge.MERGE_CANDIDATE, expected.result(), at);
                    assertEquals(expected.differingDim(), e.getValue().differingDim(), at);
                }
            }
            assertTrue(merge.candidates() <= full.merge().candidates(), at);
        }
        assertTrue(unionStop && partialStop && reorderStop && mergeStop, "the tiny budgets must stop every pass: " + unionStop + partialStop + reorderStop + mergeStop);
    }

    /** The proposal at its production budget accepts the planted promotes; a tiny budget stops it as NOT_PROVEN with no unproven step accepted. */
    @Test void theProposalOnTenThousandPaloAltoRulesAcceptsPlantedMovesAndStopsOnATinyBudget() {
        var snapshot = panPolicy(10_000, 7);
        long started = CpuTimeGuard.nanos();
        var full = PolicyProposal.allOfferedMoves(snapshot);
        long nanos = CpuTimeGuard.nanos() - started;
        System.out.println("SCALE proposal PAN 10000 rules: " + CpuTimeGuard.millis(nanos) + " ms " + (CpuTimeGuard.cpuTimed() ? "thread CPU" : "wall clock") + ", " + full.steps().size()
            + " steps, " + full.accepted() + " accepted, refused " + full.refused() + ", verdict " + full.packageVerdict() + ", label " + full.label());
        assertNull(full.emptyReason());
        assertFalse(full.budgetStopped());
        assertTrue(full.accepted() >= LAYOUT.length, "planted promotes accepted: " + full.accepted());
        for (int s = 0; s < LAYOUT.length; s++) {
            String id = "pl" + s + "-broad";
            var step = full.steps().stream().filter(x -> x.subject().equals(id)).findFirst().orElseThrow();
            assertTrue(step.accepted(), id);
            assertEquals(PolicyReorder.SAFE, step.result());
            assertEquals("pl" + s + "-narrow", step.above());
        }
        assertEquals(10_000, full.snapshot().sections().stream().mapToInt(x -> x.rules().size()).sum());
        assertEquals(snapshot.sections().size(), full.snapshot().sections().size());
        for (int s = 0; s < snapshot.sections().size(); s++) {
            assertEquals(snapshot.sections().get(s).id(), full.snapshot().sections().get(s).id(), "a rule never leaves its section");
            assertEquals(new HashSet<>(snapshot.sections().get(s).rules().stream().map(Rule::id).toList()),
                new HashSet<>(full.snapshot().sections().get(s).rules().stream().map(Rule::id).toList()), "section " + s);
        }
        assertTrue(CpuTimeGuard.millis(nanos) < 600_000, "took " + CpuTimeGuard.millis(nanos) + " ms CPU");
        for (int[] b : new int[][]{{0, 0}, {50, 5}, {2_000, 50}}) {
            var tiny = PolicyProposal.allOfferedMoves(snapshot, b[0], b[1]);
            String at = "work " + b[0] + " rule " + b[1];
            assertTrue(tiny.accepted() <= full.accepted(), at);
            if (tiny.emptyReason() != null) continue;
            if (tiny.budgetStopped()) {
                assertEquals(PolicyReorder.NOT_PROVEN, tiny.packageVerdict(), at);
                assertNull(tiny.label(), at);
                assertTrue(tiny.steps().stream().anyMatch(x -> !x.accepted() && PolicyReorder.NOT_PROVEN.equals(x.result())), at);
            }
            for (var step : tiny.steps()) {
                if (!step.accepted()) continue;
                assertEquals(full.steps().stream().filter(x -> x.subject().equals(step.subject())).findFirst().orElseThrow(), step, "wrong accepted move at " + at);
            }
        }
    }
}
