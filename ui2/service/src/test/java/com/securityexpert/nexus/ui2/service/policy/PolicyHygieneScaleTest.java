package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.support.CpuTimeGuard;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Micro-benchmark pinned as a test: a fully resolvable 10,000-rule policy (one placement key for Check Point, four zone
 * pairs for Palo Alto, nearly no rule covered, so every rule is compared with every earlier rule of its key) finishes
 * shadowing without any "analysis budget" rule.
 *
 * Measured on a laptop JVM, 2026-11-03 (SyntheticPolicies.large, seed 7):
 * <pre>
 *                      former scan, 250k budget        former scan, unlimited     indexed, per-rule budget
 *   CP  10,000 rules   9,599 rules "analysis budget"   11.9 s                     0.46 s, none
 *   PAN 10,000 rules   9,442 rules "analysis budget"    4.4 s                     0.19 s, none
 *   CP  20,000 rules   -                               -                          1.6 s, last 21 rules hit TOTAL_WORK
 *   PAN 20,000 rules   -                               -                          0.6 s, none
 * </pre>
 * The bound below is generous for shared CI runners; it fails on a return to quadratic set and stream work per pair.
 *
 * Growth guard: it counts work units, not time. {@link PolicyHygiene} spends one {@link PolicyNormalization.Budget} unit per
 * object resolution, range step or candidate comparison, and the unit count of a fixed snapshot is the same on every run
 * and every host (2026-12-13: the former guard compared two CPU-time minima, which still moved with a loaded HOST-A that
 * runs several JVMs at once and failed two unrelated ship pretests; a count cannot). Each test compares the units spent
 * on 2,500 and on 10,000 rules. The candidate comparisons are themselves close to quadratic in the rule count (every
 * rule against the earlier rules of its key), so this is not a linearity check: a 4x input costs about 16x in the
 * model, and 12-16 measured on HOST-A (2026-12-13: Checkpoint and Palo Alto 14-16, Palo Alto many zone keys 12-14); the
 * limit of 24 is 1.5x the largest. It fails when growth turns clearly worse than that. A constant-factor regression
 * (the former scan, 25x slower per pair) is caught by the budget assertions and the absolute bounds.
 *
 * Time is kept as an observation and as a pathological blow-up bound: the analysed section is timed with this thread's
 * CPU time (analyze runs on the calling thread), the minimum of several samples after a warm-up, printed with the time
 * ratio on every run, and only the generous absolute bound asserts on it.
 */
class PolicyHygieneScaleTest {
    static final int SAMPLES = 9; // min-of-N CPU time, printed as an observation next to the work-unit ratio
    static final double MAX_WORK_RATIO_FOR_4X_RULES = 24.0; // work units, deterministic; see the class comment
    @Test void tenThousandRulePoliciesFinishWithinSecondsAndWithoutBudget() {
        for (String vendor : List.of("CP", "PAN")) {
            var snapshot = SyntheticPolicies.large(vendor, 10_000, 7);
            var small = SyntheticPolicies.large(vendor, 2_500, 7);
            PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
            PolicyHygiene.analyze(small, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
            var last = new AtomicReference<PolicyHygiene.Result>();
            long nanos = CpuTimeGuard.minNanos(SAMPLES, () -> last.set(PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK)));
            long smallNanos = CpuTimeGuard.minNanos(SAMPLES, () -> PolicyHygiene.analyze(small, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK));
            var result = last.get();
            long millis = CpuTimeGuard.millis(nanos);
            long bigUnits = workUnits(snapshot), smallUnits = workUnits(small);
            System.out.println("SCALE " + vendor + " 10000 rules: " + millis + " ms " + (CpuTimeGuard.cpuTimed() ? "thread CPU" : "wall clock")
                + ", 2500 rules " + CpuTimeGuard.millis(smallNanos) + " ms, time ratio " + String.format("%.2f", ratio(nanos, smallNanos))
                + ", work units " + smallUnits + " -> " + bigUnits + ", work ratio " + String.format("%.2f", ratio(bigUnits, smallUnits)));
            assertFalse(result.budgetReached(), vendor);
            assertEquals(10_000, result.rules().size());
            assertTrue(result.rules().values().stream().noneMatch(a -> "analysis budget".equals(a.shadowReason())), vendor);
            assertTrue(millis < 30_000, vendor + " took " + millis + " ms"); // blow-up guard, thread CPU time
            assertWorkRatio(vendor, bigUnits, smallUnits);
        }
    }
    /**
     * Palo Alto zone supersets with many distinct zone keys: the same 10,000 rules over one to three of 30 zones per side
     * (one rule in ten any), so most rules have hundreds of earlier keys and many superset buckets to search.
     * Measured on a laptop JVM, 2026-11-03 (seed 7/13): exact-key index 0.29 s (9,978 rules unproven, 22 not shadowed);
     * with zone supersets, where a prior whose zones provably do not hold the rule's is no candidate, 0.7 s (1,937
     * unproven, 8,063 not shadowed), no "analysis budget". The bound is the same as above.
     */
    @Test void tenThousandPanRulesOverManyZoneKeysFinishWithoutBudget() {
        var snapshot = manyZoneKeys(10_000); var small = manyZoneKeys(2_500);
        for (int i = 0; i < 2; i++) { // warm both sizes so the JIT state is the same for the small and the big run
            PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
            PolicyHygiene.analyze(small, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
        }
        var last = new AtomicReference<PolicyHygiene.Result>();
        long nanos = Long.MAX_VALUE, smallNanos = Long.MAX_VALUE;
        for (int i = 0; i < SAMPLES; i++) { // interleaved: a load or GC burst hits both sizes alike; min of each
            nanos = Math.min(nanos, CpuTimeGuard.minNanos(1, () -> last.set(PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK))));
            smallNanos = Math.min(smallNanos, CpuTimeGuard.minNanos(1, () -> PolicyHygiene.analyze(small, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK)));
        }
        var result = last.get();
        long millis = CpuTimeGuard.millis(nanos);
        long bigUnits = workUnits(snapshot), smallUnits = workUnits(small);
        Map<String, Long> verdicts = new TreeMap<>();
        for (var a : result.rules().values()) verdicts.merge(a.shadowStatus() + (a.shadowReason() == null ? "" : " / " + a.shadowReason()), 1L, Long::sum);
        System.out.println("SCALE PAN 10000 rules, many zone keys: " + millis + " ms " + (CpuTimeGuard.cpuTimed() ? "thread CPU" : "wall clock")
            + ", 2500 rules " + CpuTimeGuard.millis(smallNanos) + " ms, time ratio " + String.format("%.2f", ratio(nanos, smallNanos))
            + ", work units " + smallUnits + " -> " + bigUnits + ", work ratio " + String.format("%.2f", ratio(bigUnits, smallUnits)) + " " + verdicts);
        assertFalse(result.budgetReached());
        assertTrue(result.rules().values().stream().noneMatch(a -> "analysis budget".equals(a.shadowReason())));
        assertTrue(millis < 90_000, "took " + millis + " ms"); // pathological blow-up guard only, thread CPU time; the budget assertions above are the real check
        assertWorkRatio("PAN many zone keys", bigUnits, smallUnits);
    }
    private static PolicySnapshot manyZoneKeys(int size) {
        var base = SyntheticPolicies.large("PAN", size, 7); var random = new Random(13);
        List<PolicySnapshot.Rule> rules = new ArrayList<>();
        for (var rule : base.sections().get(0).rules())
            rules.add(SyntheticPolicies.withExtras(rule, rule.action(), Map.of("from", zones(random), "to", zones(random))));
        var section = base.sections().get(0);
        return new PolicySnapshot(base.metadata(), List.of(new PolicySnapshot.Section(section.id(), section.name(), section.source(), null, rules)), base.objects());
    }
    private static double ratio(long big, long small) { return (double) big / Math.max(1L, small); }
    /** Not TOTAL_WORK: far above every fixed limit and below Integer.MAX_VALUE, so the analysis' own pools are told apart by their remaining units. */
    static final int PROBE_LIMIT = 1_500_000_000;
    /**
     * Work units the analysis spends on the snapshot, summed over the pools of one run (shadowing, typed cover, placement
     * pass; the rule-side pool is private and is not counted), run with {@link #PROBE_LIMIT}. The proposal probe lists every
     * budget the run creates, also the ones of other work (Checkpoint layer and region checks use Integer.MAX_VALUE pools);
     * the count is a property of the snapshot and the code, not of the host.
     */
    private static long workUnits(PolicySnapshot snapshot) {
        var probe = new ArrayList<PolicyNormalization.Budget>();
        PolicyNormalization.Budget.PROBE.set(probe);
        try { PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PROBE_LIMIT); }
        finally { PolicyNormalization.Budget.PROBE.remove(); }
        long units = 0;
        for (var budget : probe) {
            long left = budget.left[0]; // pools made with another limit (a fixed window, Integer.MAX_VALUE) are not ours
            if (left <= PROBE_LIMIT && left > PROBE_LIMIT - 1_000_000_000L) units += PROBE_LIMIT - left;
        }
        assertTrue(units > 0, "the probe saw no work");
        return units;
    }
    /** Machine-independent growth guard on work units: 4x the rules costs about 16x for quadratic comparison work; see the class comment. */
    private static void assertWorkRatio(String what, long bigUnits, long smallUnits) {
        assertTrue(ratio(bigUnits, smallUnits) < MAX_WORK_RATIO_FOR_4X_RULES,
            what + ": 4x the rules must not cost " + MAX_WORK_RATIO_FOR_4X_RULES + "x work units: " + smallUnits + " vs " + bigUnits);
    }
    private static List<String> zones(Random random) {
        if (random.nextInt(10) == 0) return List.of("any");
        var out = new TreeSet<String>();
        for (int i = 0, n = 1 + random.nextInt(3); i < n; i++) out.add(String.format("ZONE-%02d", random.nextInt(30)));
        return List.copyOf(out);
    }
}
