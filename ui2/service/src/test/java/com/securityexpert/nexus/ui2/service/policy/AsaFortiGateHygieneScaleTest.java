package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.support.CpuTimeGuard;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * Scale pin for the Cisco ASA and FortiGate shadowing, the same shape as {@link PolicyHygieneScaleTest}: a fully
 * resolvable 10,000-rule table (one ASA access list bound inbound, one FortiGate VDOM policy table on one interface pair)
 * in which no rule is covered, so every rule is compared with every earlier rule, finishes without any "analysis budget"
 * rule. Frozen semantics: {@code PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md} A0-ASA-1
 * (one list, top-down), A0-FG-1 (table order), A0-FG-5 (absent action is deny).
 *
 * The configuration text is built with a StringBuilder and mapped once per table, outside the timed section; only
 * {@link PolicyHygiene#analyze} is timed, with this thread's CPU time (the minimum of three samples after a warm-up), as
 * in the Check Point / Palo Alto test. Besides the absolute blow-up guard each test checks the machine-independent growth
 * ratio of the same analysis at 2,500 and at 10,000 rules, with the same limit (35) as {@link PolicyHygieneScaleTest}.
 * The limit is not raised here: it is a 4x input against about 16x for the quadratic comparison work.
 *
 * Generator: rule {@code i} names source host 1 + i % 200 (192.0.2.x), destination host 1 + (i / 200) % 50
 * (198.51.100.x) and one of three ports, so every (source, destination) pair occurs once below 10,000 rules and no rule
 * covers another. The tiny-budget case adds covered rules (a repeated tuple, same and opposite action) and runs with a work
 * limit far below the table: verdicts may only degrade towards UNKNOWN.
 *
 * Measured figures are printed as {@code SCALE} lines. Automated validation only.
 */
class AsaFortiGateHygieneScaleTest {
    static final int SAMPLES = 3;
    static final double MAX_RATIO_FOR_4X_RULES = 35.0;
    static final int[] PORTS = {22, 80, 443};
    static final java.time.Instant NOW = PolicyHygieneTest.NOW;

    /** The (source, destination, port) tuple of rule {@code i}: unique for i below 10,000. */
    record Tuple(int source, int destination, int port) {}
    static Tuple tuple(int i) { return new Tuple(1 + i % 200, 1 + (i / 200) % 50, PORTS[i % 3]); }
    /**
     * The tuple and action of table position {@code i}. With {@code covered}, every 100th rule (position 99) repeats the tuple of the rule
     * 60 earlier with its action (REDUNDANT) and position 49 the tuple of the rule 30 earlier with the opposite action
     * (CONFLICT).
     */
    record Spec(Tuple tuple, boolean permit) {}
    static Spec spec(int i, boolean covered) {
        boolean permit = i % 5 != 0;
        if (covered && i % 100 == 99) return new Spec(tuple(i - 60), spec(i - 60, false).permit());
        if (covered && i % 100 == 49) return new Spec(tuple(i - 30), !spec(i - 30, false).permit());
        return new Spec(tuple(i), permit);
    }

    static PolicySnapshot asa(int size, boolean covered) {
        StringBuilder text = new StringBuilder(size * 90);
        for (int i = 0; i < size; i++) {
            var s = spec(i, covered); var t = s.tuple();
            text.append("access-list ACL-OUT extended ").append(s.permit() ? "permit" : "deny").append(" tcp host 192.0.2.").append(t.source())
                .append(" host 198.51.100.").append(t.destination()).append(" eq ").append(t.port()).append('\n');
        }
        text.append("access-group ACL-OUT in interface outside\n");
        return AsaPolicyEvaluationTest.asa(text.toString());
    }

    static PolicySnapshot fortiGate(int size, boolean covered) {
        StringBuilder objects = new StringBuilder("config firewall address\n");
        for (int s = 1; s <= 200; s++) objects.append("    edit \"S").append(s).append("\"\n        set subnet 192.0.2.").append(s).append(" 255.255.255.255\n    next\n");
        for (int d = 1; d <= 50; d++) objects.append("    edit \"D").append(d).append("\"\n        set subnet 198.51.100.").append(d).append(" 255.255.255.255\n    next\n");
        objects.append("end\nconfig firewall service custom\n");
        for (int port : PORTS) objects.append("    edit \"SVC-T").append(port).append("\"\n        set tcp-portrange ").append(port).append("\n    next\n");
        objects.append("end\n");
        StringBuilder policies = new StringBuilder(size * 190);
        for (int i = 0; i < size; i++) {
            var s = spec(i, covered); var t = s.tuple();
            policies.append("    edit ").append(i + 1).append("\n        set srcintf \"port1\"\n        set dstintf \"port2\"\n        set srcaddr \"S").append(t.source())
                .append("\"\n        set dstaddr \"D").append(t.destination()).append("\"\n        set service \"SVC-T").append(t.port())
                .append("\"\n        set schedule \"always\"\n");
            if (s.permit()) policies.append("        set action accept\n"); // an absent action is deny (A0-FG-5)
            policies.append("    next\n");
        }
        return FortiGatePolicyEvaluationTest.fgt(objects.toString(), policies.toString());
    }

    private static int analysed(PolicySnapshot snapshot) { return snapshot.sections().stream().mapToInt(s -> s.rules().size()).sum(); }
    private static PolicySnapshot.Section table(PolicySnapshot snapshot, int size) {
        var matching = snapshot.sections().stream().filter(s -> s.rules().size() == size).toList();
        assertEquals(1, matching.size(), "one table of " + size + " rules in " + snapshot.sections().stream().map(s -> s.rules().size()).toList());
        return matching.get(0);
    }
    private static double ratio(long big, long small) { return (double) big / Math.max(1L, small); }
    private static void assertRatio(String what, long bigNanos, long smallNanos) {
        assertTrue(ratio(bigNanos, smallNanos) < MAX_RATIO_FOR_4X_RULES,
            what + ": 4x the rules must not cost " + MAX_RATIO_FOR_4X_RULES + "x: " + CpuTimeGuard.millis(smallNanos) + " ms vs " + CpuTimeGuard.millis(bigNanos) + " ms");
    }

    private void scale(String vendor, PolicySnapshot snapshot, PolicySnapshot small) {
        var section = table(snapshot, 10_000); table(small, 2_500);
        assertTrue(snapshot.failures().isEmpty(), String.valueOf(snapshot.failures()));
        PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK);
        PolicyHygiene.analyze(small, 90, NOW, PolicyHygiene.TOTAL_WORK);
        var last = new AtomicReference<PolicyHygiene.Result>();
        long nanos = CpuTimeGuard.minNanos(SAMPLES, () -> last.set(PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK)));
        long smallNanos = CpuTimeGuard.minNanos(SAMPLES, () -> PolicyHygiene.analyze(small, 90, NOW, PolicyHygiene.TOTAL_WORK));
        var result = last.get();
        long millis = CpuTimeGuard.millis(nanos);
        Map<String, Long> verdicts = new TreeMap<>();
        for (var rule : section.rules()) {
            var a = result.rules().get(rule.id());
            verdicts.merge(a.shadowStatus() + (a.shadowReason() == null ? "" : " / " + a.shadowReason()), 1L, Long::sum);
        }
        System.out.println("SCALE " + vendor + " 10000 rules: " + millis + " ms " + (CpuTimeGuard.cpuTimed() ? "thread CPU" : "wall clock")
            + ", 2500 rules " + CpuTimeGuard.millis(smallNanos) + " ms, ratio " + String.format("%.2f", ratio(nanos, smallNanos)) + " " + verdicts);
        assertFalse(result.budgetReached(), vendor);
        assertEquals(analysed(snapshot), result.rules().size(), vendor + ": every rule of the snapshot has an assessment");
        for (var rule : section.rules()) assertNotNull(result.rules().get(rule.id()), vendor + " " + rule.id());
        assertTrue(result.rules().values().stream().noneMatch(a -> "analysis budget".equals(a.shadowReason())), vendor);
        // nearly no rule is covered, and the pattern really is "every rule against every earlier one": all NOT_SHADOWED
        assertEquals(10_000L, verdicts.getOrDefault("NOT_SHADOWED", 0L), vendor + " " + verdicts);
        assertTrue(millis < 30_000, vendor + " took " + millis + " ms"); // blow-up guard, thread CPU time
        assertRatio(vendor, nanos, smallNanos);
    }

    @Test void tenThousandAsaAcesFinishWithoutBudgetAndGrowAsTheComparisonWorkDoes() { scale("ASA", asa(10_000, false), asa(2_500, false)); }
    @Test void tenThousandFortiGatePoliciesFinishWithoutBudgetAndGrowAsTheComparisonWorkDoes() { scale("FGT", fortiGate(10_000, false), fortiGate(2_500, false)); }

    @Test void aWorkLimitFarBelowTheAsaTableOnlyDegradesTowardsUnknown() { tinyBudget("ASA", asa(2_500, true)); }
    @Test void aWorkLimitFarBelowTheFortiGateTableOnlyDegradesTowardsUnknown() { tinyBudget("FGT", fortiGate(2_500, true)); }

    private void tinyBudget(String vendor, PolicySnapshot snapshot) {
        var section = table(snapshot, 2_500);
        var full = PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK);
        assertFalse(full.budgetReached(), vendor);
        Map<String, Integer> fullKinds = new TreeMap<>(), tinyKinds = new TreeMap<>();
        for (var rule : section.rules()) fullKinds.merge(full.rules().get(rule.id()).shadowStatus(), 1, Integer::sum);
        // the table is not trivial: covered rules of both kinds are really found with the full budget
        assertEquals(25, fullKinds.getOrDefault("REDUNDANT", 0), vendor + " " + fullKinds);
        assertEquals(25, fullKinds.getOrDefault("CONFLICT", 0), vendor + " " + fullKinds);
        // The whole snapshot may spend 100,000 comparison units against about 3 million needed.
        var tiny = PolicyHygiene.analyze(snapshot, 90, NOW, 100_000);
        assertTrue(tiny.budgetReached(), vendor);
        int degraded = 0;
        for (var rule : section.rules()) {
            var before = full.rules().get(rule.id()); var after = tiny.rules().get(rule.id());
            String kind = after.shadowStatus() + (after.shadowReason() == null ? "" : " / " + after.shadowReason());
            tinyKinds.merge(kind, 1, Integer::sum);
            if (before.shadowStatus().equals(after.shadowStatus()) && Objects.equals(before.coveringRuleId(), after.coveringRuleId())) continue;
            // the only allowed change: UNKNOWN with a listed reason; never a cleaner (or different covered) verdict
            assertEquals("UNKNOWN", after.shadowStatus(), vendor + " " + rule.id() + " " + before.shadowStatus() + " -> " + kind);
            assertTrue(PolicyHygiene.REASONS.contains(after.shadowReason()), vendor + " " + after.shadowReason());
            assertNull(after.coveringRuleId(), vendor);
            degraded++;
        }
        assertTrue(tinyKinds.getOrDefault("UNKNOWN / analysis budget", 0) > 0 && degraded > 0, vendor + " " + tinyKinds);
        System.out.println("SCALE " + vendor + " 2500 rules, work limit 100000: full " + fullKinds + ", tiny " + tinyKinds + ", degraded " + degraded);
    }
}
