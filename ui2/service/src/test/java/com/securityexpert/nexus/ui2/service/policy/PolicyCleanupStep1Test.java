package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights cleanup workflows, delivery step 1 (design 2026-12-18, sections 4.2 and 9, PO answers Q19, Q20, Q23, Q26): the
 * Unused observation gate, the read-only timed-rule inventory with its closing-bound kind and shared-schedule reference count, and
 * the "shadowed but hit" flag. Synthetic fixtures only; nothing reads a clock or a store.
 */
class PolicyCleanupStep1Test {
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    // ---- Q19: the observation gate -------------------------------------------------------------------------------------

    private static PolicySnapshot unusedSnapshot() {
        Rule unused = withHits(cp("r-unused", 1, "Accept", "host", "any"), 0L, null);
        return cpSnapshot(cpSection("s1", null, unused));
    }
    private static Rule withHits(Rule rule, Long hits, String lastHit) {
        return rule.withHitCounts(new HitCounts(hits, null, lastHit, "mds", NOW.toString(), hits != null && hits == 0 ? "zero" : null, List.of()));
    }
    private static String daysBefore(PolicySnapshot snapshot, int days) {
        return Instant.parse(snapshot.metadata().collectedAt()).minus(Duration.ofDays(days)).toString();
    }
    private static PolicyInsights.Report report(PolicySnapshot snapshot, PolicyObservationFacts.Result observation) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot),
            PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, null, Map.of(),
            PolicyInsightsObservedNarrowerFacts.Result.NONE, observation);
    }
    private static List<PolicyInsights.Insight> of(PolicyInsights.Report report, String type) {
        return report.insights().stream().filter(i -> i.type().equals(type)).toList();
    }
    private static PolicyObservationFacts.Result observed(PolicySnapshot snapshot, int packageDays, int ruleDays) {
        return new PolicyObservationFacts.Result(true, true, daysBefore(snapshot, packageDays), Map.of("r-unused", daysBefore(snapshot, ruleDays)));
    }

    @Test void aRuleObservedForTheWholeWindowIsOfferedWithItsObservedDays() {
        var snapshot = unusedSnapshot();
        var report = report(snapshot, observed(snapshot, 120, 120));
        var i10 = of(report, "I10");
        assertEquals(1, i10.size());
        assertEquals(120, i10.get(0).counter().get("observedDays"));
        assertEquals(90, i10.get(0).counter().get("requiredObservedDays"));
        assertEquals(1, report.unusedObservation().offered());
        assertEquals(0, report.unusedObservation().underObservation());
        assertEquals(120, report.unusedObservation().packageObservedDays());
    }

    @Test void aRuleObservedForFewerThanNinetyDaysIsHeldBackAndCounted() {
        var snapshot = unusedSnapshot();
        var report = report(snapshot, observed(snapshot, 400, 30));
        assertTrue(of(report, "I10").isEmpty(), "a newly created rule is not offered");
        assertEquals(1, report.unusedObservation().underObservation());
        assertEquals(0, report.unusedObservation().offered());
        var row = report.notEvaluable().stream().filter(n -> n.insightType().equals("I10")).findFirst().orElseThrow();
        assertEquals(PolicyInsights.UNUSED_UNDER_OBSERVATION, row.evidence());
        assertEquals(1, row.rules());
        assertTrue(PolicyInsights.EVIDENCE.contains(row.evidence()), "the masked projection passes the held-back reason unchanged");
    }

    @Test void aNewlyCollectedPackageHoldsEveryRuleBack() {
        var snapshot = unusedSnapshot();
        var report = report(snapshot, observed(snapshot, 89, 89));
        assertTrue(of(report, "I10").isEmpty());
        assertEquals(1, report.unusedObservation().underObservation());
        assertEquals(89, report.unusedObservation().packageObservedDays());
    }

    @Test void theWindowIsTheLargerOfNinetyDaysAndTheThreshold() {
        var snapshot = unusedSnapshot();
        var hygiene = PolicyHygiene.analyze(snapshot, 180, PolicyHygieneTest.NOW, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        var report = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 180, union, partial, PolicyMerge.analyze(snapshot),
            PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, null, Map.of(),
            PolicyInsightsObservedNarrowerFacts.Result.NONE, observed(snapshot, 120, 120));
        assertTrue(of(report, "I10").isEmpty(), "120 observed days is short of a 180 day window");
        assertEquals(180, report.unusedObservation().requiredDays());
    }

    @Test void anObservationThatCannotBeProvenIsNeverOffered() {
        var snapshot = unusedSnapshot();
        var unknownStart = new PolicyObservationFacts.Result(true, true, daysBefore(snapshot, 400), Map.of("r-unused", ""));
        var report = report(snapshot, unknownStart);
        assertTrue(of(report, "I10").isEmpty());
        assertEquals(1, report.unusedObservation().unproven());
        var unreadable = report(snapshot, PolicyObservationFacts.Result.unreadable());
        assertTrue(of(unreadable, "I10").isEmpty());
        assertEquals(1, unreadable.unusedObservation().unproven());
        assertFalse(unreadable.unusedObservation().readable());
        assertNull(unreadable.unusedObservation().packageObservedDays());
    }

    @Test void withNoHistoryStoreWiredTheGateIsNotApplied() {
        var report = report(unusedSnapshot(), PolicyObservationFacts.Result.NOT_WIRED);
        assertEquals(1, of(report, "I10").size());
        assertNull(report.unusedObservation());
    }

    // ---- Q23 / design 9: the read-only timed inventory ------------------------------------------------------------------

    private static PolicyObject time(String id, PolicySchedule schedule) {
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED", schedule);
    }
    private static String ends(Duration fromNow) { return NOW.plus(fromNow).toString().replace("Z", "").substring(0, 16); }

    private static PolicyInsights.Report timedReport() {
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        objects.put("t-a", time("t-a", new PolicySchedule("one-time", "2026-01-01T00:00", ends(Duration.ofDays(-3)), List.of(), "UTC", true)));
        objects.put("t-d", time("t-d", new PolicySchedule("one-time", "2026-01-01T00:00", ends(Duration.ofDays(60)), List.of(), "UTC", true)));
        var hours = List.of(new PolicySchedule.Window(List.of(1, 2, 3, 4, 5), List.of(), "08:00", "18:00"));
        objects.put("t-h", time("t-h", new PolicySchedule("recurring", "2026-01-01T00:00", ends(Duration.ofDays(90)), hours, "UTC", true)));
        objects.put("t-o", time("t-o", new PolicySchedule("recurring", null, null, hours, "UTC", true)));
        Rule a = edit(cp("r-a", 1, "Accept", "host", "any"), cell("host"), Map.of("time", List.of("t-a")));
        Rule d1 = edit(cp("r-d1", 2, "Drop", "host", "any"), cell("host"), Map.of("time", List.of("t-d")));
        Rule d2 = edit(cp("r-d2", 3, "Drop", "net", "any"), cell("net"), Map.of("time", List.of("t-d")));
        Rule h = edit(cp("r-h", 4, "Accept", "net", "any"), cell("net"), Map.of("time", List.of("t-h")));
        Rule o = edit(cp("r-o", 5, "Accept", "port", "any"), cell("port"), Map.of("time", List.of("t-o")));
        var base = cpSnapshot(new Section("sec-time", "SEC-ALPHA-01", "CP access layer", null, List.of(a, d1, d2, h, o)));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), objects);
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000, snapshot.objects(), ZoneUniverse.UNKNOWN, Duration.ofDays(14));
        return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90);
    }
    private static Map<String, PolicyInsights.Insight> inventoryByRule(PolicyInsights.Report report) {
        Map<String, PolicyInsights.Insight> out = new HashMap<>();
        for (var i : report.timedInventory()) out.put(i.rules().get(0).ruleId(), i);
        return out;
    }

    @Test void boundedAndOpenEndedTimedRulesAreListedReadOnlyOutsideTheI9Totals() {
        var report = timedReport();
        var inventory = inventoryByRule(report);
        assertEquals(List.of("r-d1", "r-d2", "r-h", "r-o"), inventory.keySet().stream().sorted().toList());
        assertEquals(PolicyInsights.BOUNDED, inventory.get("r-d1").counter().get("scheduleSubKind"));
        assertEquals(PolicyInsights.BOUND_ONE_TIME, inventory.get("r-d1").counter().get("scheduleBound"));
        assertEquals(PolicyInsights.BOUNDED, inventory.get("r-h").counter().get("scheduleSubKind"));
        assertEquals(PolicyInsights.BOUND_HOURS, inventory.get("r-h").counter().get("scheduleBound"));
        assertEquals(PolicyInsights.OPEN_ENDED, inventory.get("r-o").counter().get("scheduleSubKind"));
        assertEquals(PolicyInsights.BOUND_OPEN, inventory.get("r-o").counter().get("scheduleBound"));
        assertNull(inventory.get("r-o").counter().get("scheduleEnd"), "no end date is never invented");
        assertNotNull(inventory.get("r-d1").counter().get("scheduleEnd"));
        // The I9 findings and their totals are exactly what they were: only the ended rule.
        assertEquals(List.of("r-a"), of(report, "I9").stream().map(i -> i.rules().get(0).ruleId()).toList());
        assertEquals(1, report.byType().get("I9"));
        assertEquals(Map.of(PolicyInsights.EXPIRED, 1, PolicyInsights.EXPIRING_14D, 0, PolicyInsights.SCHEDULE_UNKNOWN, 0), report.byScheduleSubKind());
        assertTrue(inventory.values().stream().allMatch(i -> PolicyInsights.EVIDENCE.containsAll(i.evidence())));
    }

    @Test void aSharedScheduleSaysHowManyRulesOfThePackageUseIt() {
        var report = timedReport();
        var inventory = inventoryByRule(report);
        assertEquals(2, inventory.get("r-d1").counter().get("usedByRules"));
        assertEquals(2, inventory.get("r-d2").counter().get("usedByRules"));
        assertEquals(1, inventory.get("r-o").counter().get("usedByRules"));
        assertEquals(PolicyInsights.USED_BY_PACKAGE, inventory.get("r-d1").counter().get("usedByScope"));
        var ended = of(report, "I9").get(0);
        assertEquals(1, ended.counter().get("usedByRules"));
        assertEquals(PolicyInsights.BOUND_ONE_TIME, ended.counter().get("scheduleBound"));
    }

    @Test void theMaskedProjectionKeepsTheNewClosedWordsAndRefusesTheRest() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        assertEquals(PolicyInsights.BOUNDED, PolicyPrivacy.mask(PolicyInsights.BOUNDED, "scheduleSubKind", names, ips));
        assertEquals(PolicyInsights.OPEN_ENDED, PolicyPrivacy.mask(PolicyInsights.OPEN_ENDED, "scheduleSubKind", names, ips));
        assertEquals(PolicyInsights.SCHEDULE_UNKNOWN, PolicyPrivacy.mask("LEAKED_TEXT", "scheduleSubKind", names, ips));
        assertEquals(PolicyInsights.BOUND_HOURS, PolicyPrivacy.mask(PolicyInsights.BOUND_HOURS, "scheduleBound", names, ips));
        assertEquals(PolicyInsights.BOUND_UNKNOWN, PolicyPrivacy.mask("LEAKED_TEXT", "scheduleBound", names, ips));
        assertEquals(PolicyInsights.USED_BY_PACKAGE, PolicyPrivacy.mask(PolicyInsights.USED_BY_PACKAGE, "usedByScope", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("LEAKED_TEXT", "usedByScope", names, ips));
        assertNull(PolicyPrivacy.mask("not a date", "packageObservationStart", names, ips));
    }

    // ---- Q20: shadowed but hit ------------------------------------------------------------------------------------------

    @Test void aShadowedRuleWhoseCounterShowsHitsIsFlaggedAndOneWithoutACounterIsUnknown() {
        Rule cover = cp("r1", 1, "Accept", "any", "any");
        Rule hit = withHits(cp("r2", 2, "Accept", "host", "any"), 7L, "2026-11-01T00:00:00Z");
        Rule quiet = withHits(cp("r3", 3, "Accept", "net", "any"), 0L, null);
        Rule none = cp("r4", 4, "Accept", "group", "any");
        var snapshot = cpSnapshot(cpSection("s1", null, cover, hit, quiet, none));
        var report = PolicyInsights.analyze(snapshot, PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, 250000), null, Map.of(), 90);
        Map<String, Object> flags = new HashMap<>();
        for (var i : of(report, "I1")) flags.put(i.rules().get(0).ruleId(), i.counter().get("shadowedButHit"));
        assertEquals(Boolean.TRUE, flags.get("r2"));
        assertEquals(Boolean.FALSE, flags.get("r3"));
        assertTrue(flags.containsKey("r4"));
        assertNull(flags.get("r4"), "no counter returned is UNKNOWN, never 'no hit'");
    }
}
