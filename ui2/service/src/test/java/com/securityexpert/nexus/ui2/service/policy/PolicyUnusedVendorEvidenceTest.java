package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.objects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.rule;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.snapshot;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.FirewallHits;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * PO 2026-12-23 (decision record 2026-12-23): an unused rule is judged by the management server's own last-hit date, not by the
 * days Overwatch has observed it; a rule with no hit needs a vendor date that proves its age, else the observation gate. Check
 * Point and Palo Alto, windows of 90 and 180 days, the exact boundary day. Synthetic fixtures; nothing reads a clock or a store.
 */
class PolicyUnusedVendorEvidenceTest {
    /** The collection time of both fixture snapshots and of every counter. */
    private static final Instant AT = PolicyHygieneTest.NOW;

    private static String before(int days) { return AT.minus(Duration.ofDays(days)).toString(); }

    /** Watched for one day only: a package Overwatch has just started to collect. */
    private static PolicyObservationFacts.Result watched(int days) {
        return new PolicyObservationFacts.Result(true, true, before(days), Map.of("r1", before(days)));
    }

    private static PolicySnapshot checkPoint(Long hits, String lastHit, String lastModified) {
        Rule r = cp("r1", 1, "Accept", "host", "any");
        if (lastModified != null) r = edit(r, cell("host"), Map.of("last-modified", List.of(lastModified)));
        return cpSnapshot(cpSection("s1", null, r.withHitCounts(new HitCounts(hits, null, lastHit, "mds", AT.toString(), null, List.of()))));
    }

    private static FirewallHits firewall(String device, Long hits, String lastHit, String createdAt) {
        return new FirewallHits(device, "vsys1", hits, null, lastHit, createdAt, null, AT.toString());
    }

    private static PolicySnapshot paloAlto(Long hits, String lastHit, FirewallHits... firewalls) {
        return snapshot(List.of(rule("r1", "host", "port", "allow", true)
            .withHitCounts(new HitCounts(hits, null, lastHit, "device", AT.toString(), null, List.of(firewalls)))), objects());
    }

    private static PolicyInsights.Report report(PolicySnapshot snapshot, int days, PolicyObservationFacts.Result observation) {
        var hygiene = PolicyHygiene.analyze(snapshot, days, AT, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), days, union, partial, PolicyMerge.analyze(snapshot),
            PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, null, Map.of(),
            PolicyInsightsObservedNarrowerFacts.Result.NONE, observation);
    }

    private static List<PolicyInsights.Insight> unused(PolicyInsights.Report report) {
        return report.insights().stream().filter(i -> i.type().equals("I10")).toList();
    }

    private static PolicyInsights.Insight offered(PolicyInsights.Report report, String basis) {
        assertEquals(1, unused(report).size(), "the rule is offered");
        var insight = unused(report).get(0);
        assertEquals(basis, insight.counter().get("unusedBasis"));
        assertTrue(PolicyInsights.EVIDENCE.containsAll(insight.evidence().subList(1, insight.evidence().size())),
            "every added sentence passes the masked projection");
        assertEquals(1, report.unusedObservation().offered());
        assertEquals(0, report.unusedObservation().underObservation() + report.unusedObservation().unproven());
        return insight;
    }

    private static void held(PolicyInsights.Report report) {
        assertTrue(unused(report).isEmpty());
        assertEquals(1, report.unusedObservation().underObservation());
        assertEquals(0, report.unusedObservation().offered());
    }

    // ---- a vendor last hit ------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(ints = {90, 180})
    void aVendorLastHitAtLeastTheWindowOldIsOfferedWhateverOverwatchObserved(int window) {
        for (var snapshot : List.of(checkPoint(4L, before(window), null),
                paloAlto(4L, before(window), firewall("d1", 4L, before(window), before(1))))) {
            var insight = offered(report(snapshot, window, watched(1)), PolicyInsights.BASIS_LAST_HIT);
            assertEquals(before(window), insight.counter().get("lastHit"), "the evidence shown is the vendor's last-hit date");
            assertNull(insight.counter().get("observedDays"), "no observation days travel with a vendor-proven rule");
            assertTrue(insight.evidence().contains(PolicyInsights.UNUSED_BY_LAST_HIT));
            assertTrue(insight.evidence().stream().noneMatch(e -> e.startsWith("No hit recorded")));
        }
        // One second younger than the window: the rule is used, not held.
        String young = AT.minus(Duration.ofDays(window)).plusSeconds(1).toString();
        for (var snapshot : List.of(checkPoint(4L, young, before(900)), paloAlto(4L, young, firewall("d1", 4L, young, before(900))))) {
            var report = report(snapshot, window, watched(900));
            assertTrue(unused(report).isEmpty());
            assertEquals(0, report.unusedObservation().offered() + report.unusedObservation().underObservation());
        }
    }

    @Test void anUnreadableHistoryStoreDoesNotHoldAVendorProvenRule() {
        var report = report(checkPoint(4L, before(400), null), 180, PolicyObservationFacts.Result.unreadable());
        offered(report, PolicyInsights.BASIS_LAST_HIT);
        assertEquals(1, report.unusedObservation().offeredByLastHit());
    }

    // ---- no hit recorded: the vendor date ---------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(ints = {90, 180})
    void aCheckPointRuleWithNoHitIsOfferedWhenItsLastChangeIsAtLeastTheWindowOld(int window) {
        var insight = offered(report(checkPoint(0L, null, before(window)), window, watched(1)), PolicyInsights.BASIS_RULE_MODIFIED);
        assertEquals(before(window), insight.counter().get("modifiedAt"));
        assertTrue(insight.evidence().contains(PolicyInsights.NO_HIT_NOT_PROVEN_CP), "names the reset and the retention period");
        held(report(checkPoint(0L, null, AT.minus(Duration.ofDays(window)).plusSeconds(1).toString()), window, watched(1)));
    }

    @ParameterizedTest
    @ValueSource(ints = {90, 180})
    void aPaloAltoRuleWithNoHitIsOfferedWhenTheNewestCreationOverTheFirewallsIsAtLeastTheWindowOld(int window) {
        var proven = paloAlto(0L, null, firewall("d1", 0L, null, before(window + 300)), firewall("d2", 0L, null, before(window)));
        var insight = offered(report(proven, window, watched(1)), PolicyInsights.BASIS_RULE_CREATED);
        assertEquals(before(window), insight.counter().get("createdAt"), "the newest creation time over the firewalls");
        assertTrue(insight.evidence().contains(PolicyInsights.NO_HIT_NOT_PROVEN));
        String young = AT.minus(Duration.ofDays(window)).plusSeconds(1).toString();
        held(report(paloAlto(0L, null, firewall("d1", 0L, null, before(window + 300)), firewall("d2", 0L, null, young)), window, watched(1)));
    }

    // ---- no hit recorded and no vendor date: the observation gate ----------------------------------------------------------

    @Test void withoutAVendorDateTheObservationGateStaysForBothVendors() {
        var snapshots = List.of(
            checkPoint(0L, null, null),
            checkPoint(0L, null, "2025-01-01T00:00"),
            checkPoint(0L, null, "not a date"),
            paloAlto(0L, null, firewall("d1", 0L, null, before(900)), firewall("d2", 0L, null, null)),
            paloAlto(0L, null));
        for (var snapshot : snapshots) {
            held(report(snapshot, 180, watched(179)));
            var insight = offered(report(snapshot, 180, watched(180)), PolicyInsights.BASIS_OBSERVED);
            assertEquals(180, insight.counter().get("observedDays"));
            assertNull(insight.counter().get("createdAt"));
            assertNull(insight.counter().get("modifiedAt"));
            var unreadable = report(snapshot, 180, PolicyObservationFacts.Result.unreadable());
            assertTrue(unused(unreadable).isEmpty());
            assertEquals(1, unreadable.unusedObservation().unproven());
        }
    }

    // ---- several targets --------------------------------------------------------------------------------------------------

    @Test void onSeveralTargetsTheNewestHitDecidesAndAMissingCounterIsNeverUnused() {
        String old = before(200), recent = before(2);
        // The aggregate's last hit is the newest over the targets (PolicyHitCounts.aggregate).
        var usedSomewhere = paloAlto(9L, recent, firewall("d1", 4L, old, before(900)), firewall("d2", 5L, recent, before(900)));
        assertTrue(unused(report(usedSomewhere, 180, watched(900))).isEmpty());
        var oldEverywhere = paloAlto(4L, old, firewall("d1", 4L, old, before(900)), firewall("d2", 0L, null, before(900)));
        offered(report(oldEverywhere, 180, watched(1)), PolicyInsights.BASIS_LAST_HIT);
        // A target with hits but no date leaves the aggregate date empty: UNKNOWN, not unused.
        var undated = paloAlto(9L, null, firewall("d1", 4L, old, before(900)), firewall("d2", 5L, null, before(900)));
        var report = report(undated, 180, watched(900));
        assertTrue(unused(report).isEmpty());
        // A target that did not answer: counted as hits missing, never unused and never offered.
        var missing = paloAlto(null, null, firewall("d1", 0L, null, before(900)), firewall("d2", null, null, before(900)));
        var partial = report(missing, 180, watched(900));
        assertTrue(unused(partial).isEmpty());
        assertEquals(1, partial.counts().hitsMissing());
        assertEquals(0, partial.unusedObservation().offered());
    }

    // ---- counts, masking, size --------------------------------------------------------------------------------------------

    @Test void theSummarySaysWhatProvesEachOfferedRule() {
        var rules = List.of(
            cp("r1", 1, "Accept", "host", "any").withHitCounts(new HitCounts(3L, null, before(200), "mds", AT.toString(), null, List.of())),
            edit(cp("r2", 2, "Accept", "net", "any"), cell("net"), Map.of("last-modified", List.of(before(200))))
                .withHitCounts(new HitCounts(0L, null, null, "mds", AT.toString(), "zero", List.of())),
            cp("r3", 3, "Accept", "port", "any").withHitCounts(new HitCounts(0L, null, null, "mds", AT.toString(), "zero", List.of())),
            cp("r4", 4, "Drop", "host", "any").withHitCounts(new HitCounts(0L, null, null, "mds", AT.toString(), "zero", List.of())));
        var observation = new PolicyObservationFacts.Result(true, true, before(400), Map.of("r3", before(400), "r4", before(10)));
        var summary = report(cpSnapshot(cpSection("s1", null, rules.toArray(Rule[]::new))), 180, observation).unusedObservation();
        assertEquals(3, summary.offered());
        assertEquals(1, summary.offeredByLastHit());
        assertEquals(1, summary.offeredByVendorDate());
        assertEquals(1, summary.offeredByObservation());
        assertEquals(1, summary.underObservation());
    }

    @Test void theMaskedProjectionKeepsTheBasisWordAndTheVendorDates() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        for (String basis : PolicyInsights.UNUSED_BASES) assertEquals(basis, PolicyPrivacy.mask(basis, "unusedBasis", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("LEAKED_TEXT", "unusedBasis", names, ips));
        assertEquals(before(1), PolicyPrivacy.mask(before(1), "createdAt", names, ips));
        assertEquals(before(1), PolicyPrivacy.mask(before(1), "modifiedAt", names, ips));
        assertEquals(PolicyInsights.BASIS_RULE_MODIFIED, PolicyCleanupRunPrivacy.mask(PolicyInsights.BASIS_RULE_MODIFIED, "unusedBasis", names));
        assertEquals(before(1), PolicyCleanupRunPrivacy.mask(before(1), "modifiedAt", names));
    }

    /** A package of 10,000 rules: the gate is one pass per rule, so the whole analysis stays within the bound of a slow test host. */
    @Test @ScaledTimeout(120)
    void tenThousandRulesAreJudgedInOnePass() {
        List<Rule> rules = new ArrayList<>(10_000);
        for (int i = 0; i < 10_000; i++) {
            Rule r = edit(cp("r" + i, i + 1, "Accept", "host", "any"), cell("host"), Map.of("last-modified", List.of(before(400))));
            rules.add(r.withHitCounts(new HitCounts(i % 2 == 0 ? 3L : 0L, null, i % 2 == 0 ? before(200) : null, "mds", AT.toString(), null, List.of())));
        }
        var summary = report(cpSnapshot(cpSection("s1", null, rules.toArray(Rule[]::new))), 180, watched(1)).unusedObservation();
        assertEquals(10_000, summary.offered());
        assertEquals(5_000, summary.offeredByLastHit());
        assertEquals(5_000, summary.offeredByVendorDate());
    }
}
