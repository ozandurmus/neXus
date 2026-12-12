package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyInsightsTest.of;
import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberFacts.Ledger;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMemberWiringTest.Fake;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights I11 from the usage ledger (amendment section 12, row "I10 / I11 (existing)"; D1 = 90 covered days): an object seen in none
 * of the rules of the package that use it. Synthetic Check Point package, synthetic ledger rows and documentation addresses only. The
 * evaluation day is the explicit {@link #TODAY}; no clock is read.
 */
class PolicyInsightsLedgerObjectTest {
    static final LocalDate TODAY = PolicyInsightsUnusedMemberWiringTest.TODAY;
    static final String OBJ = "0001";
    static final PolicyInsightsUnusedMemberFacts.RuleKeys KEYS = (s, sec, r) -> Optional.of("K-" + r.id());

    static Rule rule(String id, int number, String source, Boolean enabled) {
        return new Rule(id, "uuid-" + id, number, "RULE-ALPHA-" + id, enabled, cell(source), cell("any"), cell("any"), cell("any"), "Accept", "Log", "",
            Map.of("time", List.of("any"), "install-on", List.of("any"), "layer-name", List.of("LAYER-ALPHA")));
    }
    static Rule withExtra(Rule r, String field, String value) {
        var extras = new HashMap<>(r.extras()); extras.put(field, List.of(value));
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), r.source(), r.destination(), r.service(), r.application(), r.action(), r.log(), r.comment(), extras);
    }
    static Rule withCells(Rule r, Cell source, Cell destination, Cell application) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), source, destination, r.service(), application, r.action(), r.log(), r.comment(), r.extras());
    }
    static PolicySnapshot snapshot(String policyId, Rule... rules) {
        var base = PolicyHygieneTest.sections("CP", PolicyHygieneTest.cpSection("sec-" + policyId, null, rules));
        var m = base.metadata();
        var objects = new HashMap<>(base.objects());
        objects.put(OBJ, PolicyHygieneTest.object(OBJ, "address", "ipv4-address: 192.0.2.8"));
        return new PolicySnapshot(new Metadata(policyId, m.sourceId(), m.sourceName(), "CP", m.containerId(), m.containerName(), m.name(), m.collectedAt(), m.artefactRef(), m.targets()),
            base.sections(), objects);
    }
    static PolicyDomainIndex index(List<PolicySnapshot> snapshots, CpObjectInventory.Item... more) {
        var items = new ArrayList<CpObjectInventory.Item>();
        items.add(PolicyDomainIndexTest.item(OBJ, "OBJ-HOST-01", "host", List.of(), "ipv4-address: 192.0.2.8"));
        items.addAll(List.of(more));
        return new PolicyDomainIndex(List.of(PolicyDomainIndexTest.inventory("hosts", "RESOLVED", items.toArray(CpObjectInventory.Item[]::new))), snapshots);
    }
    /** The member row of {@link #OBJ} in one dimension of one rule, not seen for {@code covered} covered days (the rule is covered for just those days). */
    static void notSeen(Fake ledger, String ruleId, int covered, Dimension... dimensions) {
        String key = "K-" + ruleId;
        ledger.usage.add(PolicyInsightsUnusedMemberWiringTest.rule(key, 40));
        for (Dimension dimension : dimensions)
            ledger.usage.add(PolicyInsightsUnusedMemberWiringTest.member(key, dimension, OBJ, TODAY.minusDays(covered + 1), PolicyInsightsUnusedMemberWiringTest.SINCE));
        ledger.coverage.addAll(PolicyInsightsUnusedMemberWiringTest.days(key, CoverageWord.COVERED, covered, TODAY.minusDays(1)));
    }
    static PolicyInsights.Report report(PolicySnapshot snapshot, PolicyDomainIndex index, Ledger ledger) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        var members = PolicyInsightsUnusedMemberFacts.build(snapshot, ledger, KEYS, TODAY);
        return PolicyInsights.analyze(snapshot, hygiene, index, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot), PolicyReorder.analyze(snapshot, partial), members);
    }
    static List<PolicyInsights.Insight> ledgerRows(PolicyInsights.Report report) {
        return of(report, "I11").stream().filter(i -> i.counter() != null && "ledger".equals(i.counter().get("source"))).toList();
    }
    static PolicySnapshot twoRules() { return snapshot("p1", rule("r1", 1, OBJ, true), rule("r2", 2, OBJ, true)); }
    static Fake twoRulesNotSeen(int first, int second) {
        var ledger = new Fake();
        notSeen(ledger, "r1", first, Dimension.SOURCE);
        notSeen(ledger, "r2", second, Dimension.SOURCE);
        return ledger;
    }

    @Test void anObjectSeenInNoRuleThatUsesItForNinetyCoveredDaysIsOneSupportedI11() {
        var snapshot = twoRules();
        var report = report(snapshot, index(List.of(snapshot)), twoRulesNotSeen(95, 120));
        var rows = ledgerRows(report);
        assertEquals(1, rows.size());
        var row = rows.get(0);
        assertEquals("SUPPORTED", row.grade());
        assertEquals(List.of(OBJ), row.objectIds());
        assertEquals(2, row.counter().get("rules"));
        assertEquals(95, row.counter().get("minNotSeenCoveredDays"));
        assertEquals(PolicyInsightsUnusedMemberWiringTest.at(TODAY.minusDays(121)).toString(), row.counter().get("rangeStart"), "the widest window of the member findings");
        assertEquals(PolicyInsightsUnusedMemberWiringTest.at(TODAY.minusDays(1)).toString(), row.counter().get("rangeEnd"));
        assertEquals(List.of(PolicyInsightsUnusedMember.EVIDENCE), row.evidence());
        assertEquals("Not seen in the covered period. This is not proof that the object is unused.", row.evidence().get(0));
        assertTrue(row.caveats().isEmpty(), "a SUPPORTED insight claims no install state");
        assertEquals("package", row.scope());
        assertTrue(row.rules().isEmpty(), "an object finding names no subject rule: it counts rules in its counter");
        assertTrue(row.counter().get("usageReasons") instanceof List<?> reasons && reasons.contains(PolicyDomainIndex.CP_OUTSIDE), "VPN and topology references are not collected: say so");
        assertEquals(2, of(report, "I13").size(), "the I13 rows stay");
        assertTrue(PolicyInsights.EVIDENCE.contains(row.evidence().get(0)));
    }

    @Test void theIdNeverCollidesWithTheUnreferencedObjectI11() {
        var snapshot = twoRules();
        var lonely = PolicyDomainIndexTest.item("0002", "OBJ-HOST-02", "host", List.of(), "ipv4-address: 192.0.2.99");
        var report = report(snapshot, index(List.of(snapshot), lonely), twoRulesNotSeen(100, 100));
        var i11 = of(report, "I11");
        assertEquals(i11.size(), i11.stream().map(PolicyInsights.Insight::id).distinct().count());
        assertTrue(i11.stream().anyMatch(i -> i.objectIds().equals(List.of("0002")) && i.grade().equals("INDICATED")), "the unreferenced object keeps its INDICATED row");
        assertEquals(List.of(OBJ), ledgerRows(report).get(0).objectIds());
        assertEquals(PolicySnapshot.ref("insight", "p1", "I11", "ledger", OBJ), ledgerRows(report).get(0).id());
    }

    @Test void exactlyNinetyCoveredDaysQualifiesAndEightyNineDoesNot() {
        var snapshot = twoRules();
        assertEquals(1, ledgerRows(report(snapshot, index(List.of(snapshot)), twoRulesNotSeen(90, 90))).size());
        var report = report(snapshot, index(List.of(snapshot)), twoRulesNotSeen(90, 89));
        assertTrue(ledgerRows(report).isEmpty(), "one rule under D1: the object is Under observation there");
        assertEquals(1, of(report, "I13").size(), "the I13 row of the other rule stays");
    }

    @Test void oneRuleWithEightyCoveredDaysGivesNoLedgerI11ButTheOtherRulesI13Stays() {
        var snapshot = twoRules();
        var report = report(snapshot, index(List.of(snapshot)), twoRulesNotSeen(120, 80));
        assertTrue(ledgerRows(report).isEmpty());
        assertEquals(1, of(report, "I13").size());
    }

    @Test void anObjectThatAGroupHoldsGivesNoLedgerI11() {
        var snapshot = twoRules();
        var group = PolicyDomainIndexTest.item("0009", "OBJ-GROUP-01", "group", List.of(OBJ));
        assertTrue(ledgerRows(report(snapshot, index(List.of(snapshot), group), twoRulesNotSeen(100, 100))).isEmpty());
    }

    @Test void aRuleOfAnotherPackageOrARuleTheLedgerDidNotJudgeGivesNoLedgerI11() {
        var snapshot = twoRules();
        var other = snapshot("p2", rule("x1", 1, OBJ, true));
        var elsewhere = index(List.of(snapshot, other));
        assertEquals(3, elsewhere.objects.stream().filter(o -> OBJ.equals(o.get("uid"))).findFirst().orElseThrow().get("ruleCount"), "the domain counts three rules");
        assertTrue(ledgerRows(report(snapshot, elsewhere, twoRulesNotSeen(100, 100))).isEmpty(), "a rule of another package uses it");
        var third = snapshot("p1", rule("r1", 1, OBJ, true), rule("r2", 2, OBJ, true), rule("r3", 3, OBJ, true));
        assertTrue(ledgerRows(report(third, index(List.of(third)), twoRulesNotSeen(100, 100))).isEmpty(), "a rule the ledger did not judge uses it");
        // The same index counted against a ledger that judged all three gives the row.
        var all = twoRulesNotSeen(100, 100);
        notSeen(all, "r3", 100, Dimension.SOURCE);
        assertEquals(3, ledgerRows(report(third, index(List.of(third)), all)).get(0).counter().get("rules"));
    }

    @Test void aDisabledRuleOrACellTheLedgerDoesNotJudgeGivesNoLedgerI11() {
        var disabled = snapshot("p1", rule("r1", 1, OBJ, true), rule("r2", 2, OBJ, false));
        assertTrue(ledgerRows(report(disabled, index(List.of(disabled)), twoRulesNotSeen(100, 100))).isEmpty(), "a disabled rule that names it may be enabled again");
        var inInstallOn = snapshot("p1", rule("r1", 1, OBJ, true), withExtra(rule("r2", 2, OBJ, true), "install-on", OBJ));
        assertTrue(ledgerRows(report(inInstallOn, index(List.of(inInstallOn)), twoRulesNotSeen(100, 100))).isEmpty(), "named outside source, destination and service");
        var inApplication = snapshot("p1", rule("r1", 1, OBJ, true), withCells(rule("r2", 2, OBJ, true), cell(OBJ), cell("any"), cell(OBJ)));
        assertTrue(ledgerRows(report(inApplication, index(List.of(inApplication)), twoRulesNotSeen(100, 100))).isEmpty(), "the application cell is not judged by the ledger");
    }

    @Test void aMemberThatIsNotLoggedOrUnknownInOneRuleGivesNoLedgerI11() {
        var snapshot = twoRules();
        for (var word : List.of(CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN)) {
            var ledger = twoRulesNotSeen(100, 100);
            ledger.coverage.add(new CoverageRow("K-r2", TODAY, word, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
            var report = report(snapshot, index(List.of(snapshot)), ledger);
            assertTrue(ledgerRows(report).isEmpty(), word.name());
            assertEquals(1, of(report, "I13").size(), word.name());
        }
        var unknown = twoRulesNotSeen(100, 100);
        unknown.usage.set(3, PolicyInsightsUnusedMemberWiringTest.member("K-r2", Dimension.SOURCE, OBJ, TODAY.minusDays(101), null));
        assertTrue(ledgerRows(report(snapshot, index(List.of(snapshot)), unknown)).isEmpty(), "no member clock is UNKNOWN, never NOT_SEEN");
    }

    @Test void anObjectInTwoCellsOfOneRuleNeedsAFindingInBothCells() {
        var both = snapshot("p1", withCells(rule("r1", 1, OBJ, true), cell(OBJ), cell(OBJ), cell("any")));
        var ledger = new Fake();
        notSeen(ledger, "r1", 100, Dimension.SOURCE, Dimension.DESTINATION);
        var rows = ledgerRows(report(both, index(List.of(both)), ledger));
        assertEquals(1, rows.size());
        assertEquals(1, rows.get(0).counter().get("rules"), "one rule uses it, in two cells");
        var oneCell = new Fake();
        notSeen(oneCell, "r1", 100, Dimension.SOURCE);
        assertTrue(ledgerRows(report(both, index(List.of(both)), oneCell)).isEmpty(), "seen, or not judged, in the destination cell");
    }

    @Test void anUnreadableLedgerGivesNoLedgerI11AndKeepsTheI13NotEvaluableRow() {
        var snapshot = twoRules();
        var failing = new Ledger() {
            @Override public List<UsageRow> usage(String scope) { throw new IllegalStateException("down"); }
            @Override public List<CoverageRow> coverage(String scope, String ruleKey) { throw new IllegalStateException("down"); }
        };
        var report = report(snapshot, index(List.of(snapshot)), failing);
        assertTrue(ledgerRows(report).isEmpty());
        assertTrue(report.notEvaluable().stream().anyMatch(n -> n.insightType().equals("I13") && n.evidence().equals(PolicyInsightsUnusedMemberFacts.LEDGER_UNREADABLE)));
        assertTrue(report.notEvaluable().stream().noneMatch(n -> n.insightType().equals("I11")), "Check Point: nothing new is announced");
    }

    @Test void aPackageWithCollectionFailuresGivesNoLedgerI11() {
        var base = twoRules();
        var failed = new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of(new PolicySnapshot.CollectionFailure("sec-p1", "timeout")));
        assertFalse(failed.ruleComplete());
        assertTrue(ledgerRows(report(failed, index(List.of(failed)), twoRulesNotSeen(100, 100))).isEmpty(), "rules that were not collected may use it");
    }

    @Test void withoutAnIndexOrAnyLedgerFindingThereIsNoRow() {
        var snapshot = twoRules();
        assertTrue(ledgerRows(report(snapshot, null, twoRulesNotSeen(100, 100))).isEmpty());
        assertTrue(ledgerRows(report(snapshot, index(List.of(snapshot)), new Fake())).isEmpty());
    }

    @Test void paloAltoGetsTheNamedNotEvaluableReasonAndNoLedgerI11() {
        var snapshot = PolicyInsightsUnusedMemberWiringTest.SNAPSHOT;
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        var members = PolicyInsightsUnusedMemberFacts.build(snapshot, PolicyInsightsUnusedMemberWiringTest.ledgerWith(120), PolicyInsightsUnusedMemberFacts.SNAPSHOT_KEYS, TODAY);
        assertFalse(members.items().isEmpty());
        var report = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot), PolicyReorder.analyze(snapshot, partial), members);
        assertTrue(ledgerRows(report).isEmpty());
        var named = report.notEvaluable().stream().filter(n -> n.evidence().equals(PolicyInsights.I11_LEDGER_PAN)).toList();
        assertEquals(1, named.size());
        assertEquals("I11", named.get(0).insightType());
        assertEquals("SUPPORTED", named.get(0).raiseGrade());
        assertNull(named.get(0).rules(), "the whole package");
        assertTrue(PolicyInsights.EVIDENCE.contains(PolicyInsights.I11_LEDGER_PAN));
        // No ledger finding, nothing to announce.
        var quiet = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot), PolicyReorder.analyze(snapshot, partial),
            PolicyInsightsUnusedMemberFacts.Result.NONE);
        assertTrue(quiet.notEvaluable().stream().noneMatch(n -> n.evidence().equals(PolicyInsights.I11_LEDGER_PAN)));
    }

    @Test void theAiViewProjectionKeepsTheLedgerSourceWordAndTheCounts() {
        var snapshot = twoRules();
        var row = ledgerRows(report(snapshot, index(List.of(snapshot)), twoRulesNotSeen(95, 120))).get(0);
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) PolicyPrivacy.mask(Map.of("counter", row.counter()), "", names, ips);
        @SuppressWarnings("unchecked")
        var counter = (Map<String, Object>) masked.get("counter");
        assertEquals("ledger", counter.get("source"));
        assertEquals(2, counter.get("rules"));
        assertEquals(95, counter.get("minNotSeenCoveredDays"));
        assertEquals(row.counter().get("rangeStart"), counter.get("rangeStart"));
        assertEquals(row.counter().get("usageReasons"), counter.get("usageReasons"));
    }
}
