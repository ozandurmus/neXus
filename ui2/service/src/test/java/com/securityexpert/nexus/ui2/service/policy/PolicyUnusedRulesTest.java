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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.FirewallHits;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnusedRules.Candidacy;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnusedRules.Group;
import com.securityexpert.nexus.ui2.service.policy.RuleReferenceDates.Change;
import com.securityexpert.nexus.ui2.service.policy.RuleReferenceDates.History;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * PO 2026-12-25 (unused rules): the reference date of a rule (stamped rulebases, bulk creation, history entries), the unused
 * groups and the Insights "Unused" marks. Synthetic fixtures; nothing reads a clock or a store.
 */
class PolicyUnusedRulesTest {
    private static final Instant AT = PolicyHygieneTest.NOW;
    private static final Instant STAMP = AT.minus(Duration.ofDays(80));

    private static Instant ago(int days) { return AT.minus(Duration.ofDays(days)); }

    /** One Palo Alto rule on one firewall. */
    private static Rule pan(String id, Instant created, Instant modified, long hits, Instant lastHit) {
        String c = created == null ? null : created.toString(), m = modified == null ? null : modified.toString();
        String l = lastHit == null ? null : lastHit.toString();
        return rule(id, "host", "port", "allow", true).withHitCounts(new HitCounts(hits, null, l, "device", AT.toString(), null,
                List.of(new FirewallHits("d1", "vsys1", hits, null, l, c, m, AT.toString()))));
    }

    private static Map<String, RuleReferenceDates.Dates> dates(List<Rule> rules, Supplier<History> history) {
        return RuleReferenceDates.of(snapshot(rules, objects()), history);
    }

    private static History changed(String ruleId, Instant at) {
        return new History(true, Map.of("uuid:uuid-" + ruleId, new Change(at, false)));
    }

    /** Ten rules created on different days and all carrying one modification minute. */
    private static List<Rule> stamped() {
        List<Rule> rules = new ArrayList<>();
        for (int i = 0; i < 10; i++) rules.add(pan("s" + i, ago(500 + i), STAMP, 0L, null));
        return rules;
    }

    @Test void aModificationMinuteSharedByTheRulebaseIsNoChange() {
        var dates = dates(stamped(), () -> History.NONE);
        for (int i = 0; i < 10; i++) {
            var d = dates.get("s" + i);
            assertNull(d.changed());
            assertEquals(ago(500 + i), d.at());
            assertEquals(RuleReferenceDates.ADDED, d.kind());
            assertNull(d.mark(AT));
            assertFalse(d.historyUnreadable());
        }
        // The history then counts, and an unreadable history is said, never read as "no change".
        var seen = dates(stamped(), () -> changed("s3", ago(20))).get("s3");
        assertEquals(ago(20), seen.at());
        assertEquals("CHANGED_30", seen.mark(AT));
        assertTrue(dates(stamped(), () -> History.UNREADABLE).get("s3").historyUnreadable());
    }

    @Test void aRealChangeAfterTheStampCountsAndAFewRulesSharingAMinuteAreNoStamp() {
        List<Rule> rules = stamped();
        rules.set(9, pan("s9", ago(500), ago(10), 0L, null));
        var dates = dates(rules, () -> History.NONE);
        assertEquals(ago(10), dates.get("s9").changed());
        assertEquals("CHANGED_30", dates.get("s9").mark(AT));
        assertNull(dates.get("s0").changed());

        List<Rule> few = new ArrayList<>();
        for (int i = 0; i < 4; i++) few.add(pan("f" + i, ago(500 + i), ago(45), 0L, null));
        var small = dates(few, () -> { throw new AssertionError("no stamp, no history read"); });
        assertEquals("CHANGED_90", small.get("f0").mark(AT));
    }

    @Test void aCreationMinuteSharedByATenthReadsOrEarlier() {
        List<Rule> rules = new ArrayList<>();
        for (int i = 0; i < 5; i++) rules.add(pan("b" + i, ago(300), ago(300), 0L, null));
        for (int i = 0; i < 15; i++) rules.add(pan("u" + i, ago(400 + i), ago(400 + i), 0L, null));
        var dates = dates(rules, () -> History.NONE);
        assertTrue(dates.get("b0").createdOrEarlier());
        assertTrue(dates.get("b0").orEarlier());
        assertEquals(ago(300), dates.get("b0").at());
        assertNull(dates.get("b0").changed(), "a modification in the creation minute is the creation");
        assertFalse(dates.get("u0").orEarlier());
    }

    private static Rule checkPoint(String id, int number, Instant created, Instant modified) {
        Rule r = cp(id, number, "Accept", "host", "any");
        if (modified != null) r = edit(r, cell("host"), Map.of("last-modified", List.of(modified.toString())));
        return r.withHitCounts(new HitCounts(0L, null, null, "mds", AT.toString(), "zero", List.of(), null, List.of(),
                created == null ? null : created.toString()));
    }

    @Test void checkPointTakesTheLaterOfCreationAndLastChangeAndKeepsAnAbsentDateAbsent() {
        var snapshot = cpSnapshot(cpSection("s1", null, checkPoint("r1", 1, ago(400), ago(20)),
                checkPoint("r2", 2, ago(10), ago(10)), checkPoint("r3", 3, null, null)));
        var dates = RuleReferenceDates.of(snapshot, () -> History.NONE);
        assertEquals(ago(20), dates.get("r1").at());
        assertEquals("CHANGED_30", dates.get("r1").mark(AT));
        assertEquals("ADDED_30", dates.get("r2").mark(AT));
        assertNull(dates.get("r3").at());
        assertNull(dates.get("r3").kind());
    }

    @Test void aHistoryEntryThatOnlyRenumbersOrFillsAnEmptyFieldIsNoChange() {
        assertFalse(PolicyRuleChangeFacts.realChange("[{\"field\":\"number\",\"before\":3,\"after\":4}]"));
        assertFalse(PolicyRuleChangeFacts.realChange("[{\"field\":\"comment\",\"before\":\"\",\"after\":\"ticket\"},"
                + "{\"field\":\"number\",\"before\":3,\"after\":4}]"));
        assertFalse(PolicyRuleChangeFacts.realChange(
                "[{\"field\":\"extras\",\"before\":{\"from\":[\"a\"]},\"after\":{\"from\":[\"a\"],\"tag\":[\"t\"]}}]"));
        assertFalse(PolicyRuleChangeFacts.realChange("[{\"field\":\"source\",\"before\":[\"Unresolved object\"],\"after\":[\"a\"]}]"));
        assertTrue(PolicyRuleChangeFacts.realChange("[{\"field\":\"source\",\"before\":[\"a\"],\"after\":[\"b\"]}]"));
        assertTrue(PolicyRuleChangeFacts.realChange("[{\"field\":\"number\",\"before\":3,\"after\":4},"
                + "{\"field\":\"enabled\",\"before\":true,\"after\":false}]"));
        assertTrue(PolicyRuleChangeFacts.realChange("[{\"field\":\"comment\",\"before\":\"old\",\"after\":\"\"}]"));
        assertTrue(PolicyRuleChangeFacts.realChange("unreadable"));
    }

    @Test void theGroupsAndTheRulesThatAreNotRemovalCandidates() {
        Rule young = pan("y", ago(10), ago(10), 0L, null);
        Rule never = pan("n", ago(500), ago(500), 0L, null);
        Rule old = pan("o", ago(600), ago(600), 5L, ago(200));
        Rule quarter = pan("q", ago(700), ago(700), 5L, ago(100));
        Rule used = pan("u", ago(800), ago(800), 5L, ago(1));
        Rule offWithout = rule("x", "host", "port", "allow", false);
        Rule offWith = rule("w", "host", "port", "allow", false).withHitCounts(never.hitCounts());
        var assessment = PolicyUnusedRules.assess(snapshot(List.of(young, never, old, quarter, used, offWithout, offWith),
                objects()), () -> History.NONE);
        assertEquals(List.of(Group.NEVER, Group.NEVER, Group.DAYS_180, Group.DAYS_90, Group.NO_COUNTER),
                assessment.listed().stream().map(PolicyUnusedRules.Row::group).toList());
        assertEquals(7, assessment.securityRules());
        assertEquals(5, assessment.enabledRules());
        assertEquals(1, assessment.disabledNotListed());

        var first = assessment.listed().get(0);
        assertEquals("ADDED_30", first.mark());
        assertEquals(Candidacy.RECENT, first.candidacy());
        assertEquals(1, assessment.marked());
        assertEquals(1, assessment.recent().size());
        assertEquals(Candidacy.CANDIDATE, assessment.listed().get(1).candidacy());

        var missing = assessment.listed().get(4);
        assertEquals(Boolean.FALSE, missing.enabled());
        assertEquals("No hit counter returned", missing.noCounterReason());
        assertEquals(Candidacy.NO_COUNTER, missing.candidacy());
    }

    @Test void anUnreadableHistoryKeepsAStampedRuleFromBeingACandidate() {
        var assessment = PolicyUnusedRules.assess(snapshot(stamped(), objects()), () -> History.UNREADABLE);
        assertTrue(assessment.historyUnreadable());
        assertEquals(10, assessment.count(Candidacy.HISTORY_UNREADABLE));
    }

    // ---- Insights "Unused" ----------------------------------------------------------------------------------------------

    private static PolicyObservationFacts.Result watched(int days) {
        String from = ago(days).toString();
        return new PolicyObservationFacts.Result(true, true, from, Map.of("r1", from));
    }

    private static PolicyInsights.Report report(PolicySnapshot snapshot, PolicyObservationFacts.Result observation) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, AT, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot),
                PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, null, Map.of(),
                PolicyInsightsObservedNarrowerFacts.Result.NONE, observation, () -> History.NONE);
    }

    private static List<PolicyInsights.Insight> unused(PolicyInsights.Report report) {
        return report.insights().stream().filter(i -> i.type().equals("I10")).toList();
    }

    @Test void anUnusedFindingCarriesTheReferenceDateAndTheRecentMark() {
        var insight = unused(report(snapshot(List.of(pan("r1", ago(10), ago(10), 0L, null)), objects()), watched(200))).get(0);
        assertEquals(ago(10).toString(), insight.counter().get("referenceAt"));
        assertEquals("ADDED", insight.counter().get("referenceKind"));
        assertEquals("ADDED_30", insight.counter().get("recentMark"));
        assertTrue(insight.evidence().contains(PolicyInsights.NOT_CANDIDATE_RECENT));
        assertTrue(PolicyInsights.EVIDENCE.contains(PolicyInsights.NOT_CANDIDATE_RECENT));
    }

    @Test void aRecentChangeVoidsTheVendorDateThatProvedTheAge() {
        // Created long ago, so the creation date alone offered it; changed ten days ago, so only observation can offer it now.
        var changedRecently = report(snapshot(List.of(pan("r1", ago(400), ago(10), 0L, null)), objects()), watched(1));
        assertTrue(unused(changedRecently).isEmpty());
        assertEquals(1, changedRecently.unusedObservation().underObservation());
        var untouched = report(snapshot(List.of(pan("r1", ago(400), ago(400), 0L, null)), objects()), watched(1));
        assertEquals(1, unused(untouched).size());
        assertNull(unused(untouched).get(0).counter().get("recentMark"));
    }
}
