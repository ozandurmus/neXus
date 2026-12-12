package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.IntSupplier;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerRemovedRules.Removal;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The removed rules of the usage ledger (amendment 7.4) on the in-memory ledger and an in-memory rule history: a removed rule is listed with its
 * removal day, last seen, days and the day its history is deleted, labelled from the rule history by the one key function and never by name.
 * Synthetic values only.
 */
class RouLedgerRemovedRulesTest {
    static final String POLICY = "pol-synth-1", VENDOR = "CP";
    static final String UID_1 = "aaaaaaaa-1111-4111-8111-111111111111", UID_2 = "bbbbbbbb-2222-4222-8222-222222222222", UID_3 = "cccccccc-3333-4333-8333-333333333333";
    static final Instant NOW = Instant.parse("2026-12-12T08:00:00Z");

    final InMemoryRouLedger ledger = new InMemoryRouLedger();
    final List<Removal> removals = new ArrayList<>();
    RuntimeException historyFailure;
    IntSupplier removalDays = () -> 400;
    final RouLedgerRemovedRules.History history = (policy, to) -> {
        if (historyFailure != null) throw historyFailure;
        return List.copyOf(removals);
    };

    RouLedgerRemovedRules reads() { return new RouLedgerRemovedRules(ledger, history, removalDays); }

    @BeforeEach void setUp() { removals.clear(); }

    static String keyOf(String uid) { return RouLedgerRuleKeys.key(VENDOR, POLICY, uid, "rule-id-" + uid.substring(0, 4), null, null).orElseThrow().key(); }
    static Removal removal(String uid, String number, String name) { return new Removal("uuid:" + uid, "rule-id-" + uid.substring(0, 4), number, name, null); }
    void recorded(String uid, String added) { ledger.recordRule("actor-synth", POLICY, keyOf(uid), false, LocalDate.parse(added)); }
    void removed(String uid, String added, String removedOn) {
        recorded(uid, added);
        ledger.markRuleRemoved("actor-synth", POLICY, keyOf(uid), LocalDate.parse(removedOn));
    }
    void seen(String uid, String first, String last, long flows, int days) {
        ledger.seededUsage.add(new UsageRow(keyOf(uid), Dimension.RULE, "", Instant.parse(first), Instant.parse(last), flows, days, null, null, false));
    }
    void covered(String uid, String... coveredDays) {
        List<CoverageRow> rows = ledger.seededCoverage.computeIfAbsent(POLICY, p -> new ArrayList<>());
        for (String day : coveredDays) rows.add(new CoverageRow(keyOf(uid), LocalDate.parse(day), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
    }
    @SuppressWarnings("unchecked") static List<Map<String, Object>> rulesOf(Map<String, Object> block) { return (List<Map<String, Object>>) block.get("rules"); }

    @Test void aRemovedCheckPointRuleIsListedWithItsHistoryLabelRemovalDayLastSeenAndTheDayItsHistoryIsDeleted() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        seen(UID_1, "2026-10-02T01:00:00Z", "2026-11-10T23:00:00Z", 120, 12);
        covered(UID_1, "2026-10-05", "2026-10-06");
        removals.add(removal(UID_1, "7", "RULE-SYNTH-OLD"));
        var block = reads().read(POLICY, VENDOR, NOW);
        var rules = rulesOf(block);
        assertEquals(1, rules.size());
        var one = rules.get(0);
        assertEquals("7 · RULE-SYNTH-OLD", one.get("label"));
        assertEquals("2026-11-20", one.get("removedOn"));
        assertEquals("2026-10-01", one.get("addedOn"));
        assertEquals("2026-11-10", one.get("lastSeenInLogs"));
        assertEquals(12, one.get("daysSeen"));
        assertEquals(120L, one.get("flowCount"));
        assertEquals(2, one.get("coveredDays"));
        assertEquals(LocalDate.parse("2026-11-20").plusDays(400).toString(), one.get("keptUntil"));
        assertEquals(400, block.get("removalRetentionDays"));
        assertEquals(0, block.get("notShown"));
        // The answer never carries the ledger key.
        assertFalse(block.toString().contains(keyOf(UID_1)));
    }

    @Test void aReCreatedRuleWithTheSameNameAndANewUidIsNotListedAndTheOldLabelIsNeverGivenToItsKey() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        recorded(UID_2, "2026-11-20");                       // the re-created rule: a new uid, a new key, an empty history, still in the policy
        removals.add(removal(UID_1, "7", "RULE-SYNTH-OLD"));
        // A removed rule whose own history revision is missing, though another rule of the same name was removed: never matched by name.
        removed(UID_3, "2026-10-01", "2026-11-25");
        var rules = rulesOf(reads().read(POLICY, VENDOR, NOW));
        assertEquals(2, rules.size());
        assertEquals("2026-11-25", rules.get(0).get("removedOn"));
        assertNull(rules.get(0).get("label"), "no revision of its own: no label, never by name");
        assertEquals("7 · RULE-SYNTH-OLD", rules.get(1).get("label"));
        assertNotEquals(keyOf(UID_1), keyOf(UID_2));
    }

    @Test void aRemovedRuleWithoutAHistoryRevisionIsListedWithNoLabelAndNothingInventedForTheNumbers() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        var one = rulesOf(reads().read(POLICY, VENDOR, NOW)).get(0);
        assertNull(one.get("label"));
        assertEquals("2026-11-20", one.get("removedOn"));
        // No RULE row and no coverage row: unknown, never 0.
        assertNull(one.get("lastSeenInLogs")); assertNull(one.get("daysSeen")); assertNull(one.get("flowCount")); assertNull(one.get("coveredDays"));
    }

    @Test void aNameFallbackRuleIsListedWithoutALabelEvenWhenAHistoryRevisionLooksLikeIt() {
        String key = RouLedgerRuleKeys.key("PAN", POLICY, "", "r1", "RULE-SYNTH-OLD", "sec-1").orElseThrow().key();
        ledger.recordRule("actor-synth", POLICY, key, true, LocalDate.parse("2026-10-01"));
        ledger.markRuleRemoved("actor-synth", POLICY, key, LocalDate.parse("2026-11-20"));
        removals.add(new Removal("name:[\"Shared\",\"Pre rules\",\"RULE-SYNTH-OLD\"]", "r1", "3", "RULE-SYNTH-OLD", null));
        var one = rulesOf(new RouLedgerRemovedRules(ledger, history, removalDays).read(POLICY, "PAN", NOW)).get(0);
        assertNull(one.get("label"));
        assertEquals(true, one.get("identityFallback"));
    }

    @Test void theLabelFollowsTheOneRuleLabelRuleNumberThenNameElseCommentElseNumberAlone() {
        removed(UID_1, "2026-10-01", "2026-11-20"); removed(UID_2, "2026-10-01", "2026-11-21"); removed(UID_3, "2026-10-01", "2026-11-22");
        removals.add(new Removal("uuid:" + UID_1, "rule-id-aaaa", "4", " ", "COMMENT-SYNTH"));
        removals.add(new Removal("uuid:" + UID_2, "rule-id-bbbb", "5", null, null));
        removals.add(new Removal("uuid:" + UID_3, "rule-id-cccc", null, null, null));
        var rules = rulesOf(reads().read(POLICY, VENDOR, NOW));
        assertNull(rules.get(0).get("label"), "nothing of the rule was kept: no label, never \"Unnamed rule\"");
        assertEquals("5", rules.get(1).get("label"));
        assertEquals("4 · COMMENT-SYNTH", rules.get(2).get("label"));
        assertFalse(rules.toString().contains("Unnamed"));
    }

    @Test void fiftyFiveRemovedRulesListFiftyNewestRemovalFirstAndCountTheRest() {
        LocalDate first = LocalDate.parse("2026-02-01");
        for (int i = 0; i < 55; i++) {
            String uid = String.format("%08d-0000-4000-8000-000000000000", i);
            recorded(uid, "2026-01-01");
            ledger.markRuleRemoved("actor-synth", POLICY, keyOf(uid), first.plusDays(i));
        }
        var block = reads().read(POLICY, VENDOR, NOW);
        var rules = rulesOf(block);
        assertEquals(50, rules.size());
        assertEquals(5, block.get("notShown"));
        assertEquals(first.plusDays(54).toString(), rules.get(0).get("removedOn"));
        assertEquals(first.plusDays(5).toString(), rules.get(49).get("removedOn"));
        assertEquals(50, ledger.usageCalls, "the ledger rows are read for the listed rules only");
    }

    @Test void anUnreadableHistoryIsUnreadableNeverAnEmptyList() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        historyFailure = new IllegalStateException("synthetic history outage");
        var block = reads().read(POLICY, VENDOR, NOW);
        assertEquals(Map.of("unreadable", true), block);
    }

    @Test void anUnreadableLedgerIsUnreadable() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        ledger.unreadable = true;
        assertEquals(Map.of("unreadable", true), reads().read(POLICY, VENDOR, NOW));
    }

    @Test void aPolicyWithNoRemovedRuleIsAnEmptyListThatTheLedgerProved() {
        recorded(UID_1, "2026-10-01");
        var block = reads().read(POLICY, VENDOR, NOW);
        assertEquals(List.of(), block.get("rules"));
        assertEquals(0, block.get("notShown"));
        assertFalse(block.containsKey("unreadable"));
    }

    @Test void anUnreadableRetentionSettingLeavesTheDayUnknownAndTheRestListed() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        removalDays = () -> { throw new IllegalStateException("synthetic settings outage"); };
        var block = reads().read(POLICY, VENDOR, NOW);
        assertNull(block.get("removalRetentionDays"));
        assertNull(rulesOf(block).get(0).get("keptUntil"));
        assertEquals("2026-11-20", rulesOf(block).get(0).get("removedOn"));
    }

    @Test void aShorterRetentionSettingMovesTheDayTheHistoryIsDeleted() {
        removed(UID_1, "2026-10-01", "2026-11-20");
        removalDays = () -> 120;
        assertEquals("2027-03-20", rulesOf(reads().read(POLICY, VENDOR, NOW)).get(0).get("keptUntil"));
    }

    // ---- one key function

    static PolicySnapshot snapshotOf(String vendor, String uuid) {
        return RouLedgerDayIntakeTest.snapshot(vendor, List.of(RouLedgerDayIntakeTest.rule("pol-synth-1/rule-7", uuid, "RULE-SYNTH-1", "pair")),
            RouLedgerDayIntakeTest.objects(true));
    }

    @Test void theSnapshotKeyAndTheBuilderGiveTheSameKeyForCheckPointPaloAltoAndFortiGateRules() {
        for (String vendor : List.of("CP", "PAN", "FGT")) {
            var snapshot = snapshotOf(vendor, "dddddddd-4444-4444-8444-444444444444");
            var section = snapshot.sections().get(0);
            var rule = section.rules().get(0);
            var fromSnapshot = RouLedgerRuleKeys.key(snapshot, section, rule).orElseThrow();
            var fromParts = RouLedgerRuleKeys.key(vendor, POLICY, rule.uuid(), rule.id(), rule.name(), section.id()).orElseThrow();
            assertEquals(fromSnapshot, fromParts, vendor);
            // What the history keeps (its own "uuid:" key and the stored rule id) rebuilds the same ledger key.
            var removal = new Removal("uuid:" + rule.uuid(), rule.id(), "1", rule.name(), null);
            assertEquals(fromSnapshot.key(), RouLedgerRuleKeys.key(vendor, POLICY, removal.historyKey().substring(5), removal.ruleId(), null, null).orElseThrow().key(), vendor);
        }
        // A Palo Alto rule without a uuid gets the name fallback from the snapshot and none from the history parts.
        var pan = snapshotOf("PAN", "");
        var fallback = RouLedgerRuleKeys.key(pan, pan.sections().get(0), pan.sections().get(0).rules().get(0)).orElseThrow();
        assertTrue(fallback.identityFallback());
        assertTrue(RouLedgerRuleKeys.key("PAN", POLICY, null, "pol-synth-1/rule-7", null, null).isEmpty());
        // A FortiGate rule has a key from its rule id even without a uuid; a Check Point rule without a uid has none; ASA has none.
        var fgt = snapshotOf("FGT", "");
        assertEquals(RouLedgerRuleKeys.key(fgt, fgt.sections().get(0), fgt.sections().get(0).rules().get(0)).orElseThrow().key(),
            RouLedgerRuleKeys.key("FGT", POLICY, null, "pol-synth-1/rule-7", null, null).orElseThrow().key());
        assertTrue(RouLedgerRuleKeys.key("CP", POLICY, "", "pol-synth-1/rule-7", null, null).isEmpty());
        assertTrue(RouLedgerRuleKeys.key("ASA", POLICY, UID_1, "1", null, null).isEmpty());
    }

    // ---- the aiview projection

    @SuppressWarnings("unchecked")
    @Test void theMaskedViewerGetsDaysAndCountsAndAPseudonymForTheLabelAndNothingElse() throws Exception {
        removed(UID_1, "2026-10-01", "2026-11-20");
        seen(UID_1, "2026-10-02T01:00:00Z", "2026-11-10T23:00:00Z", 120, 12);
        removals.add(removal(UID_1, "7", "RULE-REAL-NAME-LEAK"));
        Map<String, Object> summary = new HashMap<>();
        summary.put("removedRules", reads().read(POLICY, VENDOR, NOW));
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var masked = (Map<String, Object>) PolicyPrivacy.mask(summary, "body", names, new SubnetPreservingIpMasker(new byte[32]));
        var block = (Map<String, Object>) masked.get("removedRules");
        var one = ((List<Map<String, Object>>) block.get("rules")).get(0);
        assertEquals("2026-11-20", one.get("removedOn"));
        assertEquals("2026-11-10", one.get("lastSeenInLogs"));
        assertEquals(12L, one.get("daysSeen"));
        assertEquals(400L, block.get("removalRetentionDays"));
        assertFalse(new ObjectMapper().writeValueAsString(masked).contains("LEAK"));
        assertNotEquals("7 · RULE-REAL-NAME-LEAK", one.get("label"));
        assertTrue(one.get("label") instanceof String);
        // An unreadable block stays unreadable, whatever else it carries.
        var unreadable = (Map<String, Object>) ((Map<String, Object>) PolicyPrivacy.mask(Map.of("removedRules", Map.of("unreadable", true, "rules", List.of("x"))),
            "body", names, new SubnetPreservingIpMasker(new byte[32]))).get("removedRules");
        assertEquals(Map.of("unreadable", true), unreadable);
    }
}
