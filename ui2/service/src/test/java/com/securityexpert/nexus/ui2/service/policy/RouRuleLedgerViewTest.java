package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.Reason;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.RuleLedger;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView.State;

/**
 * The ledger facts of the rules of one page (amendment section 13): the five states, the kept coverage word, covered days of
 * COVERED days only, no inherited history for a re-created rule, the name-fallback flag, and an unreadable ledger that is
 * UNKNOWN and never "no days uploaded". Synthetic data only.
 */
class RouRuleLedgerViewTest {
    private static final String POLICY = "policy-1";
    private static final Cell NONE = new Cell(List.of(), false);
    private static final LocalDate D1 = LocalDate.parse("2026-11-28"), D2 = LocalDate.parse("2026-11-29"), D3 = LocalDate.parse("2026-11-30");

    /** The usage and coverage reads of the port, in memory; any other call fails the test. */
    static final class Fake {
        final Map<String, List<UsageRow>> usage = new java.util.LinkedHashMap<>();
        final Map<String, List<CoverageRow>> coverage = new java.util.LinkedHashMap<>();
        boolean fail;
        int usageCalls;

        RouLedgerRepository port() {
            return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(),
                new Class<?>[] {RouLedgerRepository.class}, (proxy, method, args) -> {
                    if (fail) throw new IllegalStateException("synthetic ledger outage");
                    return switch (method.getName()) {
                        case "usage" -> { usageCalls++; yield usage.getOrDefault((String) args[0], List.of()); }
                        case "coverage" -> coverage.getOrDefault(args[0] + "|" + args[1], List.of());
                        default -> throw new AssertionError("unexpected port call " + method.getName());
                    };
                });
        }

        void coverage(String scope, String key, CoverageRow... rows) {
            coverage.put(scope + "|" + key, List.of(rows));
        }

        void ruleUsage(String scope, UsageRow row) {
            usage.computeIfAbsent(scope, k -> new ArrayList<>()).add(row);
        }
    }

    private static Rule rule(String id, String uuid, String name) {
        return new Rule(id, uuid, 1, name, true, NONE, NONE, NONE, NONE, "Accept", "Log", "", Map.of());
    }

    private static PolicySnapshot snapshot(String policy, String vendor, String source, Rule... rules) {
        var meta = new Metadata(policy, "src-1", "SRC", vendor, "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "S", source, null, List.of(rules))), Map.of(), List.of());
    }

    private static String key(String policy, String uid) {
        return PolicySnapshot.ref("cp", policy, uid);
    }

    private static CoverageRow cov(String key, LocalDate day, CoverageWord word, int missing) {
        return new CoverageRow(key, day, word, missing, SnapshotBasis.SNAPSHOT_IN_FORCE);
    }

    private static UsageRow seen(String key, String first, String last, long flows, int days) {
        return new UsageRow(key, Dimension.RULE, "", Instant.parse(first), Instant.parse(last), flows, days, null, null, false);
    }

    private static RouRuleLedgerView view(Fake fake, PolicySnapshot snapshot) {
        var coverage = new RouCoverageService(fake.port(), id -> Optional.ofNullable(snapshot), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        return new RouRuleLedgerView(fake.port(), coverage, id -> id.equals(snapshot.metadata().id()) ? Optional.of(snapshot) : Optional.empty());
    }

    private static final Rule A = rule("r-a", "uid-a", "RULE-ALPHA");
    private static final Rule B = rule("r-b", "uid-b", "RULE-BRAVO");
    private static final PolicySnapshot SNAPSHOT = snapshot(POLICY, "CP", "CP access layer", A, B);

    private static RuleLedger only(List<RuleLedger> rules, String id) {
        return rules.stream().filter(r -> r.ruleId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void aRuleSeenInTheLedgerIsSeenWithItsLastDayFlowCountAndCoveredDays() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, seen(key(POLICY, "uid-a"), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", 42, 2));
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0),
            cov(key(POLICY, "uid-a"), D2, CoverageWord.COVERED, 0), cov(key(POLICY, "uid-a"), D3, CoverageWord.PARTIAL_GATEWAYS, 2));
        RuleLedger a = only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a");
        assertEquals(State.SEEN, a.state());
        assertNull(a.reason());
        assertEquals(Instant.parse("2026-11-29T17:30:00Z"), a.lastSeen());
        assertEquals(Instant.parse("2026-11-28T09:00:00Z"), a.firstSeen());
        assertEquals(42, a.flowCount());
        assertEquals(2, a.daysSeen());
        assertEquals(2, a.coveredDays(), "only COVERED days count");
        assertEquals(3, a.calendarSpanDays());
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, a.latestCoverageWord(), "the latest word is kept beside the sighting");
        assertEquals(D3, a.latestCoverageDay());
        assertEquals(2, a.missingGateways());
        assertEquals(1, fake.usageCalls, "usage is read once for the page");
    }

    @Test
    void coveredDaysAndNoUsageRowIsNotSeenInTheCoveredPeriod() {
        var fake = new Fake();
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0), cov(key(POLICY, "uid-a"), D2, CoverageWord.COVERED, 0));
        RuleLedger a = only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a");
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, a.state());
        assertNull(a.lastSeen());
        assertEquals(2, a.coveredDays());
        assertEquals(CoverageWord.COVERED, a.latestCoverageWord());
    }

    @Test
    void aUsageRowWithoutALastSeenIsNotASighting() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, new UsageRow(key(POLICY, "uid-a"), Dimension.RULE, "", null, null, 0, 0, null, null, false));
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0));
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a").state());
    }

    @Test
    void everyNonCoveredLatestWordIsNotEvaluableAndTheWordIsKept() {
        for (CoverageWord word : CoverageWord.values()) {
            if (word == CoverageWord.COVERED) continue;
            var fake = new Fake();
            // an earlier COVERED day does not rescue a latest word that is not COVERED
            fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0), cov(key(POLICY, "uid-a"), D2, word, 2));
            RuleLedger a = only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a");
            assertEquals(State.NOT_EVALUABLE, a.state(), word.name());
            assertEquals(word, a.latestCoverageWord());
            assertEquals(D2, a.latestCoverageDay());
            assertEquals(1, a.coveredDays());
        }
    }

    @Test
    void aRuleThatDoesNotLogIsNeverNotSeen() {
        var fake = new Fake();
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.NOT_LOGGED, 0), cov(key(POLICY, "uid-a"), D2, CoverageWord.NOT_LOGGED, 0));
        RuleLedger a = only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a");
        assertEquals(State.NOT_EVALUABLE, a.state());
        assertEquals(0, a.coveredDays());
    }

    @Test
    void noLedgerRowsAtAllIsNoLedgerDays() {
        RuleLedger a = only(view(new Fake(), SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a");
        assertEquals(State.NO_LEDGER_DAYS, a.state());
        assertNull(a.reason());
        assertEquals(0, a.coveredDays());
        assertNull(a.latestCoverageWord());
    }

    @Test
    void anUnreadableLedgerIsUnknownForEveryRuleAndNeverNoLedgerDays() {
        var fake = new Fake();
        fake.fail = true;
        List<RuleLedger> rules = view(fake, SNAPSHOT).rules(POLICY, List.of("r-a", "r-b"));
        assertEquals(2, rules.size());
        for (RuleLedger rule : rules) {
            assertEquals(State.UNKNOWN, rule.state());
            assertEquals(Reason.LEDGER_UNREADABLE, rule.reason());
        }
    }

    @Test
    void aCoverageReadThatFailsForOneRuleIsUnknownForThatRule() {
        var fake = new Fake();
        var coverage = new RouCoverageService(fake.port(), id -> Optional.of(SNAPSHOT), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0) {
            @Override public List<CoverageRow> days(String scope, String ruleKey, LocalDate since) {
                if (ruleKey.equals(key(POLICY, "uid-b"))) throw new IllegalStateException("synthetic read failure");
                return super.days(scope, ruleKey, since);
            }
        };
        var view = new RouRuleLedgerView(fake.port(), coverage, id -> Optional.of(SNAPSHOT));
        List<RuleLedger> rules = view.rules(POLICY, List.of("r-a", "r-b"));
        assertEquals(State.NO_LEDGER_DAYS, only(rules, "r-a").state());
        assertEquals(State.UNKNOWN, only(rules, "r-b").state());
        assertEquals(Reason.LEDGER_UNREADABLE, only(rules, "r-b").reason());
    }

    @Test
    void anUnreadableOrMissingSnapshotIsUnknown() {
        var coverage = new RouCoverageService(new Fake().port(), id -> Optional.empty(), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        var gone = new RouRuleLedgerView(new Fake().port(), coverage, id -> Optional.empty());
        assertEquals(Reason.SNAPSHOT_UNREADABLE, gone.rules(POLICY, List.of("r-a")).get(0).reason());
        var broken = new RouRuleLedgerView(new Fake().port(), coverage, id -> { throw new IllegalStateException("synthetic"); });
        assertEquals(State.UNKNOWN, broken.rules(POLICY, List.of("r-a")).get(0).state());
    }

    @Test
    void aRuleWithNoKeyOrNotInTheSnapshotIsUnknownWithItsReason() {
        Rule noUid = rule("r-x", "", "RULE-XRAY");
        PolicySnapshot withGap = snapshot(POLICY, "CP", "CP access layer", A, noUid);
        var fake = new Fake();
        List<RuleLedger> rules = view(fake, withGap).rules(POLICY, List.of("r-a", "r-x", "r-missing"));
        assertEquals(State.NO_LEDGER_DAYS, only(rules, "r-a").state());
        assertEquals(Reason.NO_LEDGER_KEY, only(rules, "r-x").reason());
        assertEquals(State.UNKNOWN, only(rules, "r-x").state());
        assertEquals(Reason.RULE_NOT_IN_SNAPSHOT, only(rules, "r-missing").reason());
        // Cisco ASA is out of the ledger in phase 1
        PolicySnapshot asa = snapshot(POLICY, "ASA", "ASA access list", A);
        assertEquals(Reason.NO_LEDGER_KEY, view(fake, asa).rules(POLICY, List.of("r-a")).get(0).reason());
    }

    @Test
    void twoRulesSharingAKeyAreUnknownNotNoLedgerDays() {
        Rule twin = rule("r-twin", "uid-a", "RULE-TWIN");
        PolicySnapshot shared = snapshot(POLICY, "CP", "CP access layer", A, twin);
        List<RuleLedger> rules = view(new Fake(), shared).rules(POLICY, List.of("r-a", "r-twin"));
        assertEquals(Reason.SHARED_LEDGER_KEY, rules.get(0).reason());
        assertEquals(Reason.SHARED_LEDGER_KEY, rules.get(1).reason());
    }

    @Test
    void aReCreatedRuleHasAnotherKeyAndInheritsNoHistory() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, seen(key(POLICY, "uid-a"), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", 42, 2));
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0));
        // same name, same position, a new uid: a different rule
        Rule recreated = rule("r-a2", "uid-a2", "RULE-ALPHA");
        PolicySnapshot later = snapshot(POLICY, "CP", "CP access layer", recreated, B);
        RuleLedger fresh = only(view(fake, later).rules(POLICY, List.of("r-a2")), "r-a2");
        assertEquals(State.NO_LEDGER_DAYS, fresh.state());
        assertNull(fresh.lastSeen());
        assertEquals(0, fresh.coveredDays());
    }

    @Test
    void aNameFallbackKeySetsTheIdentityFallbackFlag() {
        Rule unnamedUuid = rule("r-p", "", "RULE-PAPA");
        PolicySnapshot pan = snapshot(POLICY, "PAN", "PAN pre-rulebase", unnamedUuid, rule("r-q", "uuid-q", "RULE-QUEBEC"));
        var fake = new Fake();
        List<RuleLedger> rules = view(fake, pan).rules(POLICY, List.of("r-p", "r-q"));
        assertTrue(only(rules, "r-p").identityFallback());
        assertFalse(only(rules, "r-q").identityFallback());
        assertEquals(State.NO_LEDGER_DAYS, only(rules, "r-p").state(), "a fallback key is still a key; it has no rows yet");
    }

    @Test
    void twoPoliciesNeverMix() {
        var fake = new Fake();
        String other = "policy-2";
        PolicySnapshot otherSnapshot = snapshot(other, "CP", "CP access layer", A, B);
        fake.ruleUsage(other, seen(key(other, "uid-a"), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", 7, 1));
        fake.coverage(other, key(other, "uid-a"), cov(key(other, "uid-a"), D1, CoverageWord.COVERED, 0));
        assertEquals(State.NO_LEDGER_DAYS, only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a").state());
        assertEquals(State.SEEN, only(view(fake, otherSnapshot).rules(other, List.of("r-a")), "r-a").state());
        assertNotEqualsKey(key(POLICY, "uid-a"), key(other, "uid-a"));
    }

    private static void assertNotEqualsKey(String left, String right) {
        assertFalse(left.equals(right), "the policy id is part of the key");
    }

    @Test
    void objectRowsOfARuleAreNotTheRulesOwnSighting() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, new UsageRow(key(POLICY, "uid-a"), Dimension.SOURCE, "obj-1", Instant.parse("2026-11-28T09:00:00Z"),
            Instant.parse("2026-11-29T09:00:00Z"), 5, 1, null, null, false));
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0));
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a").state());
    }

    @Test
    void duplicateRequestedIdsAnswerOnceInRequestOrder() {
        List<RuleLedger> rules = view(new Fake(), SNAPSHOT).rules(POLICY, List.of("r-b", "r-a", "r-b"));
        assertEquals(List.of("r-b", "r-a"), rules.stream().map(RuleLedger::ruleId).toList());
    }

    @Test
    void theRenderedFieldsAreAClosedSetOfDatesCountsAndWords() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, seen(key(POLICY, "uid-a"), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", 42, 2));
        fake.coverage(POLICY, key(POLICY, "uid-a"), cov(key(POLICY, "uid-a"), D1, CoverageWord.COVERED, 0));
        Map<String, Object> out = RouRuleLedgerView.render(only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a"));
        assertEquals(List.of("ruleId", "state", "reason", "lastSeen", "firstSeen", "flowCount", "daysSeen", "coveredDays", "calendarSpanDays",
            "latestCoverageWord", "latestCoverageDay", "missingGateways", "identityFallback", "neverInExport"), List.copyOf(out.keySet()));
        assertEquals(Boolean.FALSE, out.get("neverInExport"), "always present, always a boolean");
        assertEquals("2026-11-29T17:30:00Z", out.get("lastSeen"));
        assertEquals("COVERED", out.get("latestCoverageWord"));
    }

    // ------------------------------------------------------------------------------------------ never in an upload (amendment 6.5)

    private static CoverageRow[] days(String key, int count, CoverageWord word) {
        CoverageRow[] rows = new CoverageRow[count];
        for (int i = 0; i < count; i++) rows[i] = cov(key, D3.minusDays(count - 1 - i), word, 0);
        return rows;
    }

    private static RuleLedger ledgerOfA(Fake fake) {
        return only(view(fake, SNAPSHOT).rules(POLICY, List.of("r-a")), "r-a");
    }

    @Test
    void aLoggingRuleWithNinetyCoveredDaysAndNoUsageRowIsNeverInExport() {
        var fake = new Fake();
        fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), PolicyInsightsUnusedMember.MIN_COVERED_DAYS, CoverageWord.COVERED));
        RuleLedger a = ledgerOfA(fake);
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, a.state(), "the state does not change: the filter and its counts stay");
        assertEquals(90, a.coveredDays());
        assertTrue(a.neverInExport());
        assertEquals(Boolean.TRUE, RouRuleLedgerView.render(a).get("neverInExport"));
    }

    @Test
    void theBulkReadGivesTheSameFlag() {
        var fake = new Fake();
        fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 90, CoverageWord.COVERED));
        fake.coverage.put(POLICY + "|null", List.of(days(key(POLICY, "uid-a"), 90, CoverageWord.COVERED)));
        RuleLedger a = only(view(fake, SNAPSHOT).rulesForPolicy(POLICY, List.of("r-a")), "r-a");
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, a.state());
        assertTrue(a.neverInExport());
    }

    @Test
    void belowNinetyCoveredDaysNothingChanges() {
        var fake = new Fake();
        fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 89, CoverageWord.COVERED));
        RuleLedger a = ledgerOfA(fake);
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, a.state());
        assertFalse(a.neverInExport());
    }

    @Test
    void onlyCoveredDaysCountTowardsTheWindow() {
        var fake = new Fake();
        CoverageRow[] covered = days(key(POLICY, "uid-a"), 89, CoverageWord.COVERED);
        CoverageRow[] all = java.util.Arrays.copyOf(covered, 91);
        all[89] = cov(key(POLICY, "uid-a"), D3.plusDays(1), CoverageWord.PARTIAL_GATEWAYS, 1);
        all[90] = cov(key(POLICY, "uid-a"), D3.plusDays(2), CoverageWord.COVERED, 0);
        fake.coverage(POLICY, key(POLICY, "uid-a"), all);
        RuleLedger a = ledgerOfA(fake);
        assertEquals(90, a.coveredDays());
        assertTrue(a.neverInExport(), "ninety COVERED days among the rows; the latest word is COVERED");
        fake.coverage(POLICY, key(POLICY, "uid-a"), java.util.Arrays.copyOf(all, 90));
        assertFalse(ledgerOfA(fake).neverInExport(), "89 covered days and one partial day is below the window");
    }

    @Test
    void aRuleWithAnyUsageRowIsSeenAndNotFlagged() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, seen(key(POLICY, "uid-a"), "2026-11-28T09:00:00Z", "2026-11-29T17:30:00Z", 1, 1));
        fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 120, CoverageWord.COVERED));
        RuleLedger a = ledgerOfA(fake);
        assertEquals(State.SEEN, a.state());
        assertFalse(a.neverInExport());
    }

    @Test
    void aRuleSeenLongAgoAndSilentSinceIsStillSeenAndNotFlagged() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, seen(key(POLICY, "uid-a"), "2026-08-01T09:00:00Z", "2026-08-21T17:30:00Z", 9, 3));
        fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 100, CoverageWord.COVERED));
        RuleLedger a = ledgerOfA(fake);
        assertEquals(State.SEEN, a.state(), "a last-seen time makes it SEEN; there is no silent-since state in the row");
        assertFalse(a.neverInExport());
    }

    @Test
    void aUsageRowWithoutALastSeenIsARowAndDoesNotCountAsNeverInTheExport() {
        var fake = new Fake();
        fake.ruleUsage(POLICY, new UsageRow(key(POLICY, "uid-a"), Dimension.RULE, "", null, null, 0, 0, null, null, false));
        fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 90, CoverageWord.COVERED));
        RuleLedger a = ledgerOfA(fake);
        assertEquals(State.NOT_SEEN_IN_COVERED_PERIOD, a.state());
        assertFalse(a.neverInExport(), "the ledger holds a rule row for the key, so the flag is not claimed");
    }

    @Test
    void aRuleThatDoesNotLogOrLogsPartiallyIsNotEvaluableAndNotFlagged() {
        for (CoverageWord word : CoverageWord.values()) {
            if (word == CoverageWord.COVERED) continue;
            var fake = new Fake();
            fake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 90, word));
            RuleLedger a = ledgerOfA(fake);
            assertEquals(State.NOT_EVALUABLE, a.state(), word.name());
            assertFalse(a.neverInExport(), word.name());
        }
        var fake = new Fake();
        CoverageRow[] rows = java.util.Arrays.copyOf(days(key(POLICY, "uid-a"), 91, CoverageWord.COVERED), 91);
        rows[90] = cov(key(POLICY, "uid-a"), D3.plusDays(1), CoverageWord.NOT_LOGGED, 0);
        fake.coverage(POLICY, key(POLICY, "uid-a"), rows);
        assertFalse(ledgerOfA(fake).neverInExport(), "a latest word that is not COVERED is not evaluable");
    }

    @Test
    void noLedgerDaysAndUnknownAreNeverFlagged() {
        assertFalse(ledgerOfA(new Fake()).neverInExport());
        var fake = new Fake();
        fake.fail = true;
        RuleLedger unreadable = ledgerOfA(fake);
        assertEquals(State.UNKNOWN, unreadable.state());
        assertFalse(unreadable.neverInExport());
        assertEquals(Boolean.FALSE, RouRuleLedgerView.render(unreadable).get("neverInExport"), "the key is present for UNKNOWN too");
        Rule twin = rule("r-twin", "uid-a", "RULE-TWIN");
        PolicySnapshot shared = snapshot(POLICY, "CP", "CP access layer", A, twin);
        var sharedFake = new Fake();
        sharedFake.coverage(POLICY, key(POLICY, "uid-a"), days(key(POLICY, "uid-a"), 90, CoverageWord.COVERED));
        for (RuleLedger rule : view(sharedFake, shared).rules(POLICY, List.of("r-a", "r-twin"))) {
            assertEquals(State.UNKNOWN, rule.state());
            assertFalse(rule.neverInExport());
        }
    }
}
