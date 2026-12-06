package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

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
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.Answer;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.NotKeyed;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.Reason;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerReadiness.State;

/**
 * The evidence readiness roll-up of one policy (amendment D1, 6.4, 13): every rule of the snapshot lands in exactly one bucket, the 89 / 90
 * covered-day boundary, only COVERED days count, an unreadable snapshot or ledger answers UNKNOWN and nothing else, and the number of ledger
 * reads does not depend on the number of rules. Synthetic data only.
 */
class RouLedgerReadinessTest {
    private static final String POLICY = "policy-1";
    private static final Cell NONE = new Cell(List.of(), false);
    private static final LocalDate START = LocalDate.parse("2026-01-01");

    private static Rule rule(String id, String uuid) {
        return new Rule(id, uuid, 1, "RULE-" + id.toUpperCase(), true, NONE, NONE, NONE, NONE, "Accept", "Log", "", Map.of());
    }

    private static PolicySnapshot snapshot(String vendor, List<Rule> rules) {
        var meta = new Metadata(POLICY, "src-1", "SRC", vendor, "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "S", "CP access layer", null, rules)), Map.of(), List.of());
    }

    private static String key(String uid) {
        return PolicySnapshot.ref("cp", POLICY, uid);
    }

    /** {@code days} consecutive coverage rows of one word, the first on {@code from}. */
    private static void days(InMemoryRouLedger ledger, String uid, LocalDate from, int days, CoverageWord word) {
        List<CoverageRow> rows = ledger.seededCoverage.computeIfAbsent(POLICY, k -> new ArrayList<>());
        for (int i = 0; i < days; i++) rows.add(new CoverageRow(key(uid), from.plusDays(i), word, 0, SnapshotBasis.SNAPSHOT_IN_FORCE));
    }

    private static UsageRow seen(String uid) {
        return new UsageRow(key(uid), Dimension.RULE, "", Instant.parse("2026-02-01T09:00:00Z"), Instant.parse("2026-02-02T09:00:00Z"), 5, 2, null, null, false);
    }

    private static RouLedgerReadiness readiness(InMemoryRouLedger ledger, PolicySnapshot snapshot) {
        return new RouLedgerReadiness(ledger, id -> Optional.ofNullable(snapshot));
    }

    private static List<Rule> sixteenKinds() {
        return List.of(rule("r-ready", "uid-ready"), rule("r-89", "uid-89"), rule("r-90", "uid-90"), rule("r-counter", "uid-counter"),
            rule("r-partial", "uid-partial"), rule("r-nodays", "uid-nodays"), rule("r-s1", "uid-shared"), rule("r-s2", "uid-shared"), rule("r-nokey", ""));
    }

    @Test
    void everyRuleLandsInExactlyOneBucketAndTheBucketsSumToTheRuleCount() {
        var ledger = new InMemoryRouLedger();
        days(ledger, "uid-ready", START, 120, CoverageWord.COVERED);
        days(ledger, "uid-89", START, 89, CoverageWord.COVERED);
        days(ledger, "uid-90", START, 90, CoverageWord.COVERED);
        days(ledger, "uid-counter", START, 4, CoverageWord.COUNTER_COVERED);
        days(ledger, "uid-partial", START, 3, CoverageWord.PARTIAL_GATEWAYS);
        days(ledger, "uid-shared", START, 100, CoverageWord.COVERED); // a shared key never counts for either rule
        ledger.seededUsage.add(seen("uid-ready"));
        ledger.seededUsage.add(seen("uid-nodays"));
        ledger.seededUsage.add(seen("uid-shared"));
        Answer answer = readiness(ledger, snapshot("CP", sixteenKinds())).readiness(POLICY);

        assertEquals(State.KNOWN, answer.state());
        assertNull(answer.reason());
        assertEquals(9, answer.rulesInPolicy());
        assertEquals(2, answer.ready(), "120 and exactly 90 covered days");
        assertEquals(1, answer.underObservation(), "exactly 89 covered days is still under observation");
        assertEquals(2, answer.noCoveredDay());
        assertEquals(1, answer.noLedgerDays());
        assertEquals(3, answer.notKeyed());
        assertEquals(answer.rulesInPolicy(), answer.ready() + answer.underObservation() + answer.noCoveredDay() + answer.noLedgerDays() + answer.notKeyed());
        assertEquals(2, answer.notKeyedReasons().get(NotKeyed.SHARED_KEY));
        assertEquals(1, answer.notKeyedReasons().get(NotKeyed.NO_STABLE_KEY));
        assertEquals(0, answer.notKeyedReasons().get(NotKeyed.ASA_NOT_KEYED));
        assertEquals(2, answer.rulesSeenInLogs(), "a shared key is never attributed to a rule");
        assertEquals(START.plusDays(119), answer.newestLedgerDay(), "stored days only");
    }

    @Test
    void theBoundaryIs90CoveredDaysAndOnlyTheWordCoveredCounts() {
        var ledger = new InMemoryRouLedger();
        days(ledger, "uid-89", START, 89, CoverageWord.COVERED);
        days(ledger, "uid-90", START, 90, CoverageWord.COVERED);
        // 89 covered days and 10 more days of another word: still 89, the other days add nothing.
        days(ledger, "uid-mixed", START, 89, CoverageWord.COVERED);
        days(ledger, "uid-mixed", START.plusDays(89), 10, CoverageWord.PARTIAL_GATEWAYS);
        Answer answer = readiness(ledger, snapshot("CP", List.of(rule("a", "uid-89"), rule("b", "uid-90"), rule("c", "uid-mixed")))).readiness(POLICY);
        assertEquals(1, answer.ready());
        assertEquals(2, answer.underObservation());
        assertEquals(RouLedgerReadiness.COVERED_DAY_THRESHOLD, 90);
    }

    @Test
    void aRuleWithOnlyCounterCoveredDaysIsNoCoveredDayAndTheBreakdownNamesTheLatestWord() {
        var ledger = new InMemoryRouLedger();
        days(ledger, "uid-counter", START, 200, CoverageWord.COUNTER_COVERED);
        days(ledger, "uid-partial", START, 5, CoverageWord.PARTIAL_GATEWAYS);
        days(ledger, "uid-flip", START, 3, CoverageWord.NOT_LOGGED);
        days(ledger, "uid-flip", START.plusDays(3), 1, CoverageWord.RULE_CHANGED); // the latest day decides
        Answer answer = readiness(ledger, snapshot("CP", List.of(rule("a", "uid-counter"), rule("b", "uid-partial"), rule("c", "uid-flip")))).readiness(POLICY);
        assertEquals(0, answer.ready());
        assertEquals(0, answer.underObservation());
        assertEquals(3, answer.noCoveredDay());
        assertEquals(1, answer.noCoveredDayByLatestWord().get(CoverageWord.COUNTER_COVERED));
        assertEquals(1, answer.noCoveredDayByLatestWord().get(CoverageWord.PARTIAL_GATEWAYS));
        assertEquals(1, answer.noCoveredDayByLatestWord().get(CoverageWord.RULE_CHANGED));
        assertEquals(0, answer.noCoveredDayByLatestWord().get(CoverageWord.NOT_LOGGED));
        assertEquals(3, answer.noCoveredDayByLatestWord().values().stream().mapToInt(Integer::intValue).sum(), "the breakdown sums to noCoveredDay");
        assertFalse(answer.noCoveredDayByLatestWord().containsKey(CoverageWord.COVERED));
    }

    @Test
    void aCiscoAsaPolicyIsNotKeyedInPhaseOne() {
        var ledger = new InMemoryRouLedger();
        Answer answer = readiness(ledger, snapshot("ASA", List.of(rule("a", "uid-a"), rule("b", "uid-b")))).readiness(POLICY);
        assertEquals(State.KNOWN, answer.state());
        assertEquals(2, answer.notKeyed());
        assertEquals(2, answer.notKeyedReasons().get(NotKeyed.ASA_NOT_KEYED));
        assertEquals(0, answer.ready() + answer.underObservation() + answer.noCoveredDay() + answer.noLedgerDays());
    }

    @Test
    void anEmptyPolicyIsKnownAndAllZero() {
        Answer answer = readiness(new InMemoryRouLedger(), snapshot("CP", List.of())).readiness(POLICY);
        assertEquals(State.KNOWN, answer.state());
        assertEquals(0, answer.rulesInPolicy());
        assertNull(answer.newestLedgerDay());
    }

    @Test
    void anUnreadableLedgerAnswersOnlyUnknownWithAReason() {
        var ledger = new InMemoryRouLedger();
        days(ledger, "uid-ready", START, 120, CoverageWord.COVERED);
        ledger.unreadable = true;
        Answer answer = readiness(ledger, snapshot("CP", List.of(rule("a", "uid-ready")))).readiness(POLICY);
        assertEquals(State.UNKNOWN, answer.state());
        assertEquals(Reason.LEDGER_UNREADABLE, answer.reason());
        assertOnlyStateAndReason(RouLedgerReadiness.render(answer));
    }

    @Test
    void anUnreadableOrMissingSnapshotAnswersOnlyUnknownWithAReason() {
        var ledger = new InMemoryRouLedger();
        Answer missing = readiness(ledger, null).readiness(POLICY);
        assertEquals(Reason.SNAPSHOT_UNREADABLE, missing.reason());
        assertOnlyStateAndReason(RouLedgerReadiness.render(missing));
        Answer thrown = new RouLedgerReadiness(ledger, id -> { throw new IllegalStateException("synthetic outage"); }).readiness(POLICY);
        assertEquals(State.UNKNOWN, thrown.state());
        assertEquals(Reason.SNAPSHOT_UNREADABLE, thrown.reason());
        assertEquals(0, ledger.coverageSummaryCalls, "the ledger is not read without a snapshot");
    }

    @Test
    void aPolicyAboveTheRuleLimitIsUnknownNotAPartialCount() {
        List<Rule> rules = new ArrayList<>();
        for (int i = 0; i <= RouLedgerReadiness.MAX_RULES; i++) rules.add(rule("r" + i, "uid-" + i));
        var ledger = new InMemoryRouLedger();
        Answer answer = readiness(ledger, snapshot("CP", rules)).readiness(POLICY);
        assertEquals(State.UNKNOWN, answer.state());
        assertEquals(Reason.POLICY_TOO_LARGE, answer.reason());
        assertEquals(0, ledger.coverageSummaryCalls);
        assertOnlyStateAndReason(RouLedgerReadiness.render(answer));
    }

    @Test
    void theNumberOfLedgerReadsDoesNotDependOnTheNumberOfRules() {
        for (int count : new int[] {1, 7, 600}) {
            var ledger = new InMemoryRouLedger();
            List<Rule> rules = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                rules.add(rule("r" + i, "uid-" + i));
                days(ledger, "uid-" + i, START, 1 + i % 100, CoverageWord.COVERED);
            }
            Answer answer = readiness(ledger, snapshot("CP", rules)).readiness(POLICY);
            assertEquals(count, answer.rulesInPolicy());
            assertEquals(1, ledger.coverageSummaryCalls, "one grouped coverage read for " + count + " rules");
            assertEquals(1, ledger.usageCalls, "one usage read for " + count + " rules");
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theRenderedAnswerIsAClosedSetOfCountsAndWords() {
        var ledger = new InMemoryRouLedger();
        days(ledger, "uid-ready", START, 91, CoverageWord.COVERED);
        Map<String, Object> body = RouLedgerReadiness.render(readiness(ledger, snapshot("CP", List.of(rule("a", "uid-ready"), rule("b", "")))).readiness(POLICY));
        assertEquals(Set.of("state", "rulesInPolicy", "ready", "underObservation", "noCoveredDay", "noCoveredDayByLatestWord", "noLedgerDays", "notKeyed",
            "notKeyedReasons", "rulesSeenInLogs", "coveredDayThreshold", "newestLedgerDay", "countedWords"), body.keySet());
        assertEquals("KNOWN", body.get("state"));
        assertEquals(90, body.get("coveredDayThreshold"));
        assertEquals(List.of("COVERED"), body.get("countedWords"));
        assertEquals(START.plusDays(90).toString(), body.get("newestLedgerDay"));
        assertEquals(Set.of("PARTIAL_GATEWAYS", "NOT_LOGGED", "LOG_UNKNOWN", "RULE_CHANGED", "LOG_COUNTER_MISMATCH", "DEGRADED", "COUNTER_COVERED"),
            ((Map<String, Object>) body.get("noCoveredDayByLatestWord")).keySet());
        assertEquals(Set.of("NO_STABLE_KEY", "SHARED_KEY", "ASA_NOT_KEYED"), ((Map<String, Object>) body.get("notKeyedReasons")).keySet());
        String text = body.toString();
        assertFalse(text.contains("RULE-"), "no rule name");
        assertFalse(text.contains("uid-"), "no rule key");
        assertFalse(text.contains("FW-TANGO-04"), "no device name");
        assertTrue(body.values().stream().noneMatch(v -> v instanceof Instant));
    }

    private static void assertOnlyStateAndReason(Map<String, Object> body) {
        assertEquals(Set.of("state", "reason"), body.keySet(), "an UNKNOWN answer carries no count");
        assertEquals("UNKNOWN", body.get("state"));
    }
}
