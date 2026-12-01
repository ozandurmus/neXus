package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.time.LocalDate;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageEngine.DayEvidence;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageEngine.RuleFacts;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageEngine.Verdict;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.RuleLogSetting;

/**
 * Step L6, the pure engine: one coverage word per rule-day, the pinned precedence, and the acceptance rules ROU-L4 (COVERED
 * only when every condition holds; a missing gateway is PARTIAL_GATEWAYS) and ROU-L5 (a rule that does not log, or whose log
 * setting is unknown, never counts and is never COVERED). Synthetic device ids only.
 */
class RouCoverageEngineTest {
    private static final Set<String> TWO = Set.of("dev-1", "dev-2");
    private static final DayEvidence BOTH = DayEvidence.of(List.of(List.of("dev-1"), List.of("dev-2")), Map.of());

    private static Verdict word(RuleLogSetting log, Set<String> enforcing, boolean changed, DayEvidence day) {
        return RouCoverageEngine.evaluate(new RuleFacts(log, enforcing, changed), day);
    }

    // ---------------------------------------------------------------------------------------------- the six words

    @Test
    void coveredWhenTheRuleLogsIsUnchangedEveryEnforcingGatewayIsCoveredAndNothingIsUnattributable() {
        assertEquals(new Verdict(CoverageWord.COVERED, 0), word(RuleLogSetting.LOGGED, TWO, false, BOTH));
    }

    @Test
    void notLoggedWhenTheLogSettingIsOff() {
        assertEquals(new Verdict(CoverageWord.NOT_LOGGED, 0), word(RuleLogSetting.OFF, TWO, false, BOTH));
    }

    @Test
    void logUnknownWhenTheLogSettingIsUnknown() {
        assertEquals(new Verdict(CoverageWord.LOG_UNKNOWN, 0), word(RuleLogSetting.UNKNOWN, TWO, false, BOTH));
    }

    @Test
    void ruleChangedWhenTheRuleWasAddedOrModifiedInsideTheDay() {
        assertEquals(new Verdict(CoverageWord.RULE_CHANGED, 0), word(RuleLogSetting.LOGGED, TWO, true, BOTH));
    }

    @Test
    void partialGatewaysCarriesTheMissingCount() {
        var oneOnly = DayEvidence.of(List.of(List.of("dev-1")), Map.of());
        assertEquals(new Verdict(CoverageWord.PARTIAL_GATEWAYS, 1), word(RuleLogSetting.LOGGED, TWO, false, oneOnly));
        var none = DayEvidence.of(List.of(), Map.of());
        assertEquals(new Verdict(CoverageWord.PARTIAL_GATEWAYS, 2), word(RuleLogSetting.LOGGED, TWO, false, none), "a day with no upload covers nothing");
    }

    @Test
    void degradedWhenAnEnforcingGatewayHasUnattributableRows() {
        var degraded = DayEvidence.of(List.of(List.of("dev-1", "dev-2")), Map.of("dev-2", 3L));
        assertEquals(new Verdict(CoverageWord.DEGRADED, 0), word(RuleLogSetting.LOGGED, TWO, false, degraded));
        // unattributable rows on a gateway the rule is not enforced on do not degrade this rule
        var elsewhere = DayEvidence.of(List.of(List.of("dev-1", "dev-2", "dev-3")), Map.of("dev-3", 9L));
        assertEquals(CoverageWord.COVERED, word(RuleLogSetting.LOGGED, TWO, false, elsewhere).word());
    }

    // ---------------------------------------------------------------------------------------------- precedence

    @Test
    void thePrecedenceIsNotLoggedLogUnknownRuleChangedPartialDegradedCovered() {
        var partialAndDegraded = DayEvidence.of(List.of(List.of("dev-1")), Map.of("dev-1", 5L));
        // everything fails at once: the rule-level cause named first wins
        assertEquals(CoverageWord.NOT_LOGGED, word(RuleLogSetting.OFF, TWO, true, partialAndDegraded).word());
        assertEquals(CoverageWord.LOG_UNKNOWN, word(RuleLogSetting.UNKNOWN, TWO, true, partialAndDegraded).word());
        assertEquals(CoverageWord.RULE_CHANGED, word(RuleLogSetting.LOGGED, TWO, true, partialAndDegraded).word());
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, word(RuleLogSetting.LOGGED, TWO, false, partialAndDegraded).word());
        var degradedOnly = DayEvidence.of(List.of(List.of("dev-1", "dev-2")), Map.of("dev-1", 5L));
        assertEquals(CoverageWord.DEGRADED, word(RuleLogSetting.LOGGED, TWO, false, degradedOnly).word());
        assertEquals(CoverageWord.COVERED, word(RuleLogSetting.LOGGED, TWO, false, BOTH).word());
        // OFF beats UNKNOWN is not testable (one setting), but a changed rule that does not log is NOT_LOGGED, not RULE_CHANGED
        assertEquals(CoverageWord.NOT_LOGGED, word(RuleLogSetting.OFF, TWO, true, BOTH).word());
        assertEquals(CoverageWord.LOG_UNKNOWN, word(RuleLogSetting.UNKNOWN, TWO, true, BOTH).word());
    }

    @Test
    void aRuleWithNoKnownEnforcingGatewayIsLogUnknownNeverVacuouslyCovered() {
        assertEquals(new Verdict(CoverageWord.LOG_UNKNOWN, 0), word(RuleLogSetting.LOGGED, Set.of(), false, BOTH));
        assertEquals(CoverageWord.RULE_CHANGED, word(RuleLogSetting.LOGGED, Set.of(), true, BOTH).word(), "RULE_CHANGED ranks above the empty-gateway case");
    }

    @Test
    void theEngineAndTheL5RuleDayHelperAgreeOnEveryCombination() {
        var days = List.of(BOTH, DayEvidence.of(List.of(List.of("dev-1")), Map.of()), DayEvidence.of(List.of(), Map.of()),
            DayEvidence.of(List.of(List.of("dev-1", "dev-2")), Map.of("dev-1", 1L)), DayEvidence.of(List.of(List.of("dev-1")), Map.of("dev-1", 1L)));
        for (RuleLogSetting log : RuleLogSetting.values()) {
            for (Set<String> enforcing : List.of(TWO, Set.<String>of(), Set.of("dev-1"))) {
                for (boolean changed : new boolean[] {false, true}) {
                    for (DayEvidence day : days) {
                        // the L5 helper reads a Result: rebuild it from the same covered set so both see the same day
                        var result = RouLedgerDayCoverage.derive(Set.of("dev-1", "dev-2"), day.coveredGateways(), Optional::of, true);
                        boolean unattributable = enforcing.stream().anyMatch(g -> day.unattributableByGateway().getOrDefault(g, 0L) > 0);
                        var row = RouLedgerDayCoverage.ruleDay(result, "k", LocalDate.parse("2026-11-30"), enforcing, log, changed, unattributable,
                            SnapshotBasis.SNAPSHOT_IN_FORCE);
                        assertEquals(row.word(), word(log, enforcing, changed, day).word(),
                            log + " " + enforcing + " changed=" + changed + " " + day);
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- ROU-L4 / ROU-L5

    @Test
    void rouL4AMissingGatewayIsPartialGatewaysAndNeverCovered() {
        for (int missing = 1; missing <= 2; missing++) {
            var day = DayEvidence.of(List.of(missing == 1 ? List.of("dev-1") : List.<String>of()), Map.of());
            Verdict verdict = word(RuleLogSetting.LOGGED, TWO, false, day);
            assertEquals(CoverageWord.PARTIAL_GATEWAYS, verdict.word());
            assertEquals(missing, verdict.missingGateways());
            assertNotEquals(CoverageWord.COVERED, verdict.word());
        }
        // a gateway that appears in no upload is missing even when other gateways have rows (silence is UNKNOWN, not "no traffic")
        var day = DayEvidence.of(List.of(List.of("dev-1")), Map.of());
        assertFalse(RouCoverageEngine.evaluate(new RuleFacts(RuleLogSetting.LOGGED, Set.of("dev-2"), false), day).word() == CoverageWord.COVERED);
    }

    @Test
    void rouL4CoveredNeedsEveryConditionAtOnce() {
        int covered = 0;
        for (RuleLogSetting log : RuleLogSetting.values()) {
            for (boolean changed : new boolean[] {false, true}) {
                for (boolean allCovered : new boolean[] {false, true}) {
                    for (boolean clean : new boolean[] {false, true}) {
                        var day = DayEvidence.of(List.of(allCovered ? List.of("dev-1", "dev-2") : List.of("dev-1")),
                            clean ? Map.<String, Long>of() : Map.of("dev-1", 1L));
                        boolean isCovered = word(log, TWO, changed, day).word() == CoverageWord.COVERED;
                        assertEquals(log == RuleLogSetting.LOGGED && !changed && allCovered && clean, isCovered,
                            log + " changed=" + changed + " allCovered=" + allCovered + " clean=" + clean);
                        if (isCovered) covered++;
                    }
                }
            }
        }
        assertEquals(1, covered);
    }

    @Test
    void rouL5ARuleThatDoesNotLogOrWhoseSettingIsUnknownIsNeverCoveredWhateverElseHolds() {
        for (RuleLogSetting log : List.of(RuleLogSetting.OFF, RuleLogSetting.UNKNOWN)) {
            Verdict verdict = word(log, TWO, false, BOTH);
            assertNotEquals(CoverageWord.COVERED, verdict.word());
            assertEquals(log == RuleLogSetting.OFF ? CoverageWord.NOT_LOGGED : CoverageWord.LOG_UNKNOWN, verdict.word());
        }
    }

    @Test
    void theCounterWordsAreNeverProducedHere() {
        EnumSet<CoverageWord> produced = EnumSet.noneOf(CoverageWord.class);
        for (RuleLogSetting log : RuleLogSetting.values()) {
            for (Set<String> enforcing : List.of(TWO, Set.<String>of())) {
                for (boolean changed : new boolean[] {false, true}) {
                    for (DayEvidence day : List.of(BOTH, DayEvidence.of(List.of(), Map.of()),
                        DayEvidence.of(List.of(List.of("dev-1", "dev-2")), Map.of("dev-1", 1L)))) {
                        produced.add(word(log, enforcing, changed, day).word());
                    }
                }
            }
        }
        assertEquals(EnumSet.of(CoverageWord.COVERED, CoverageWord.PARTIAL_GATEWAYS, CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN,
            CoverageWord.RULE_CHANGED, CoverageWord.DEGRADED), produced);
    }
}
