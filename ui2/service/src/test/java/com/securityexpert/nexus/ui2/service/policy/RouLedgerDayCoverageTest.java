package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.GatewayCoverage;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.Result;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.RuleLogSetting;

/** ROU L5: the coverage key is the gateway identities the day's own rows carry; silence is UNKNOWN, never "no traffic". */
class RouLedgerDayCoverageTest {
    private static final Map<String, String> ALIASES = Map.of(
            "FW-TANGO-04", "dev-1", "FW-JULIET-06", "dev-2", "FW-BRAVO-02", "dev-3", "198.51.100.9", "dev-9");
    private static final Set<String> ENROLLED = Set.of("dev-1", "dev-2", "dev-3");
    private static final LocalDate DAY = LocalDate.parse("2026-11-30");

    private static Optional<String> alias(String value) {
        return Optional.ofNullable(ALIASES.get(value));
    }

    @Test
    void rowsFromTwoGatewaysCoverThoseTwoAndTheEnrolledThirdIsUnknown() {
        Result day = RouLedgerDayCoverage.derive(ENROLLED, List.of("FW-TANGO-04", "FW-JULIET-06"), RouLedgerDayCoverageTest::alias, true);
        assertEquals(GatewayCoverage.COVERED, day.byGateway().get("dev-1"));
        assertEquals(GatewayCoverage.COVERED, day.byGateway().get("dev-2"));
        assertEquals(GatewayCoverage.UNKNOWN, day.byGateway().get("dev-3"));
        assertEquals(List.of("dev-1", "dev-2"), day.coveredGateways());
    }

    @Test
    void anEnrolledGatewayWithNoRowsIsNeverNotSeenOrCoveredWithNoTraffic() {
        Result day = RouLedgerDayCoverage.derive(ENROLLED, List.of("FW-TANGO-04"), RouLedgerDayCoverageTest::alias, true);
        assertEquals(GatewayCoverage.UNKNOWN, day.byGateway().get("dev-3"));
        assertFalse(day.isCovered("dev-3"));
        // the only coverage words are COVERED and UNKNOWN: no "covered with zero traffic" and no NOT_SEEN exist for a gateway
        assertEquals(Set.of("COVERED", "UNKNOWN"), Set.of(GatewayCoverage.values()[0].name(), GatewayCoverage.values()[1].name()));
        assertEquals(2, GatewayCoverage.values().length);
        // a rule enforced on the silent gateway is PARTIAL_GATEWAYS (not counted toward D1), never COVERED
        CoverageRow row = RouLedgerDayCoverage.ruleDay(day, "rule-1", DAY, Set.of("dev-1", "dev-3"), RuleLogSetting.LOGGED, false, false,
                SnapshotBasis.SNAPSHOT_IN_FORCE);
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, row.word());
        assertEquals(1, row.missingGateways());
        assertNotEquals(CoverageWord.COVERED, row.word());
    }

    @Test
    void anUnreadableLogCoversNoGatewayEvenWhenValuesWereSeen() {
        Result day = RouLedgerDayCoverage.derive(ENROLLED, List.of("FW-TANGO-04", "FW-JULIET-06"), RouLedgerDayCoverageTest::alias, false);
        assertFalse(day.readable());
        assertTrue(day.coveredGateways().isEmpty());
        assertEquals(Set.of(GatewayCoverage.UNKNOWN), Set.copyOf(day.byGateway().values()));
        assertEquals(ENROLLED, day.byGateway().keySet());
    }

    @Test
    void aValueWithoutAnAliasOrWithANotEnrolledDeviceCoversNothingAndIsOnlyCounted() {
        Result day = RouLedgerDayCoverage.derive(ENROLLED, List.of("fw-tango-04", " FW-TANGO-04", "198.51.100.9", "FW-BRAVO-02"),
                RouLedgerDayCoverageTest::alias, true);
        assertEquals(List.of("dev-3"), day.coveredGateways());
        assertEquals(2, day.unresolvedValues()); // exact equality: case and whitespace variants do not resolve
        assertEquals(1, day.notEnrolledValues());
        assertFalse(day.byGateway().containsKey("dev-9"));
    }

    @Test
    void aRowWithNoGatewayValueDoesNotThrowAndCountsAsOneUnresolvedValue() {
        java.util.List<String> values = new java.util.ArrayList<>(java.util.Arrays.asList("FW-TANGO-04", null, null));
        Result day = RouLedgerDayCoverage.derive(ENROLLED, values, RouLedgerDayCoverageTest::alias, true);
        assertEquals(List.of("dev-1"), day.coveredGateways());
        assertEquals(1, day.unresolvedValues());
        assertEquals(0, day.notEnrolledValues());
    }

    @Test
    void ruleDayWordsFollowTheContract() {
        Result day = RouLedgerDayCoverage.derive(ENROLLED, List.of("FW-TANGO-04", "FW-JULIET-06"), RouLedgerDayCoverageTest::alias, true);
        Set<String> enforcing = Set.of("dev-1", "dev-2");
        assertEquals(CoverageWord.COVERED, word(day, enforcing, RuleLogSetting.LOGGED, false, false));
        assertEquals(CoverageWord.NOT_LOGGED, word(day, enforcing, RuleLogSetting.OFF, false, false));
        assertEquals(CoverageWord.LOG_UNKNOWN, word(day, enforcing, RuleLogSetting.UNKNOWN, false, false));
        assertEquals(CoverageWord.RULE_CHANGED, word(day, enforcing, RuleLogSetting.LOGGED, true, false));
        assertEquals(CoverageWord.DEGRADED, word(day, enforcing, RuleLogSetting.LOGGED, false, true));
        assertEquals(CoverageWord.LOG_UNKNOWN, word(day, Set.of(), RuleLogSetting.LOGGED, false, false));
    }

    private static CoverageWord word(Result day, Set<String> enforcing, RuleLogSetting log, boolean changed, boolean unattributable) {
        return RouLedgerDayCoverage.ruleDay(day, "rule-1", DAY, enforcing, log, changed, unattributable, SnapshotBasis.SNAPSHOT_IN_FORCE).word();
    }
}
