package com.securityexpert.nexus.ui2.service.accesspath;

import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.ANSWERED;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.B02;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.BEHIND_SWITCH;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.B_ALLOW;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.CLIENT;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.SERVER;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.T04;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.T_ALLOW;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.T_CLEAN;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.bothPermit;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.pair;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.route;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.row;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore.PairOutcome;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;

/** The path check's outcomes and reasons on the real path engine over {@link PathCheckFixtures}. */
class PathComparatorTest {

    private final TopologyGraph graph = PathCheckFixtures.graph();
    private final Map<String, PathComparator.Firewall> firewalls = PathCheckFixtures.firewalls(graph);

    private PairOutcome compare(AccessPathStore.Pair pair) {
        PathResult result = PathCheckFixtures.path(graph, pair.sourceIp(), pair.destinationIp());
        return PathComparator.compare(pair, result, firewalls,
                PathComparator.correlate(List.of(pair), firewalls.values()), Instant.parse("2026-11-04T06:00:00Z"));
    }

    private static AccessPathStore.Pair open(String detail, List<AccessPathStore.RuleRow> rules) {
        return pair(1, CLIENT, SERVER, "OPEN_ROUTE", detail, rules);
    }

    @Test
    void theSameFirewallsRulesAndVerdictMatch() {
        PairOutcome o = compare(open(route(T04, B02), bothPermit()));
        assertEquals("MATCH", o.outcome());
        assertEquals("ALL_COMPARED_LEVELS_MATCH", o.reason());
        assertEquals(List.of("MATCH", "MATCH", "MATCH"), List.of(o.pathLevel(), o.ruleLevel(), o.verdictLevel()));
        assertTrue(o.overwatchDecided() && o.tufinDecided());
        assertNull(o.stopNextUnread());
        assertFalse(o.answerOld());
    }

    @Test
    void aDifferentVerdictSequenceOrRuleIsAMismatch() {
        PairOutcome verdict = compare(pair(1, CLIENT, SERVER, "BLOCKED", route(T04, B02), bothPermit()));
        assertEquals("MISMATCH", verdict.outcome());
        assertEquals("VERDICT_DIFFERS", verdict.reason());

        PairOutcome order = compare(open(route(B02, T04), bothPermit()));
        assertEquals("MISMATCH", order.outcome());
        assertEquals("HOP_SEQUENCE_DIFFERS", order.reason());

        PairOutcome missing = compare(open(route(T04), List.of(row(T04, T_ALLOW, "PERMITS"))));
        assertEquals("HOP_SEQUENCE_DIFFERS", missing.reason());

        PairOutcome rule = compare(open(route(T04, B02),
                List.of(row(T04, T_CLEAN, "PERMITS"), row(B02, B_ALLOW, "PERMITS"))));
        assertEquals("MISMATCH", rule.outcome());
        assertEquals("DECIDING_RULE_DIFFERS", rule.reason());
        assertEquals("MATCH", rule.pathLevel());

        PairOutcome action = compare(open(route(T04, B02),
                List.of(row(T04, T_ALLOW, "BLOCKS_REMAINING"), row(B02, B_ALLOW, "PERMITS"))));
        assertEquals("RULE_ACTION_DIFFERS", action.reason());
    }

    @Test
    void aFirewallThatNoRuleUidProvesIsNotEvaluableAndNeverJoinedByName() {
        // The Tufin names are the hostnames of Overwatch: that proves nothing.
        PairOutcome unknownUid = compare(open(route(T04, B02),
                List.of(row(T04, "uid-elsewhere", "PERMITS"), row(B02, B_ALLOW, "PERMITS"))));
        assertEquals("MATCH", unknownUid.outcome());
        assertEquals("VERDICT_MATCHES_SOME_LEVELS_NOT_EVALUABLE", unknownUid.reason());
        assertEquals("NOT_EVALUABLE", unknownUid.pathLevel());
        assertEquals("FIREWALL_NOT_CORRELATED", unknownUid.pathReason());
        assertEquals("FIREWALL_NOT_CORRELATED", unknownUid.ruleReason());

        PairOutcome noRules = compare(open(route(T04, B02), List.of(row(B02, B_ALLOW, "PERMITS"))));
        assertEquals("FIREWALL_HAS_NO_RULE_UID", noRules.pathReason());

        PairOutcome otherForm = compare(open(route(T04, B02),
                List.of(row(T04, "{" + T_ALLOW.toUpperCase(java.util.Locale.ROOT) + "}", "PERMITS"),
                        row(B02, B_ALLOW, "PERMITS"))));
        assertEquals("RULE_UID_FORM_DIFFERS", otherForm.pathReason(), "exact strings only, the difference is named");
    }

    @Test
    void aRuleTufinCannotNameIsNotEvaluable() {
        PairOutcome o = compare(open(route(T04, B02),
                List.of(row(T04, T_ALLOW, "BLOCKS_SERVICES"), row(B02, B_ALLOW, "PERMITS"))));
        assertEquals("MATCH", o.outcome());
        assertEquals("NOT_EVALUABLE", o.ruleLevel());
        assertEquals("TUFIN_NO_DECIDING_RULE", o.ruleReason());
    }

    @Test
    void aWalkThatStopsAtAnUnreadSwitchIsUndecidedNeverAMismatch() {
        PairOutcome o = compare(pair(1, CLIENT, BEHIND_SWITCH, "BLOCKED", route(T04), List.of(row(T04, T_ALLOW, "PERMITS"))));
        assertEquals("OVERWATCH_UNDECIDED", o.outcome());
        assertEquals("EXITS_KNOWN_TOPOLOGY", o.reason());
        assertEquals("dev-t04", o.stopDeviceId());
        assertEquals("physical", o.stopContext());
        assertEquals("YES", o.stopNextUnread());
        assertFalse(o.overwatchDecided());
        assertTrue(o.tufinDecided());
        assertEquals("NOT_EVALUABLE", o.verdictLevel());
    }

    @Test
    void eachWayTufinDoesNotDecideIsCountedAsItsOwnReason() {
        Map<AccessPathStore.Pair, String> cases = Map.of(
                pair(1, CLIENT, SERVER, "UNKNOWN", route(T04, B02), bothPermit()), "TUFIN_VERDICT_UNKNOWN",
                pair(2, CLIENT, SERVER, "NO_ROUTE", route(), List.of()), "TUFIN_NO_ROUTE",
                pair(3, CLIENT, SERVER, "OPEN_ROUTE", PathCheckFixtures.detail(true, List.of(Map.entry(T04, true))),
                        bothPermit()), "TUFIN_PATH_INCOMPLETE",
                new AccessPathStore.Pair(4, CLIENT, SERVER, "tcp:443", "FAILED", "TIMEOUT", "UNKNOWN", ANSWERED, null, 0, 0, 0,
                        List.of()), "TUFIN_READ_FAILED");
        cases.forEach((pair, reason) -> {
            PairOutcome o = compare(pair);
            assertEquals("TUFIN_UNDECIDED", o.outcome(), reason);
            assertEquals(reason, o.reason());
            assertTrue(o.overwatchDecided());
            assertFalse(o.tufinDecided());
        });
    }

    @Test
    void aTufinAnswerMoreThanADayOlderThanOurEvidenceIsMarkedNotDropped() {
        AccessPathStore.Pair old = new AccessPathStore.Pair(1, CLIENT, SERVER, "tcp:443", "DONE", null, "OPEN_ROUTE",
                Instant.parse("2026-11-03T05:59:00Z"), route(T04, B02), 2, 0, 0, bothPermit());
        PairOutcome o = compare(old);
        assertTrue(o.answerOld(), "the inventory was read 2026-11-04T06:00, more than a day later");
        assertEquals("MATCH", o.outcome());
        assertTrue(o.userRulesLeftOut());
    }

    @Test
    void twoNamesAreOneClusterOnlyWhenTufinShowsThemAsAlternatives() {
        var cluster = new PathComparator.Firewall("c:one|physical", true, "dev-t04", "physical", Map.of("r", T_ALLOW), null);
        List<AccessPathStore.RuleRow> rules = List.of(row("FW-ALPHA-01", T_ALLOW, "PERMITS"),
                row("FW-ALPHA-02", T_ALLOW, "PERMITS"));
        var alternatives = open(PathCheckFixtures.detail(false,
                List.of(Map.entry("FW-ALPHA-01", false), Map.entry("FW-ALPHA-02", false))), rules);
        assertEquals(Map.of("FW-ALPHA-01", "c:one|physical", "FW-ALPHA-02", "c:one|physical"),
                PathComparator.correlate(List.of(alternatives), List.of(cluster)).keyByName());

        var inSeries = open(route("FW-ALPHA-01", "FW-ALPHA-02"), rules);
        var none = PathComparator.correlate(List.of(inSeries), List.of(cluster));
        assertTrue(none.keyByName().isEmpty());
        assertEquals("FIREWALL_SEVERAL_CANDIDATES", none.reason("FW-ALPHA-01"));

        var twin = new PathComparator.Firewall("d:two|physical", false, "dev-b02", "physical", Map.of("r", T_ALLOW), null);
        assertEquals("FIREWALL_SEVERAL_CANDIDATES", PathComparator.correlate(
                List.of(open(route("FW-ALPHA-01"), rules.subList(0, 1))), List.of(cluster, twin)).reason("FW-ALPHA-01"));
    }
}
