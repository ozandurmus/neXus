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
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;

/** The path check's outcomes and reasons on the real path engine over {@link PathCheckFixtures}. */
class PathComparatorTest {

    private final TopologyGraph graph = PathCheckFixtures.graph();
    private final Map<String, PathComparator.Firewall> firewalls = PathCheckFixtures.firewalls(graph);

    private PairOutcome compare(AccessPathStore.Pair pair) {
        PathResult result = PathCheckFixtures.path(graph, pair.sourceIp(), pair.destinationIp());
        return PathComparator.compare(pair, result, graph, firewalls,
                PathComparator.correlate(List.of(pair), firewalls.values()), Instant.parse("2026-11-04T06:00:00Z"),
                node -> java.util.Optional.empty());
    }

    private static AccessPathStore.Pair open(String detail, List<AccessPathStore.RuleRow> rules) {
        return pair(1, CLIENT, SERVER, "OPEN_ROUTE", detail, rules);
    }

    @Test
    void aMatchedRuleOfAPolicyTiedByAVirtualSystemsNameSaysSo() {
        AccessPathStore.Pair pair = open(route(T04, B02), bothPermit());
        PathResult result = PathCheckFixtures.path(graph, pair.sourceIp(), pair.destinationIp());
        var tied = result.branches().stream().map(b -> new PathResult.Branch(b.branchId(), b.verdict(), b.reason(),
                b.termination(), b.hops().stream().map(h -> new PathResult.Hop(h.index(), h.nodeId(), h.nodeKind(),
                        h.vendor(), h.context(), h.routingTable(), h.deviceId(), h.ingress(), h.egress(), h.packetIn(),
                        h.packetOut(), h.route(), h.nat(), h.security(), h.postNatSecurity(), h.policyStale(),
                        h.policyCollectedAt(), h.ownVerdict(), h.verdict(), h.reason(), h.reasons(), h.caveats(),
                        List.of(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME), h.flags(), h.skippedExpired(),
                        h.routingUnit(), h.fabricContracts())).toList(),
                b.returnPath(), b.caveats(), b.warnings(), b.blockingHopIndex())).toList();
        var byName = new PathResult(result.query(), result.topologySnapshotId(), result.computedAt(), result.verdict(),
                result.reason(), result.plain(), result.caveats(), result.warnings(), result.ingress(), tied,
                result.ecmpTruncated(), result.asymmetric(), result.blockingHop(), result.executiveSummary(),
                result.limitations());

        PairOutcome o = PathComparator.compare(pair, byName, graph, firewalls,
                PathComparator.correlate(List.of(pair), firewalls.values()), Instant.parse("2026-11-04T06:00:00Z"),
                node -> java.util.Optional.empty());

        assertEquals("MATCH", o.outcome());
        assertEquals("ALL_COMPARED_LEVELS_MATCH", o.reason());
        assertEquals("MATCH", o.ruleLevel());
        assertEquals("POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME", o.ruleReason());
        assertNull(compare(pair).ruleReason(), "a policy tied by device says nothing");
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
    void ruleIdsInTufinsSpellingCorrelateAndMatchTheDecidingRule() {
        Map<String, String> ids = Map.of(T_ALLOW, "ad730063-1111-4bbb-8ccc-0000000000a1", B_ALLOW,
                "ad730063-2222-4bbb-8ccc-0000000000b2");
        List<AccessPathStore.RuleRow> rows = List.of(row(T04, "{AD730063-1111-4BBB-8CCC-0000000000A1}", "PERMITS"),
                row(B02, "{AD730063-2222-4BBB-8CCC-0000000000B2}", "PERMITS"));
        PairOutcome o = compareWith(open(route(T04, B02), rows), false, ids);
        assertEquals("ALL_COMPARED_LEVELS_MATCH", o.reason());
    }

    @Test
    void aPaloAltoFirewallIsCorrelatedAndComparedByRuleNames() {
        Map<String, String> names = Map.of(T_ALLOW, "allow-t", B_ALLOW, "allow-b");
        PairOutcome o = compareWith(open(route(T04, B02),
                List.of(panRow(T04, "allow-t"), panRow(B02, "allow-b"))), true, names);
        assertEquals("ALL_COMPARED_LEVELS_MATCH", o.reason());

        PairOutcome other = compareWith(open(route(T04, B02),
                List.of(panRow(T04, "another"), panRow(B02, "allow-b"))), true, names);
        assertEquals("FIREWALL_NOT_CORRELATED", other.pathReason());
    }

    /** A Palo Alto row: Tufin's id is not the firewall's. */
    private static AccessPathStore.RuleRow panRow(String firewall, String ruleName) {
        return new AccessPathStore.RuleRow(firewall, "Paloalto", "NOTE", "1", ruleName, "foreign-" + ruleName, "[]", false,
                "[]", false, "[]", false, "[{\"name\":\"Any\",\"type\":null}]", "allow", "Network", "PERMITS", false,
                null, null, null);
    }

    /** The fixture firewalls with their rule keys renamed by {@code keys}. */
    private PairOutcome compareWith(AccessPathStore.Pair pair, boolean paloAlto, Map<String, String> keys) {
        Map<String, PathComparator.Firewall> renamed = new java.util.LinkedHashMap<>();
        firewalls.forEach((node, f) -> {
            Map<String, String> of = new java.util.LinkedHashMap<>();
            f.ruleKeyByRuleId().forEach((id, key) -> of.put(id, keys.getOrDefault(key, key)));
            renamed.put(node, new PathComparator.Firewall(f.key(), f.cluster(), f.deviceId(), f.context(), paloAlto, of,
                    f.routesAt()));
        });
        PathResult result = PathCheckFixtures.path(graph, pair.sourceIp(), pair.destinationIp());
        return PathComparator.compare(pair, result, graph, renamed,
                PathComparator.correlate(List.of(pair), renamed.values()), Instant.parse("2026-11-04T06:00:00Z"),
                node -> java.util.Optional.empty());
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
    void aWalkThatStopsAtALoadBalancerNeverNamesItAsASwitchOrFirewall() {
        AccessPathStore.Pair pair = pair(1, CLIENT, BEHIND_SWITCH, "BLOCKED", route(T04),
                List.of(row(T04, T_ALLOW, "PERMITS")));
        PathResult result = PathCheckFixtures.path(graph, pair.sourceIp(), pair.destinationIp());
        var balanced = result.branches().stream().map(b -> new PathResult.Branch(b.branchId(), b.verdict(), b.reason(),
                b.termination(), b.hops().stream().map(h -> new PathResult.Hop(h.index(), "tn-lb-01", "LOAD_BALANCER",
                        "f5_bigip", h.context(), h.routingTable(), h.deviceId(), h.ingress(), h.egress(), h.packetIn(),
                        h.packetOut(), h.route(), h.nat(), h.security(), h.postNatSecurity(), h.policyStale(),
                        h.policyCollectedAt(), h.ownVerdict(), h.verdict(), h.reason(), h.reasons(), h.caveats(),
                        h.notes(), h.flags(), h.skippedExpired(), h.routingUnit(), h.fabricContracts())).toList(),
                b.returnPath(), b.caveats(), b.warnings(), b.blockingHopIndex())).toList();
        var through = new PathResult(result.query(), result.topologySnapshotId(), result.computedAt(), result.verdict(),
                result.reason(), result.plain(), result.caveats(), result.warnings(), result.ingress(), balanced,
                result.ecmpTruncated(), result.asymmetric(), result.blockingHop(), result.executiveSummary(),
                result.limitations());

        PairOutcome o = PathComparator.compare(pair, through, graph, firewalls,
                PathComparator.correlate(List.of(pair), firewalls.values()), Instant.parse("2026-11-04T06:00:00Z"),
                node -> java.util.Optional.empty());

        assertEquals("OVERWATCH_UNDECIDED", o.outcome());
        assertEquals("EXITS_KNOWN_TOPOLOGY", o.reason());
        assertNull(o.stopNodeKind(), "the stored kinds have no load balancer: none is better than a wrong one");
        assertNull(o.stopDeviceId());
        assertEquals("YES", o.stopNextUnread());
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
        var cluster = new PathComparator.Firewall("c:one|physical", true, "dev-t04", "physical", false,
                Map.of("r", T_ALLOW), null);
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

        var twin = new PathComparator.Firewall("d:two|physical", false, "dev-b02", "physical", false,
                Map.of("r", T_ALLOW), null);
        assertEquals("FIREWALL_SEVERAL_CANDIDATES", PathComparator.correlate(
                List.of(open(route("FW-ALPHA-01"), rules.subList(0, 1))), List.of(cluster, twin)).reason("FW-ALPHA-01"));
    }
}
