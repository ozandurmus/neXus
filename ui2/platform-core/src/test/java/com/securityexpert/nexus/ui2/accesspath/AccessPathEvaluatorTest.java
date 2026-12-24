package com.securityexpert.nexus.ui2.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.FirewallVerdict;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Role;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.RouteVerdict;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.UnknownReason;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Verdict;

class AccessPathEvaluatorTest {

    private static final String SERVERS = "NET-SERVERS";

    // ------------------------------------------------------------------ builders

    private static PathAnswer.Rule rule(String number, List<String> sources, List<String> services, String action, List<String> users) {
        return new PathAnswer.Rule(number, "uid-" + number, "rule-" + number, sources, false, List.of("198.51.100.20"), false,
                services, false, List.of("Any"), users, List.of(), action);
    }

    private static PathAnswer.Rule rule(String number, String source, String service, String action) {
        return rule(number, List.of(source), List.of(service), action, List.of("Any"));
    }

    private static PathAnswer.Rule permitAll(String number) {
        return rule(number, "Any", "Any", "Accept");
    }

    private static PathAnswer.Rule denyAll(String number) {
        return rule(number, "Any", "Any", "Drop");
    }

    private static PathAnswer.RuleList rules(String name, PathAnswer.Rule... rules) {
        return new PathAnswer.RuleList(name, Arrays.asList(rules));
    }

    private static List<PathAnswer.NextHop> to(String... names) {
        return Arrays.stream(names).map(n -> new PathAnswer.NextHop(n, List.of("inside"))).toList();
    }

    private static PathAnswer.Device hop(String name, String type, String... next) {
        return new PathAnswer.Device(name, type, "Synthetic", List.of(), to(next), List.of());
    }

    private static PathAnswer.Device firewall(String name, List<String> next, PathAnswer.RuleList... lists) {
        return new PathAnswer.Device(name, "mgmt", "Checkpoint", List.of("outside"), to(next.toArray(String[]::new)),
                Arrays.asList(lists));
    }

    private static PathAnswer answer(PathAnswer.Device... devices) {
        return new PathAnswer(Arrays.asList(devices));
    }

    private static PairEvaluation evaluate(PathAnswer.Device... devices) {
        return AccessPathEvaluator.evaluate(answer(devices), SourceTypes.NONE);
    }

    private static SourceTypes types(Map<String, String> byName) {
        return (firewall, name) -> Optional.ofNullable(byName.get(name));
    }

    // ------------------------------------------------------------------ routes

    @Test
    void twoEntryRoutesAreJudgedSeparatelyAndOneOpenRouteKeepsThePairOpen() {
        PairEvaluation e = evaluate(hop("RTR-ALFA-01", "router", "FW-TANGO-04"), hop("RTR-ALFA-02", "router", "FW-JULIET-06"),
                firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", denyAll("9"))),
                firewall("FW-JULIET-06", List.of(SERVERS), rules("Network", permitAll("1"))));
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
        assertEquals(List.of(RouteVerdict.BLOCKED, RouteVerdict.OPEN), e.routes().stream().map(r -> r.verdict()).toList());
        assertEquals(List.of("FW-TANGO-04"), e.blockingFirewalls());
    }

    @Test
    void aDeadEndIsNotARoute() {
        PairEvaluation e = evaluate(hop("RTR-ALFA-01", "router", "FW-TANGO-04"), hop("RTR-ALFA-09", "router"),
                firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", denyAll("9"))));
        assertEquals(1, e.routes().size());
        assertEquals(Verdict.BLOCKED, e.verdict());
    }

    @Test
    void anEmptyAnswerHasNoRoute() {
        assertEquals(Verdict.NO_ROUTE, evaluate().verdict());
    }

    @Test
    void oneBlockingOfTwoMandatoryFirewallsBlocksAndTheOtherOnesRulesAreNotes() {
        PairEvaluation e = evaluate(hop("RTR-ALFA-01", "router", "FW-TANGO-04"),
                firewall("FW-TANGO-04", List.of("FW-JULIET-06"), rules("Network", permitAll("1"))),
                firewall("FW-JULIET-06", List.of(SERVERS), rules("Network", denyAll("9"))));
        assertEquals(Verdict.BLOCKED, e.verdict());
        assertEquals(List.of("FW-JULIET-06"), e.blockingFirewalls());
        assertTrue(e.routes().get(0).firewalls().stream().allMatch(f -> f.mandatory()));
        assertEquals(List.of(Role.NOTE, Role.BLOCKING), e.rules().stream().map(r -> r.role()).toList());
    }

    @Test
    void membersOfARedundantPairAreAlternatives() {
        PathAnswer.Device router = hop("RTR-ALFA-01", "router", "FW-TANGO-04", "FW-TANGO-05");
        PairEvaluation one = evaluate(router, firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", denyAll("9"))),
                firewall("FW-TANGO-05", List.of(SERVERS), rules("Network", permitAll("1"))));
        assertEquals(Verdict.OPEN_ROUTE, one.verdict());
        assertTrue(one.routes().get(0).firewalls().stream().noneMatch(f -> f.mandatory()));
        PairEvaluation both = evaluate(router, firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", denyAll("9"))),
                firewall("FW-TANGO-05", List.of(SERVERS), rules("Network", denyAll("9"))));
        assertEquals(Verdict.BLOCKED, both.verdict());
    }

    @Test
    void onlyDevicesOfTypeMgmtAreFirewalls() {
        PathAnswer.Device fabric = new PathAnswer.Device("FAB-ECHO-01", "aci", "Synthetic", List.of(), to("FW-TANGO-04"),
                List.of(rules("contract", denyAll("1"))));
        PairEvaluation e = evaluate(fabric, firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", permitAll("1"))));
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
        assertEquals(2, e.routes().get(0).hops().size());
        assertEquals(List.of("FW-TANGO-04"), e.rules().stream().map(r -> r.firewall()).toList());
    }

    // ------------------------------------------------------------------ rule lists

    @Test
    void everyRuleListOfAFirewallMustPermit() {
        PairEvaluation e = evaluate(firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", permitAll("1")),
                rules("Application", denyAll("2"))));
        assertEquals(Verdict.BLOCKED, e.verdict());
        assertEquals(FirewallVerdict.BLOCKS, e.routes().get(0).firewalls().get(0).verdict());
    }

    @Test
    void rulesBelowAFullAnyRuleAreNotReached() {
        PairEvaluation e = evaluate(firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", permitAll("1"), denyAll("2"))));
        assertEquals(List.of("1"), e.rules().stream().map(r -> r.ruleNumber()).toList());
    }

    @Test
    void allAndAnyIpv4MeanEverythingAndANamedGroupDoesNot() {
        for (String all : List.of("All", "any", "Any (ipv4)")) {
            PairEvaluation e = evaluate(firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", rule("1", "Any", all, "Accept"))));
            assertEquals(FirewallVerdict.PERMITS_ALL, e.routes().get(0).firewalls().get(0).verdict(), all);
        }
        PairEvaluation group = evaluate(firewall("FW-TANGO-04", List.of(SERVERS),
                rules("Network", rule("1", "Any", "TCP_All_Synthetic", "Accept"))));
        assertEquals(FirewallVerdict.PERMITS_SPECIFIC, group.routes().get(0).firewalls().get(0).verdict());
        assertEquals("TCP_All_Synthetic", group.rules().get(0).services().get(0).name());
    }

    @Test
    void aFirewallWithoutRulesLeavesThePairUnknownAndNeverBlocked() {
        PairEvaluation e = evaluate(firewall("FW-TANGO-04", List.of(SERVERS)));
        assertEquals(Verdict.UNKNOWN, e.verdict());
        assertEquals(UnknownReason.NO_RULES, e.routes().get(0).firewalls().get(0).unknownReason());
        assertTrue(e.blockingFirewalls().isEmpty());
    }

    @Test
    void anUnrecognisedActionIsUnknown() {
        PairEvaluation e = evaluate(firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", rule("1", "Any", "Any", "Ask"))));
        assertEquals(Verdict.UNKNOWN, e.verdict());
    }

    // ------------------------------------------------------------------ user rules

    @Test
    void aRuleWithUsersIsLeftOutOnEveryVendor() {
        PathAnswer.Device cisco = new PathAnswer.Device("FW-KILO-01", "mgmt", "Cisco", List.of("outside"), to(SERVERS),
                List.of(rules("outside_in", rule("1", List.of("Any"), List.of("Any"), "permit", List.of("GRP-USERS-SYNTH")),
                        rule("2", "Any", "Any", "deny"))));
        PairEvaluation e = evaluate(cisco);
        assertEquals(1, e.excludedUserRules());
        assertEquals(Verdict.BLOCKED, e.verdict());
    }

    @Test
    void aCheckPointRuleWithAnAccessRoleOnlyInItsSourceIsLeftOut() {
        PairEvaluation e = AccessPathEvaluator.evaluate(answer(firewall("FW-TANGO-04", List.of(SERVERS),
                rules("Network", rule("1", "Synthetic-Staff", "Any", "Accept"), denyAll("2")))),
                types(Map.of("Synthetic-Staff", "access-role")));
        assertEquals(1, e.excludedUserRules());
        assertEquals(Verdict.BLOCKED, e.verdict());
        assertEquals(List.of("2"), e.rules().stream().map(r -> r.ruleNumber()).toList());
    }

    @Test
    void aCheckPointRuleMixingAnAccessRoleAndAnAddressIsLeftOut() {
        PairEvaluation e = AccessPathEvaluator.evaluate(answer(firewall("FW-TANGO-04", List.of(SERVERS), rules("Network",
                rule("1", List.of("Synthetic-Staff", "192.0.2.10"), List.of("Any"), "Accept", List.of("Any")), denyAll("2")))),
                types(Map.of("Synthetic-Staff", "access-role")));
        assertEquals(1, e.excludedUserRules());
        assertEquals(Verdict.BLOCKED, e.verdict());
    }

    @Test
    void aNamePrefixIsNotProofAndAnUnknownNameIsMarked() {
        PairEvaluation e = evaluate(firewall("FW-TANGO-04", List.of(SERVERS),
                rules("Network", rule("1", "AR-Synthetic", "Any", "Accept"))));
        assertEquals(0, e.excludedUserRules());
        assertEquals(1, e.unverifiedSourceRules());
        assertTrue(e.rules().get(0).sourceTypeNotVerified());
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
    }

    // ------------------------------------------------------------------ Cisco lists

    @Test
    void aCiscoListOfAnotherInterfaceIsLeftOutAndCounted() {
        PathAnswer.Device asa = new PathAnswer.Device("FW-KILO-01", "mgmt", "Cisco", List.of("outside"), to(SERVERS),
                List.of(rules("outside_in", permitAll("1")), rules("dmz_out", denyAll("2")), rules("inside_out", permitAll("3"))));
        PairEvaluation e = evaluate(asa);
        assertEquals(1, e.ciscoListsIgnored());
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
        assertFalse(e.rules().stream().anyMatch(r -> r.listName().equals("dmz_out")));
    }

    // ------------------------------------------------------------------ one protocol and port

    private static PairEvaluation port(RuleDetails details, PathAnswer.RuleList list) {
        return AccessPathEvaluator.evaluate(answer(firewall("FW-TANGO-04", List.of(SERVERS), list)), SourceTypes.NONE, details,
                "tcp:443");
    }

    @Test
    void forOnePortTheFirstMatchingRuleDecides() {
        PairEvaluation denied = port(RuleDetails.NOT_OFFERED,
                rules("Network", rule("1", "Any", "https", "Drop"), permitAll("2")));
        assertEquals(Verdict.BLOCKED, denied.verdict());
        assertEquals(List.of("1"), denied.rules().stream().map(r -> r.ruleNumber()).toList());
        PairEvaluation permitted = port(RuleDetails.NOT_OFFERED,
                rules("Network", rule("1", "Any", "https", "Accept"), denyAll("2")));
        assertEquals(Verdict.OPEN_ROUTE, permitted.verdict());
        assertEquals(FirewallVerdict.PERMITS_SPECIFIC, permitted.routes().get(0).firewalls().get(0).verdict());
        assertEquals(List.of("1"), permitted.rules().stream().map(r -> r.ruleNumber()).toList());
    }

    // ------------------------------------------------------------------ rule detail

    private static RuleDetails.Detail detail(String number, boolean forUsers, RuleDetails.Unreadable unreadable) {
        return new RuleDetails.Detail(number, "77", false, false, false, RuleDetails.Members.NONE, RuleDetails.Members.NONE,
                RuleDetails.Members.NONE, forUsers, unreadable);
    }

    private static RuleDetails details(Map<String, RuleDetails.Detail> byUid) {
        return (device, rule) -> Optional.of(byUid.getOrDefault(rule.uid(), detail(rule.number(), false, null)));
    }

    @Test
    void anUnreadablePermitLeavesThePairUnknownAndNeverOpen() {
        for (RuleDetails.Unreadable why : RuleDetails.Unreadable.values()) {
            PairEvaluation e = port(details(Map.of("uid-1", detail("1", false, why))),
                    rules("Network", rule("1", "Any", "https", "Accept"), denyAll("2")));
            assertEquals(Verdict.UNKNOWN, e.verdict(), why.name());
            assertEquals(why.name(), e.routes().get(0).firewalls().get(0).unknownReason().name());
            assertTrue(e.blockingFirewalls().isEmpty());
        }
    }

    @Test
    void anUnreadablePermitOnOneMemberOfAPairIsNotHiddenByTheOtherRouteVerdict() {
        PairEvaluation e = AccessPathEvaluator.evaluate(answer(hop("RTR-ALFA-01", "router", "FW-TANGO-04", "FW-TANGO-05"),
                firewall("FW-TANGO-04", List.of(SERVERS), rules("Network", permitAll("1"))),
                firewall("FW-TANGO-05", List.of(SERVERS), rules("Network", permitAll("2")))), SourceTypes.NONE,
                details(Map.of("uid-1", RuleDetails.Detail.notRead())), "any");
        assertEquals(Verdict.UNKNOWN, e.verdict());
    }

    @Test
    void anUnreadableDenyStaysBlockedAndABlockingListWinsOverAnUnreadableOne() {
        PairEvaluation deny = port(details(Map.of("uid-2", RuleDetails.Detail.notRead())), rules("Network", denyAll("2")));
        assertEquals(Verdict.BLOCKED, deny.verdict());
        PairEvaluation both = AccessPathEvaluator.evaluate(answer(firewall("FW-TANGO-04", List.of(SERVERS),
                rules("Network", permitAll("1")), rules("Application", denyAll("2")))), SourceTypes.NONE,
                details(Map.of("uid-1", RuleDetails.Detail.notRead())), "any");
        assertEquals(Verdict.BLOCKED, both.verdict());
    }

    // ------------------------------------------------------------------ one service on every firewall of a route

    /** A detail whose service members are exactly these values; a {@code null} value is an object that could not be read. */
    private static RuleDetails.Detail services(String... values) {
        List<RuleDetails.Member> members = Arrays.stream(values)
                .map(v -> new RuleDetails.Member("", "svc-" + v, v, List.of())).toList();
        return new RuleDetails.Detail("1", "77", false, false, false, RuleDetails.Members.NONE, RuleDetails.Members.NONE,
                new RuleDetails.Members(members.size(), members), false, null);
    }

    private static PairEvaluation twoInSeries(Map<String, RuleDetails.Detail> details, List<PathAnswer.Rule> first,
            List<PathAnswer.Rule> second) {
        return AccessPathEvaluator.evaluate(answer(
                firewall("FW-TANGO-04", List.of("FW-JULIET-06"), rules("Network", first.toArray(PathAnswer.Rule[]::new))),
                firewall("FW-JULIET-06", List.of(SERVERS), rules("Network", second.toArray(PathAnswer.Rule[]::new)))),
                SourceTypes.NONE, details(details), "any");
    }

    private static PathAnswer.Rule permit(String number, String service) {
        return rule(number, "Any", service, "Accept");
    }

    @Test
    void firewallsThatPermitDifferentServicesPassNothing() {
        PairEvaluation e = twoInSeries(
                Map.of("uid-1", services("ip 50"), "uid-2", services("udp 500"),
                        "uid-3", services("tcp 443"), "uid-4", services("tcp 1453"), "uid-5", services("tcp 657")),
                List.of(permit("1", "esp"), permit("2", "IKE")),
                List.of(permit("3", "https"), permit("4", "syn-1453"), permit("5", "syn-657")));
        assertEquals(Verdict.BLOCKED, e.verdict());
        assertEquals(PairEvaluation.RouteReason.NO_COMMON_SERVICE, e.routes().get(0).reason());
        assertEquals(5, e.rules().size());
        assertTrue(e.blockingFirewalls().isEmpty());
    }

    @Test
    void theCommonServicesOfAnOpenRouteAreReturnedAndNamesDoNotCount() {
        PairEvaluation e = twoInSeries(
                Map.of("uid-1", services("tcp 440-450"), "uid-2", services("udp 500"), "uid-3", services("tcp 443")),
                List.of(permit("1", "range-a"), permit("2", "IKE")), List.of(permit("3", "https")));
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
        assertEquals(List.of("tcp 443"), e.routes().get(0).commonServices());
        assertTrue(e.routes().get(0).commonServicesComplete());
        PairEvaluation sameName = twoInSeries(Map.of("uid-1", services("tcp 1"), "uid-2", services("tcp 2")),
                List.of(permit("1", "https")), List.of(permit("2", "https")));
        assertEquals(Verdict.BLOCKED, sameName.verdict());
    }

    @Test
    void aMissingDefinitionThatDecidesLeavesTheRouteUnknown() {
        PairEvaluation e = twoInSeries(Map.of("uid-1", services((String) null), "uid-2", services("tcp 443")),
                List.of(permit("1", "synthetic-app")), List.of(permit("2", "https")));
        assertEquals(Verdict.UNKNOWN, e.verdict());
        assertEquals(PairEvaluation.RouteReason.SERVICE_NOT_RESOLVED, e.routes().get(0).reason());
        PairEvaluation other = twoInSeries(Map.of("uid-1", services(""), "uid-2", services("")),
                List.of(permit("1", "a")), List.of(permit("2", "b")));
        assertEquals(Verdict.UNKNOWN, other.verdict());
    }

    @Test
    void aMissingDefinitionThatDecidesNothingLeavesTheRouteOpen() {
        PairEvaluation alone = AccessPathEvaluator.evaluate(answer(firewall("FW-TANGO-04", List.of(SERVERS),
                rules("Network", permit("1", "synthetic-app")))), SourceTypes.NONE, details(Map.of("uid-1", services(""))), "any");
        assertEquals(Verdict.OPEN_ROUTE, alone.verdict());
        assertFalse(alone.routes().get(0).commonServicesComplete());
        PairEvaluation behindAll = twoInSeries(Map.of("uid-1", services("")), List.of(permit("1", "synthetic-app")),
                List.of(permitAll("2")));
        assertEquals(Verdict.OPEN_ROUTE, behindAll.verdict());
    }

    @Test
    void aDropAboveAPermitTakesItsServicesOutOfIt() {
        Map<String, RuleDetails.Detail> byUid = Map.of("uid-1", services("tcp 443"), "uid-2", services("tcp 443", "tcp 80"),
                "uid-3", services("tcp 443"));
        List<PathAnswer.Rule> first = List.of(rule("1", "Any", "https", "Drop"), permit("2", "web"));
        PairEvaluation blocked = twoInSeries(byUid, first, List.of(permit("3", "https")));
        assertEquals(Verdict.BLOCKED, blocked.verdict());
        assertEquals(PairEvaluation.RouteReason.NO_COMMON_SERVICE, blocked.routes().get(0).reason());
        PairEvaluation open = twoInSeries(byUid, first, List.of(permitAll("3")));
        assertEquals(List.of("tcp 80"), open.routes().get(0).commonServices());
    }

    @Test
    void anAnyPermitBehindADropIsShownAsAnyExcept() {
        PairEvaluation e = AccessPathEvaluator.evaluate(answer(firewall("FW-TANGO-04", List.of(SERVERS),
                rules("Network", rule("1", "Any", "telnet", "Drop"), permitAll("2")))), SourceTypes.NONE,
                details(Map.of("uid-1", services("tcp 23"))), "any");
        assertEquals(List.of("any except tcp 23"), e.routes().get(0).commonServices());
    }

    @Test
    void forOnePortTheCommonServiceIsThePortAsked() {
        PairEvaluation e = port(RuleDetails.NOT_OFFERED, rules("Network", rule("1", "Any", "https", "Accept"), denyAll("2")));
        assertEquals(List.of("tcp 443"), e.routes().get(0).commonServices());
    }

    @Test
    void theCurrentRuleNumberIsShownAndARoleFoundInTheDetailLeavesTheRuleOut() {
        PairEvaluation e = port(details(Map.of("uid-1", detail("1", true, null), "uid-2", detail("12", false, null))),
                rules("Network", rule("1", "Any", "https", "Accept"), denyAll("2")));
        assertEquals(1, e.excludedUserRules());
        assertEquals(Verdict.BLOCKED, e.verdict());
        assertEquals("12", e.rules().get(0).ruleNumber());
        assertEquals("77", e.rules().get(0).detail().tufinRuleId());
    }
}
