package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.csv;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysisTest.*;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Limits;
import com.securityexpert.nexus.ui2.service.policy.RuleTighteningPractical.Network;
import java.util.*;
import org.junit.jupiter.api.Test;

/** Narrowing a rule whose source or destination is an exclusion (NOT). Product Owner 2026-12-30. */
class RuleTighteningExclusionTest {
    private static final Cell ANY = cell("any");
    private static final long SERVERS = 0xC6120000L, CLIENTS = 0xCB007100L; // 198.18.0.0 and 203.0.113.0

    private static Cell not(String... ids) { return new Cell(List.of(ids), true); }

    /** One enabled allow rule of the vendor with these cells, over the usual objects and {@code more}. */
    private static PolicySnapshot policy(String vendor, Cell source, Cell destination, Cell service, Cell application, PolicyObject... more) {
        Rule base = vendor.equals("CP") ? cpRule("r1", "Accept") : rule("r1", "any", "any", "allow", true);
        var extras = new HashMap<>(base.extras()); extras.put("last-modified", List.of("2026-09-01T00:00:00Z"));
        var rule = new Rule(base.id(), base.uuid(), base.number(), base.name(), true, source, destination, service, application, base.action(), base.log(),
            base.comment(), extras, base.hitCounts());
        var whole = sections(vendor, vendor.equals("CP") ? cpSection("s1", null, rule) : panSection("Shared", "pre-rulebase", rule));
        var objects = new HashMap<>(whole.objects());
        for (PolicyObject object : more) objects.put(object.id(), object);
        return new PolicySnapshot(whole.metadata(), whole.sections(), objects, List.of());
    }
    private static PolicySnapshot policy(String vendor, Cell source, Cell destination, PolicyObject... more) { return policy(vendor, source, destination, ANY, ANY, more); }
    private static PolicyObject excluded(String address) { return object("excluded", "address", "ip-netmask: " + address); }

    private static RuleTighteningPractical.Options facts(Map<Long, Network> networks) {
        return new RuleTighteningPractical.Options(new RuleTighteningPractical.Facts() {
            @Override public Set<Long> firewallAddresses(Set<Long> among) { return Set.of(); }
            @Override public Map<Long, Network> networksOf(Set<Long> addresses) { return networks; }
        }, Set.of());
    }
    private static Map<?, ?> fewest(Map<String, Object> result) {
        return ((List<?>) ((Map<?, ?>) result.get("practical")).get("levels")).stream().<Map<?, ?>>map(l -> (Map<?, ?>) l)
            .filter(l -> "FEWEST".equals(l.get("id"))).findFirst().orElseThrow();
    }
    private static Object evidence(Map<String, Object> result, String key) { return ((Map<?, ?>) result.get("evidence")).get(key); }

    @Test void aRowToAnExcludedHostIsOutsideTheRuleAndIsCounted() throws Exception {
        for (String vendor : List.of("PAN", "CP")) {
            var snapshot = policy(vendor, ANY, not("excluded"), excluded("198.51.100.77/32"));
            var clean = run(snapshot, FOUR);
            assertEquals("PROVISIONAL_RECOMMENDATION", clean.get("status"), clean.toString());
            assertEquals(0L, evidence(clean, "excludedAddressRows"));
            assertEquals(run(broad(), FOUR).get("proposedRules"), clean.get("proposedRules"));
            // One IPv4 destination less than Any; the IPv6 the exclusion leaves open is not counted, as for Any.
            assertEquals("2417851638666308395991040", clean.get("combinationsBefore"));
            assertTrue(clean.get("limitations").toString().contains("says nothing about IPv6"));

            var result = run(snapshot, FOUR + row("192.0.2.10", "198.51.100.77", 443, LATE));
            gap("FLOWS_OUTSIDE_STORED_RULE", result);
            assertEquals(1L, evidence(result, "outsideRuleRows")); assertEquals(1L, evidence(result, "excludedAddressRows"));
            assertEquals(clean.get("proposedRules"), result.get("proposedRules"));
            assertFalse(result.get("narrowing").toString().contains("198.51.100.77"));
        }
        // A rule without an exclusion answers as before.
        assertFalse(((Map<?, ?>) run(broad(), FOUR).get("evidence")).containsKey("excludedAddressRows"));
        assertEquals(RuleTighteningAnalysis.LIMITATIONS, run(broad(), FOUR).get("limitations"));
    }

    @Test void theExclusionMayStandInTheSourceOrInBoth() throws Exception {
        var source = run(policy("CP", not("excluded"), ANY, excluded("203.0.113.0/24")), FOUR + row("203.0.113.7", "198.51.100.10", 443, LATE));
        gap("FLOWS_OUTSIDE_STORED_RULE", source);
        assertEquals(1L, evidence(source, "excludedAddressRows"));
        assertFalse(source.get("proposedRules").toString().contains("203.0.113"));

        // The source list is the network of every observed client: nothing of the log is the rule's own.
        var none = run(policy("PAN", not("net"), not("host")), FOUR);
        assertEquals("NO_TRAFFIC_OBSERVED", none.get("status")); assertEquals(5L, evidence(none, "excludedAddressRows"));
        // Outside for another reason is not called excluded.
        var port = run(policy("PAN", not("excluded"), ANY, cell("port"), ANY, excluded("203.0.113.0/24")), FOUR);
        assertEquals(3L, evidence(port, "outsideRuleRows")); assertEquals(0L, evidence(port, "excludedAddressRows"));
    }

    @Test void aWidenedNetworkNeverReachesIntoTheExcludedAddresses() throws Exception {
        for (boolean source : new boolean[] {false, true}) {
            var rows = new StringBuilder(); var networks = new HashMap<Long, Network>();
            for (int i = 1; i <= 5; i += 2) {
                rows.append(source ? row("203.0.113." + i, "198.51.100.10", 443, EARLY) : row("192.0.2.10", "198.18.0." + i, 443, EARLY));
                networks.put((source ? CLIENTS : SERVERS) + i, new Network(source ? CLIENTS : SERVERS, 24, false, "platform"));
            }
            String inside = source ? "203.0.113.200/32" : "198.18.0.200/32", network = source ? "203.0.113.0/24" : "198.18.0.0/24", cell = source ? "source" : "destination";
            for (String address : List.of(inside, "192.0.2.250/32")) {
                var not = not("excluded");
                var result = RuleTighteningAnalysis.analyze(policy("PAN", source ? not : ANY, source ? ANY : not, excluded(address)), csv(HEADER + rows), mapping(), "r1", TWO_DAYS, facts(networks));
                var level = fewest(result); var rules = (List<?>) level.get("rules");
                assertEquals(List.of(), level.get("reasons"));
                if (address.equals(inside)) {
                    assertFalse(rules.toString().contains("/24"), rules.toString()); assertEquals("0", level.get("unobservedCombinations"));
                } else assertEquals(List.of(network), ((Map<?, ?>) rules.get(0)).get(cell), "an excluded host elsewhere does not stop the network");
            }
        }
    }

    @Test void onlyChoicesThatNarrowTheExclusionAreOffered() throws Exception {
        var destination = run(policy("PAN", ANY, not("excluded"), excluded("203.0.113.0/24")), FOUR);
        assertEquals(List.of("DESTINATION", "SOURCE+DESTINATION", "DESTINATION+SERVICE", "SOURCE+DESTINATION+SERVICE"), ids(destination));
        var both = run(policy("PAN", not("excluded"), not("excluded"), excluded("203.0.113.0/24")), FOUR);
        assertEquals(List.of("SOURCE+DESTINATION", "SOURCE+DESTINATION+SERVICE"), ids(both));
    }

    @Test void anExclusionThatCannotBeReadIsRefusedWithItsReason() throws Exception {
        var unreadable = Map.of("unresolved object", new PolicyObject("excluded", "OBJ-TEST-X", "address", List.of(), List.of(), "UNRESOLVED"),
            "dynamic or unsupported object type", object("excluded", "dynamic-object"),
            "unsupported address representation", object("excluded", "address", "fqdn: host.example.invalid"),
            "empty or dynamic group", new PolicyObject("excluded", "OBJ-TEST-X", "address-group", List.of(), List.of(), "RESOLVED"));
        for (var each : unreadable.entrySet()) for (String vendor : List.of("PAN", "CP")) {
            refused("RULE_NOT_RESOLVED: " + each.getKey(), run(policy(vendor, not("net", "excluded"), ANY, each.getValue()), FOUR));
            refused("RULE_NOT_RESOLVED: " + each.getKey(), run(policy(vendor, ANY, not("excluded"), each.getValue()), FOUR));
        }
        refused("RULE_NOT_RESOLVED: dynamic or unsupported object type", run(policy("CP", ANY, not("excluded"), object("excluded", "group-with-exclusion")), FOUR));
        refused("RULE_NOT_RESOLVED: negated selector", run(policy("PAN", ANY, not("any")), FOUR));
        refused("RULE_NOT_RESOLVED: negated selector", run(policy("CP", ANY, ANY, not("port"), ANY), FOUR));
        refused("RULE_NOT_RESOLVED: negated selector", run(policy("CP", ANY, ANY, ANY, not("any")), FOUR));
    }

    @Test void onlyTheNegatedAddressCellIsReadMore() {
        var resolver = PolicyNormalization.Resolver.narrowing(objects(), new Budget(1_000));
        assertFalse(resolver.extended);
        assertEquals(Set.of("ipv4", "ipv6"), resolver.cell(not("net"), "address").ranges().keySet());
        assertThrows(PolicyNormalization.Unknown.class, () -> resolver.cell(not("port"), "service"));
        // Lookup, NAT and path analysis.
        assertThrows(PolicyNormalization.Unknown.class, () -> new PolicyNormalization.Resolver(objects(), new Budget(1_000)).cell(not("net"), "address"));
    }

    @Test void ipv6RowsAreNamedAsForAnAnyCell() throws Exception {
        String ipv6 = "2001:db8::1,2001:db8::2,443,tcp,uuid-r1," + LATE + ",allow\n";
        var result = run(policy("PAN", ANY, not("excluded"), excluded("203.0.113.0/24")), FOUR + ipv6);
        gap("FLOWS_NOT_IPV4_TCP_UDP", result);
        assertEquals(run(broad(), FOUR + ipv6).get("proposedRules"), result.get("proposedRules"));
        assertEquals(1L, evidence(result, "unsupportedRows")); assertEquals(0L, evidence(result, "excludedAddressRows"));
    }

    /** Measured in counted steps, not by the clock: a hundred excluded hosts between the observed servers, five thousand relations. */
    @Test void aLongExclusionListStaysFarInsideTheWorkLimits() throws Exception {
        var more = new PolicyObject[100]; var ids = new String[100]; var networks = new HashMap<Long, Network>();
        for (int i = 0; i < 100; i++) { ids[i] = "x" + i; more[i] = object(ids[i], "address", "ip-netmask: 198.18.0." + 2 * i + "/32"); }
        var rows = new StringBuilder(); var servers = new HashSet<String>();
        for (int d = 0; d < 50; d++) {
            String server = "198.18.0." + (2 * d + 1);
            servers.add(server); networks.put(SERVERS + 2 * d + 1, new Network(SERVERS, 24, false, "platform"));
            for (int s = 1; s <= 100; s++) rows.append(row("192.0.2." + s, server, 443 + (s + d) % 3, d % 2 == 0 ? EARLY : LATE));
        }
        var budgets = new ArrayList<Budget>();
        Map<String, Object> result;
        Budget.PROBE.set(budgets);
        try {
            result = RuleTighteningAnalysis.analyze(policy("PAN", ANY, not(ids), more), csv(HEADER + rows), mapping(), "r1", Limits.DEFAULT, facts(networks));
        } finally { Budget.PROBE.remove(); }

        assertTrue(budgets.size() > 1);
        assertTrue(budgets.stream().noneMatch(Budget::refused), "no step was refused");
        int resolvingSteps = 250_000 - budgets.get(0).left[0];
        assertTrue(resolvingSteps < 1_000, "budget steps spent on resolving the rule: " + resolvingSteps);
        assertEquals(5_000, result.get("distinctFlows"));
        assertTrue(((List<?>) result.get("checks")).stream().allMatch(c -> "PASS".equals(((Map<?, ?>) c).get("result"))), result.get("checks").toString());
        var level = fewest(result);
        assertEquals(List.of(), level.get("reasons")); assertFalse(((List<?>) level.get("rules")).isEmpty());
        for (Object rule : (List<?>) level.get("rules")) assertTrue(servers.containsAll((List<?>) ((Map<?, ?>) rule).get("destination")), rule.toString());
    }
}
