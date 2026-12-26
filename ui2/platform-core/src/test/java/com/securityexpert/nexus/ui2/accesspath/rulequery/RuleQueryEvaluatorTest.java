package com.securityexpert.nexus.ui2.accesspath.rulequery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Binding;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.NetworkObject;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Ref;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Rule;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.ServiceObject;

class RuleQueryEvaluatorTest {

    private static final String POLICY = "synthetic-policy";
    private static final String PUBLIC = "198.51.100.0/24";
    private static final String INTERFACE = "203.0.113.1/24";
    /** A synthetic inner address; an inner source cannot be written with a documentation range. */
    private static final String INNER = "10." + "255.0.1";

    private static final List<NetworkObject> NETWORKS = List.of(
            host("ext-host", "192.0.2.10"), host("blocked-host", "192.0.2.66"), host("other-host", "192.0.2.99"),
            host("web-host", "198.51.100.10"), host("inner-host", INNER),
            object("dmz-net", "subnet", "network", "203.0.113.0", "255.255.255.0", List.of(), List.of()),
            object("web-servers", "group", "network_object_group", null, null, refs("web-host", "nested"), List.of()),
            object("nested", "group", "network_object_group", null, null, refs("web-servers"), List.of()),
            object("all-but-dmz", "group", "group_with_exception", null, null, refs("dmz-net"), refs("dmz-net")),
            object("twin", "host", "host_plain", "192.0.2.1", null, List.of(), List.of()),
            new NetworkObject("id-twin-2", "uid-twin-2", "twin", null, "host", "host_plain", "192.0.2.2", null, null, null,
                    List.of(), List.of()),
            object("staff-role", "basic", "access_role", null, null, List.of(), List.of()),
            object("Range_198.51.100.1_198.51.100.5", "basic", "other_object", null, null, List.of(), List.of()));

    private static final List<ServiceObject> SERVICES = List.of(service("https", "tcp_service", "443"),
            service("alt-https", "tcp_service", "8443"), service("echo", "icmp_service", null));

    // ------------------------------------------------------------------ builders

    private static NetworkObject host(String name, String ip) {
        return object(name, "host", "host_plain", ip, null, List.of(), List.of());
    }

    private static NetworkObject object(String name, String type, String className, String ip, String netmask, List<Ref> members,
            List<Ref> exclusions) {
        return new NetworkObject("id-" + name, "uid-" + name, name, null, type, className, ip, netmask, null, null, members,
                exclusions);
    }

    private static ServiceObject service(String name, String type, String port) {
        return new ServiceObject("id-" + name, "uid-" + name, name, null, type, type, null, port, port, false, List.of());
    }

    private static List<Ref> refs(String... names) {
        return Arrays.stream(names).map(n -> new Ref(null, null, n)).toList();
    }

    private static final class R {
        String number;
        String name;
        String action = "Accept";
        boolean disabled;
        List<String> sourceZones = List.of();
        List<String> destinationZones = List.of();
        List<Ref> sources = refs("Any");
        boolean sourceNegated;
        List<Ref> destinations = refs("web-host");
        boolean destinationNegated;
        List<Ref> services = refs("https");
        List<Ref> applications = List.of();
        List<Ref> users = List.of();
        List<Binding> bindings = List.of(new Binding(POLICY, null, null, false, List.of(), null, null));

        R(int number) {
            this.number = String.valueOf(number);
            this.name = "rule-" + number;
        }

        R from(String... names) {
            sources = refs(names);
            return this;
        }

        R to(String... names) {
            destinations = refs(names);
            return this;
        }

        R service(String... names) {
            services = refs(names);
            return this;
        }

        R zones(String from, String to) {
            sourceZones = List.of(from);
            destinationZones = List.of(to);
            return this;
        }

        R list(String name, String... interfaces) {
            bindings = List.of(new Binding(null, null, name, false, List.of(interfaces), "inbound", null));
            return this;
        }

        Rule build() {
            return new Rule("id-" + number, "uid-rule-" + number, number, name, "synthetic comment", action, disabled, null,
                    bindings, sourceZones, destinationZones, sources, sourceNegated, destinations, destinationNegated, services,
                    false, applications, List.of(), users);
        }
    }

    private static FirewallContext checkPoint() {
        return new FirewallContext("FW-TANGO-04", "Checkpoint", FirewallContext.Family.CHECK_POINT, "DOM-SYNTHETIC", POLICY,
                List.of(INTERFACE), Set.of(), Map.of());
    }

    private static FirewallContext paloAlto() {
        return new FirewallContext("FW-JULIET-06", "PaloAltoNetworks", FirewallContext.Family.PALO_ALTO, "DG-SYNTHETIC", null,
                List.of(INTERFACE), Set.of(), Map.of("untrust", true, "dmz", false));
    }

    private static FirewallContext cisco() {
        return new FirewallContext("FW-BRAVO-02", "Cisco", FirewallContext.Family.CISCO, "FW-BRAVO-02", null,
                List.of(INTERFACE), Set.of("outside"), Map.of());
    }

    private static RuleQueryInput query(String type, List<String> ports, List<String> sources, List<String> destinations,
            boolean serviceAnyOnly) {
        return RuleQueryInput.of(type, List.of("FW-TANGO-04"), ports, List.of(PUBLIC), sources, destinations, false, false,
                serviceAnyOnly, true);
    }

    private static RuleQueryInput query(String type) {
        return query(type, List.of(), List.of(), List.of(), false);
    }

    private static RuleQueryResult evaluate(RuleQueryInput input, FirewallContext firewall, R... rules) {
        return RuleQueryEvaluator.evaluate(input, firewall, Arrays.stream(rules).map(R::build).toList(), NETWORKS, SERVICES);
    }

    private static List<String> numbers(List<RuleQueryResult.Row> rows) {
        return rows.stream().map(RuleQueryResult.Row::ruleNumber).toList();
    }

    private static Map<String, List<String>> reasons(RuleQueryResult result) {
        var out = new java.util.LinkedHashMap<String, List<String>>();
        result.notEvaluated().forEach(r -> out.put(r.ruleNumber(), r.notEvaluatedReasons()));
        return out;
    }

    // ------------------------------------------------------------------ open from the internet

    private static R[] inboundRules() {
        R drop = new R(1).from("blocked-host");
        drop.action = "Drop";
        drop.services = refs("Any");
        R disabled = new R(7);
        disabled.disabled = true;
        R forUsers = new R(8);
        forUsers.users = refs("synthetic-group");
        R defaultRule = new R(11);
        defaultRule.name = "interzone-default";
        return new R[] {drop, new R(2).to("web-servers"), new R(3).from("ext-host").to("dmz-net").service("alt-https"),
                new R(4).from("web-host"), new R(5).to("other-host"), new R(6).service("echo"), disabled, forUsers,
                new R(9).from("staff-role"), new R(10).from("blocked-host"), defaultRule};
    }

    @Test
    void openFromTheInternetKeepsOnlyExternalSourcesToOwnDestinations() {
        RuleQueryResult result = evaluate(query("OPEN_FROM_INTERNET"), checkPoint(), inboundRules());

        assertNull(result.notReadReason());
        assertEquals(List.of("2", "3", "10"), numbers(result.hits()));
        assertEquals(Map.of("ANY_SOURCE", 1, "SPECIFIC_EXTERNAL_SOURCE", 2), result.summary().hits());
        assertEquals(Map.of("SOURCE_NOT_EXTERNAL", 1, "DESTINATION_NOT_OWN", 1, "ICMP_ONLY", 1, "VENDOR_DEFAULT_RULE", 1),
                result.summary().leftOut());
        assertEquals(2, result.summary().excludedUserRules());
        assertEquals(1, result.summary().disabled());
        assertEquals(9, result.summary().permitsRead());
        assertEquals(0, result.notEvaluated().size());

        RuleQueryResult.Row grouped = result.hits().get(0);
        assertEquals(List.of(PUBLIC), grouped.ownNetworks());
        assertEquals(List.of("tcp/443"), grouped.openPorts());
        assertEquals(Boolean.TRUE, grouped.opensNonWeb());
        // The group holds itself through a second group; its one host is listed once.
        assertEquals(1, grouped.destinationMembers().total());
        assertEquals("web-servers", grouped.destinationMembers().members().get(0).group());
        assertEquals("198.51.100.10", grouped.destinationMembers().members().get(0).value());
        assertNull(grouped.coveringDrop());

        RuleQueryResult.Row specific = result.hits().get(1);
        assertEquals(List.of(INTERFACE), specific.ownNetworks());
        assertEquals(List.of("tcp/8443"), specific.openPorts());
        assertEquals(Boolean.TRUE, specific.opensNonWeb());

        assertEquals("1", result.hits().get(2).coveringDrop().ruleNumber());
    }

    @Test
    void askedPortsNarrowTheResult() {
        RuleQueryResult result = evaluate(query("OPEN_FROM_INTERNET", List.of("tcp:8443"), List.of(), List.of(), false),
                checkPoint(), inboundRules());

        assertEquals(List.of("3"), numbers(result.hits()));
        assertEquals(2, result.summary().leftOut().get("PORT_NOT_OPENED"));
    }

    @Test
    void userRulesAreKeptWhenAsked() {
        RuleQueryInput input = RuleQueryInput.of("OPEN_FROM_INTERNET", List.of("FW-TANGO-04"), List.of(), List.of(PUBLIC),
                List.of(), List.of(), false, false, false, false);
        R forUsers = new R(1);
        forUsers.users = refs("synthetic-group");

        assertEquals(List.of("1"), numbers(evaluate(input, checkPoint(), forUsers).hits()));
    }

    @Test
    void negationExclusionAndUnreadObjectsAreNeverGuessed() {
        R negatedDestination = new R(1).to("other-host");
        negatedDestination.destinationNegated = true;
        R negatedAny = new R(2);
        negatedAny.sourceNegated = true;
        R negatedUnread = new R(6).to("missing-object");
        negatedUnread.destinationNegated = true;
        R inline = new R(7);
        inline.action = "Inline Layer";
        R byUid = new R(8);
        byUid.destinations = List.of(new Ref("no-such-id", "{UID-WEB-HOST}", "renamed"));

        RuleQueryResult result = evaluate(query("OPEN_FROM_INTERNET"), checkPoint(), negatedDestination, negatedAny,
                new R(3).to("all-but-dmz"), new R(4).to("missing-object"), new R(5).to("twin"), negatedUnread, inline, byUid,
                new R(9).to("Range_198.51.100.1_198.51.100.5"));

        assertEquals(List.of("1", "8", "9"), numbers(result.hits()));
        assertEquals(Map.of("SOURCE_NOT_EXTERNAL", 1, "DESTINATION_NOT_OWN", 1), result.summary().leftOut());
        assertEquals(Map.of("4", List.of("DESTINATION:OBJECT_NOT_FOUND"), "5", List.of("DESTINATION:OBJECT_AMBIGUOUS"),
                "6", List.of("DESTINATION:OBJECT_NOT_FOUND"), "7", List.of("ACTION_NOT_EVALUATED")), reasons(result));
        assertEquals(4, result.summary().notEvaluated());
    }

    @Test
    void paloAltoOutboundRulesAreLeftOutAndUnknownApplicationPortsAreNotGuessed() {
        R outbound = new R(1).to("Any").service("Any").zones("dmz", "untrust");
        R anyApplication = new R(2).service("application-default").zones("untrust", "dmz");
        anyApplication.applications = refs("any");
        R namedApplication = new R(3).service("application-default").zones("untrust", "dmz");
        namedApplication.applications = refs("synthetic-app");
        R ping = new R(4).service("application-default").zones("untrust", "dmz");
        ping.applications = refs("ping");

        RuleQueryResult result = evaluate(query("OPEN_FROM_INTERNET", List.of("443"), List.of(), List.of(), false), paloAlto(),
                outbound, anyApplication, namedApplication, ping);

        assertEquals(List.of("2"), numbers(result.hits()));
        assertEquals(List.of("tcp/443", "udp/443"), result.hits().get(0).openPorts());
        assertEquals("EXTERNAL", result.hits().get(0).sourceZoneType());
        assertEquals(Map.of("OUTBOUND_RULE", 1, "ICMP_ONLY", 1), result.summary().leftOut());
        assertEquals(Map.of("3", List.of("SERVICE:APPLICATION_DEFAULT_PORTS_UNKNOWN")), reasons(result));
    }

    // ------------------------------------------------------------------ application default ports from Panorama

    private static final String PANORAMA_READ = "2026-12-24T08:00:00Z";

    private static R applicationDefault(int number, String... applications) {
        R rule = new R(number).service("application-default").zones("untrust", "dmz");
        rule.applications = refs(applications);
        return rule;
    }

    /** Knows two applications and keeps the names it was asked. */
    private static ApplicationDefaultPorts panorama(List<String> asked) {
        Map<String, ApplicationDefaultPorts.Known> known = Map.of(
                "app-web", new ApplicationDefaultPorts.Known(PortSet.tcp(443, 443), PANORAMA_READ),
                "app-ssh", new ApplicationDefaultPorts.Known(PortSet.tcp(22, 22), "2026-12-20T08:00:00Z"));
        return name -> {
            asked.add(name);
            return java.util.Optional.ofNullable(known.get(name));
        };
    }

    private static RuleQueryResult evaluate(List<String> ports, FirewallContext firewall, List<ServiceObject> services,
            List<String> asked, R... rules) {
        return RuleQueryEvaluator.evaluate(query("OPEN_FROM_INTERNET", ports, List.of(), List.of(), false), firewall,
                Arrays.stream(rules).map(R::build).toList(), NETWORKS, services, panorama(asked));
    }

    @Test
    void aNamedApplicationsDefaultPortsFromPanoramaHitAndMissTheAskedPort() {
        RuleQueryResult hit = evaluate(List.of("443"), paloAlto(), SERVICES, new ArrayList<>(),
                applicationDefault(1, "app-web"));

        assertEquals(List.of("1"), numbers(hit.hits()));
        assertEquals(List.of("tcp/443"), hit.hits().get(0).openPorts());
        assertEquals(PANORAMA_READ, hit.hits().get(0).defaultPortsReadAt());
        assertEquals(List.of(), hit.hits().get(0).unknownPortApplications());

        RuleQueryResult miss = evaluate(List.of("8443"), paloAlto(), SERVICES, new ArrayList<>(),
                applicationDefault(1, "app-web"));

        assertEquals(List.of(), miss.hits());
        assertEquals(List.of(), miss.notEvaluated());
        assertEquals(Map.of("PORT_NOT_OPENED", 1), miss.summary().leftOut());

        // Two known applications: both ports, and the oldest read the line rests on.
        RuleQueryResult.Row two = evaluate(List.of(), paloAlto(), SERVICES, new ArrayList<>(),
                applicationDefault(1, "app-web", "app-ssh")).hits().get(0);
        assertEquals(List.of("tcp/22", "tcp/443"), two.openPorts());
        assertEquals("2026-12-20T08:00:00Z", two.defaultPortsReadAt());
    }

    @Test
    void anUnknownApplicationStaysNotEvaluatedAndIsNamed() {
        RuleQueryResult result = evaluate(List.of("443"), paloAlto(), SERVICES, new ArrayList<>(),
                applicationDefault(1, "app-new"));

        assertEquals(Map.of("1", List.of("SERVICE:APPLICATION_DEFAULT_PORTS_UNKNOWN")), reasons(result));
        assertEquals(List.of("app-new"), result.notEvaluated().get(0).unknownPortApplications());
        assertNull(result.notEvaluated().get(0).defaultPortsReadAt());
    }

    @Test
    void aMatchOnAKnownApplicationIsOpenAndTheUnknownOneIsNamed() {
        RuleQueryResult open = evaluate(List.of("443"), paloAlto(), SERVICES, new ArrayList<>(),
                applicationDefault(1, "app-web", "app-new"));

        assertEquals(List.of("1"), numbers(open.hits()));
        assertEquals(List.of("tcp/443"), open.hits().get(0).openPorts());
        assertEquals(List.of("app-new"), open.hits().get(0).unknownPortApplications());
        assertEquals(PANORAMA_READ, open.hits().get(0).defaultPortsReadAt());

        // The asked port is not among the known ones: the unknown application could still open it.
        RuleQueryResult undecided = evaluate(List.of("8443"), paloAlto(), SERVICES, new ArrayList<>(),
                applicationDefault(1, "app-web", "app-new"));

        assertEquals(Map.of("1", List.of("SERVICE:APPLICATION_DEFAULT_PORTS_UNKNOWN")), reasons(undecided));
        assertEquals(List.of("app-new"), undecided.notEvaluated().get(0).unknownPortApplications());
    }

    @Test
    void panoramaIsAskedOnlyWhenAPaloAltoRuleLacksThePorts() {
        List<String> asked = new ArrayList<>();
        ServiceObject carried = service("app-web", "tcp_service", "8443");
        ServiceObject appGroup = new ServiceObject("id-app-group", "uid-app-group", "app-group", null, "group",
                "service_group", null, null, null, false, List.of());
        R byReference = applicationDefault(5, "app-group");
        byReference.applications = List.of(new Ref("id-app-group", "uid-app-group", "app-web"));

        evaluate(List.of("443"), paloAlto(), SERVICES, asked, new R(1), applicationDefault(2, "any"),
                applicationDefault(3, "ping"), new R(4).service("Any"));
        assertEquals(List.of(), asked);

        // The firewall's own object gives the ports, or the object is a group: Panorama is not asked.
        R own = applicationDefault(1, "app-web");
        own.applications = List.of(new Ref("id-app-web", "uid-app-web", "app-web"));
        RuleQueryResult.Row ownRow = evaluate(List.of("8443"), paloAlto(), List.of(carried), asked, own).hits().get(0);
        assertNull(ownRow.defaultPortsReadAt());
        RuleQueryResult grouped = evaluate(List.of("443"), paloAlto(), List.of(appGroup), asked, byReference);
        assertEquals(List.of(), grouped.hits());
        assertEquals(List.of("5"), numbers(grouped.notEvaluated()));
        assertEquals(List.of(), asked);

        // Check Point and ASA are judged as before.
        for (FirewallContext other : List.of(checkPoint(), cisco())) {
            R rule = applicationDefault(1, "app-web");
            if (other.family() == FirewallContext.Family.CISCO) rule.list("outside_in", "outside");
            RuleQueryResult result = evaluate(List.of("443"), other, SERVICES, asked, rule);
            assertEquals(Map.of("1", List.of("SERVICE:APPLICATION_DEFAULT_PORTS_UNKNOWN")), reasons(result));
        }
        assertEquals(List.of(), asked);
    }

    @Test
    void ciscoCountsOnlyListsBoundToTheOutsideInterface() {
        R userSource = new R(4).from("staff-role").list("outside_in", "outside");

        RuleQueryResult result = evaluate(query("OPEN_FROM_INTERNET"), cisco(), new R(1).list("outside_in", "outside"),
                new R(2).list("inside_in", "inside"), new R(3).list("unused_list"), userSource);

        assertEquals(List.of("1"), numbers(result.hits()));
        assertEquals(Map.of("NOT_BOUND_OUTSIDE", 1, "LIST_NOT_BOUND", 1), result.summary().leftOut());
        assertEquals(1, result.summary().excludedUserRules());
        assertEquals("outside_in", result.hits().get(0).policy());
    }

    @Test
    void anAsaUserEntryIsAUserRuleLeftOutOrNotEvaluated() {
        String group = "user-group \"SYNTHETIC\\\\staff\" any";
        String one = "user \"SYNTHETIC\\\\person\" any";
        String other = "usergroup \"staff\" any";
        String later = "staff user \"person\" any";
        List<NetworkObject> networks = new ArrayList<>(NETWORKS);
        for (String name : List.of(group, one, other, later)) {
            networks.add(object(name, "basic", "other_object", null, null, List.of(), List.of()));
        }
        List<Rule> rules = List.of(new R(1).from(group).list("outside_in", "outside").build(),
                new R(2).to(one).list("outside_in", "outside").build(),
                new R(3).from(other).list("outside_in", "outside").build(),
                new R(4).from(later).list("outside_in", "outside").build());

        RuleQueryResult leftOut = RuleQueryEvaluator.evaluate(query("OPEN_FROM_INTERNET"), cisco(), rules, networks, SERVICES);
        assertEquals(2, leftOut.summary().excludedUserRules());
        assertEquals(Map.of("3", List.of("SOURCE:OBJECT_TYPE_NOT_READABLE"), "4", List.of("SOURCE:OBJECT_TYPE_NOT_READABLE")),
                reasons(leftOut));

        RuleQueryInput keep = RuleQueryInput.of("OPEN_FROM_INTERNET", List.of("FW-BRAVO-02"), List.of(), List.of(PUBLIC),
                List.of(), List.of(), false, false, false, false);
        RuleQueryResult kept = RuleQueryEvaluator.evaluate(keep, cisco(), rules, networks, SERVICES);
        assertEquals(0, kept.summary().excludedUserRules());
        assertEquals(List.of(), numbers(kept.hits()));
        assertEquals(List.of("SOURCE:USER_OBJECT"), reasons(kept).get("1"));
        assertEquals(List.of("DESTINATION:USER_OBJECT"), reasons(kept).get("2"));
        assertEquals("", kept.notEvaluated().get(0).sourceMembers().members().get(0).value());

        // A Check Point object with such a name is read as before.
        RuleQueryResult checkPoint = RuleQueryEvaluator.evaluate(query("OPEN_FROM_INTERNET"), checkPoint(),
                List.of(new R(1).from(group).build()), networks, SERVICES);
        assertEquals(0, checkPoint.summary().excludedUserRules());
        assertEquals(Map.of("1", List.of("SOURCE:OBJECT_TYPE_NOT_READABLE")), reasons(checkPoint));
    }

    @Test
    void anAsaWhoseOutsideInterfaceIsNotKnownDropsNoRuleOfAnotherInterface() {
        FirewallContext unknown = new FirewallContext("FW-BRAVO-02", "Cisco", FirewallContext.Family.CISCO, "FW-BRAVO-02", null,
                List.of(), Set.of(), Map.of());

        RuleQueryResult result = evaluate(query("OPEN_FROM_INTERNET"), unknown, new R(1).list("outside_in", "outside"),
                new R(2).list("uplink_in", "uplink"), new R(3).list("unused_list"));

        assertEquals(List.of("1"), numbers(result.hits()));
        assertEquals(Map.of("2", List.of("OUTSIDE_INTERFACE_UNKNOWN")), reasons(result));
        assertEquals(Map.of("LIST_NOT_BOUND", 1), result.summary().leftOut());
    }

    @Test
    void aPortRangeThatHoldsAnAskedPortOpensItAndNonWebMeansNeither80Nor8080() {
        List<ServiceObject> services = List.of(new ServiceObject("id-range", "uid-range", "range", null, "tcp_service",
                "tcp_service", null, "20", "25", false, List.of()), service("web", "tcp_service", "80"),
                service("alt-web", "tcp_service", "8080"), service("high", "tcp_service", "9999"));
        R webOnly = new R(2).service("web", "alt-web", "high");

        RuleQueryResult result = RuleQueryEvaluator.evaluate(
                query("OPEN_FROM_INTERNET", List.of("22", "80", "8080"), List.of(), List.of(), false), checkPoint(),
                List.of(new R(1).service("range").build(), webOnly.build()), NETWORKS, services);

        assertEquals(List.of("1", "2"), numbers(result.hits()));
        assertEquals(List.of("tcp/22"), result.hits().get(0).openPorts());
        assertEquals(Boolean.TRUE, result.hits().get(0).opensNonWeb());
        // Judged over the asked ports the row lists: 9999 was not asked.
        assertEquals(List.of("tcp/80", "tcp/8080"), result.hits().get(1).openPorts());
        assertEquals(Boolean.FALSE, result.hits().get(1).opensNonWeb());
        assertEquals(Map.of("ANY_SOURCE", 1), result.summary().nonWeb());
    }

    // ------------------------------------------------------------------ open to the internet

    @Test
    void openToTheInternetCountsInnerSourcesThatAreNotOnTheInterfaces() {
        RuleQueryResult result = evaluate(query("OPEN_TO_INTERNET"), checkPoint(), new R(1).from("dmz-net").to("Any"),
                new R(2).from("web-host").to("ext-host"), new R(3).from("inner-host").to("Any"),
                new R(4).from("ext-host").to("Any"), new R(5).from("dmz-net").to("web-host"));

        assertEquals(List.of("1", "2"), numbers(result.hits()));
        assertEquals(Map.of("ANY_DESTINATION", 1, "SPECIFIC_EXTERNAL_DESTINATION", 1), result.summary().hits());
        assertEquals(List.of(INTERFACE), result.hits().get(0).ownNetworks());
        assertEquals(1, result.summary().innerSourceRules());
        assertEquals(Map.of("INNER_SOURCE_NOT_ON_INTERFACE", 1, "SOURCE_NOT_OWN", 1, "DESTINATION_NOT_EXTERNAL", 1),
                result.summary().leftOut());
    }

    @Test
    void openToTheInternetReadsPaloAltoZonesAndCiscoBindings() {
        RuleQueryResult palo = evaluate(query("OPEN_TO_INTERNET"), paloAlto(), new R(1).to("Any").zones("untrust", "dmz"),
                new R(2).to("Any").zones("dmz", "dmz"), new R(3).to("Any").zones("dmz", "untrust"));
        assertEquals(List.of("3"), numbers(palo.hits()));
        assertEquals(Map.of("FROM_EXTERNAL_ZONES_ONLY", 1, "INTERNAL_DESTINATION_ZONES", 1), palo.summary().leftOut());

        RuleQueryResult asa = evaluate(query("OPEN_TO_INTERNET"), cisco(),
                new R(1).from("dmz-net").to("Any").list("outside_in", "outside"),
                new R(2).from("dmz-net").to("Any").list("inside_in", "inside"));
        assertEquals(List.of("2"), numbers(asa.hits()));
        assertEquals(Map.of("BOUND_TO_OUTSIDE", 1), asa.summary().leftOut());
    }

    // ------------------------------------------------------------------ any-any and by address

    @Test
    void anyAnyShowsTheServiceAndCanBeLimitedToAnyService() {
        R[] rules = {new R(1).to("Any").service("Any"), new R(2).to("Any"), new R(3).service("Any")};

        RuleQueryResult all = evaluate(query("ANY_ANY"), checkPoint(), rules);
        assertEquals(List.of("1", "2"), numbers(all.hits()));
        assertEquals(List.of("https"), all.hits().get(1).services());
        assertEquals(Map.of("DESTINATION_NOT_ANY", 1), all.summary().leftOut());

        RuleQueryResult anyService = evaluate(query("ANY_ANY", List.of(), List.of(), List.of(), true), checkPoint(), rules);
        assertEquals(List.of("1"), numbers(anyService.hits()));
    }

    @Test
    void byAddressAnswersForEveryAskedAddress() {
        RuleQueryInput input = query("BY_ADDRESS", List.of(), List.of("192.0.2.10"),
                List.of("198.51.100.10", "203.0.113.200"), false);

        RuleQueryResult result = evaluate(input, checkPoint(), new R(1).from("ext-host"), new R(2).to("other-host"),
                new R(3).from("ext-host").to("missing-object"));

        assertEquals(List.of("1"), numbers(result.hits()));
        assertEquals(List.of("192.0.2.10"), result.hits().get(0).askedSources());
        assertEquals(List.of("198.51.100.10"), result.hits().get(0).askedDestinations());
        List<String> answers = new ArrayList<>();
        result.addresses().forEach(a -> answers.add(a.side() + " " + a.address() + " " + a.matched() + " " + a.uncertain()));
        assertEquals(List.of("SOURCE 192.0.2.10 1 1", "DESTINATION 198.51.100.10 1 1", "DESTINATION 203.0.113.200 0 1"),
                answers);
    }

    @Test
    void anyAnyAndByAddressReadPaloAltoAndCiscoRulesToo() {
        RuleQueryInput byAddress = query("BY_ADDRESS", List.of(), List.of("192.0.2.10"), List.of("198.51.100.10"), false);

        assertEquals(List.of("1"), numbers(evaluate(query("ANY_ANY"), paloAlto(),
                new R(1).to("Any").service("Any").zones("untrust", "dmz"), new R(2)).hits()));
        assertEquals(List.of("1"), numbers(evaluate(byAddress, paloAlto(), new R(1).from("ext-host"),
                new R(2).from("other-host")).hits()));

        RuleQueryResult anyAny = evaluate(query("ANY_ANY"), cisco(), new R(1).to("Any").list("inside_in", "inside"),
                new R(2).to("Any").list("unused_list"));
        assertEquals(List.of("1"), numbers(anyAny.hits()));
        assertEquals(Map.of("LIST_NOT_BOUND", 1), anyAny.summary().leftOut());
        assertEquals(List.of("1"), numbers(evaluate(byAddress, cisco(),
                new R(1).from("ext-host").list("outside_in", "outside")).hits()));
    }

    // ------------------------------------------------------------------ not read and input

    @Test
    void aFirewallThatCannotBeJudgedIsNotRead() {
        R elsewhere = new R(1);
        elsewhere.bindings = List.of(new Binding("another-policy", null, null, false, List.of(), null, null));
        assertEquals("INSTALLED_POLICY_RULES_NOT_FOUND",
                evaluate(query("ANY_ANY"), checkPoint(), elsewhere).notReadReason());
        assertEquals("NO_RULES", evaluate(query("ANY_ANY"), checkPoint()).notReadReason());

        FirewallContext noInterfaces = new FirewallContext("FW-TANGO-04", "Checkpoint", FirewallContext.Family.CHECK_POINT,
                "DOM-SYNTHETIC", POLICY, List.of(), Set.of(), Map.of());
        RuleQueryInput noPublic = RuleQueryInput.of("OPEN_FROM_INTERNET", List.of("FW-TANGO-04"), null, null, null, null, false,
                false, false, null);
        assertEquals("NO_OWN_NETWORKS", evaluate(noPublic, noInterfaces, new R(1)).notReadReason());

        R unbound = new R(1);
        unbound.bindings = List.of();
        assertEquals("NO_ACCESS_LIST_BINDINGS", evaluate(query("OPEN_FROM_INTERNET"), cisco(), unbound).notReadReason());
    }

    @Test
    void onlyAnUnreadableEntryIsRefused() {
        assertEquals("TYPE_INVALID", assertThrows(RuleQueryInput.Invalid.class, () -> query("SOMETHING")).code());
        assertEquals("PORTS_INVALID", assertThrows(RuleQueryInput.Invalid.class,
                () -> query("ANY_ANY", List.of("https"), List.of(), List.of(), false)).code());
        assertEquals("SOURCES_INVALID", assertThrows(RuleQueryInput.Invalid.class,
                () -> query("BY_ADDRESS", List.of(), List.of("web-host"), List.of(), false)).code());
        assertEquals("TARGETS_INVALID", assertThrows(RuleQueryInput.Invalid.class,
                () -> RuleQueryInput.of("ANY_ANY", List.of(" "), null, null, null, null, false, false, false, null)).code());
        assertEquals(List.of("NO_ADDRESS_GIVEN_EVERY_PERMIT_MATCHES"), query("BY_ADDRESS").warnings());
    }

    // ------------------------------------------------------------------ every rule

    @Test
    void everyRuleIsListedInItsOrderWhateverItsActionStateOrUsers() {
        R deny = new R(2);
        deny.action = "Drop";
        R off = new R(3);
        off.disabled = true;
        R staff = new R(1).from("staff-role");
        staff.users = refs("synthetic-group");
        R unread = new R(4).to("not-in-the-object-list");
        unread.action = "Client Auth";

        RuleQueryResult result = evaluate(query("ALL_RULES"), checkPoint(), deny, off, staff, unread);

        assertEquals(List.of("1", "2", "3", "4"), numbers(result.hits()));
        assertEquals(List.of("RULE", "RULE", "DISABLED_RULE", "RULE"),
                result.hits().stream().map(RuleQueryResult.Row::group).toList());
        assertEquals(List.of("synthetic-group"), result.hits().get(0).users());
        assertEquals("Drop", result.hits().get(1).action());
        assertEquals(List.of(), result.notEvaluated());
        assertEquals(Map.of("RULE", 3, "DISABLED_RULE", 1), result.summary().hits());
        assertEquals(4, result.summary().rulesRead());
        assertEquals(1, result.summary().disabled());
        assertEquals(1, result.summary().permitsRead());
    }

    @Test
    void everyRuleOfAnInstalledPolicyOnlyAndNeverCutAtTheRowLimit() {
        R other = new R(1);
        other.bindings = List.of(new Binding("other-policy", null, null, false, List.of(), null, null));
        R[] rules = java.util.stream.Stream.concat(java.util.stream.Stream.of(other),
                java.util.stream.IntStream.rangeClosed(1, RuleQueryResult.MAX_ROWS + 1).mapToObj(R::new)).toArray(R[]::new);

        RuleQueryResult result = evaluate(query("ALL_RULES"), checkPoint(), rules);

        assertEquals(RuleQueryResult.MAX_ROWS + 1, result.hits().size());
        assertEquals(0, result.summary().hitsNotKept());
    }
}
