package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.HopPolicySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathEngine;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathQuery;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyView;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The devices between the firewalls, rule by rule, on a synthetic estate: firewalls on an inside network (192.0.2.0/24)
 * and an outside network (198.51.100.0/24), flows from 203.0.113.10 (inside) to 203.0.113.200 (outside).
 */
class PathMiddleTest {

    private static final Instant READ = Instant.parse("2026-12-24T08:00:00Z");
    private static final String SOURCE = "203.0.113.10";
    private static final String DESTINATION = "203.0.113.200";
    private static final String IN = "192.0.2.1";
    private static final String OUT = "198.51.100.1";

    // ------------------------------------------------------------------ the estate

    private final List<TopologyGraph.Node> nodes = new ArrayList<>();
    private final List<TopologyGraph.Attachment> attachments = new ArrayList<>();
    private final List<TopologyGraph.Segment> segments = new ArrayList<>(List.of(
            segment("ts-in", "192.0.2.0/24"), segment("ts-out", "198.51.100.0/24")));
    private final Map<String, PathFirewallRules.Identifiers> policies = new LinkedHashMap<>();
    private final Map<String, List<TopologyGraph.MemberAddress>> memberAddresses = new LinkedHashMap<>();
    private final List<TopologyGraph.Conflict> conflicts = new ArrayList<>();
    private final List<MiddleReadSource.Read> reads = new ArrayList<>();

    private static TopologyGraph.Segment segment(String id, String network) {
        return new TopologyGraph.Segment(id, Ipv4Prefix.parse(network), TopologyGraph.SegmentKind.SHARED, Optional.empty());
    }

    private static InventoryRoute route(String destination, String nextHop) {
        return new InventoryRoute("r-" + destination + nextHop, destination, Optional.of(nextHop), Optional.empty(), "static",
                Optional.empty());
    }

    /** The usual table: the source side behind the inside switch, everything else by default outside. */
    private static List<InventoryRoute> usual() {
        return List.of(route("203.0.113.0/25", IN), route("0.0.0.0/0", OUT));
    }

    private static String uid(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    /** A firewall with one inside and one outside address and a policy of its own. */
    private void firewall(String id, String cluster, int host, List<InventoryRoute> routes) {
        unit(id, "check_point", cluster, routes);
        attach(id, "ts-in", "eth1", "192.0.2." + host, cluster == null ? "member" : "cluster_virtual");
        attach(id, "ts-out", "eth2", "198.51.100." + host, cluster == null ? "member" : "cluster_virtual");
        policies.put(id, new PathFirewallRules.Identifiers(Set.of(uid(id)), Set.of()));
    }

    private void unit(String id, String vendor, String cluster, List<InventoryRoute> routes) {
        nodes.add(new TopologyGraph.Node(id,
                cluster == null ? TopologyGraph.NodeKind.ROUTING_CONTEXT : TopologyGraph.NodeKind.CLUSTER_UNIT, vendor,
                Optional.ofNullable(cluster), "physical", Optional.of("main"),
                List.of(new TopologyGraph.Member("dev-" + id, Optional.of("FW-" + id), Optional.empty(), Optional.empty(),
                        Optional.of(READ))),
                Optional.of("dev-" + id), Set.of(), routes));
    }

    private void attach(String node, String segment, String interfaceName, String address, String role) {
        attachments.add(new TopologyGraph.Attachment("ta-" + node + segment + address, node, segment,
                Optional.of(interfaceName), Optional.of(address), Optional.of(role), Optional.empty(), true,
                TopologyGraph.Attachment.Source.INVENTORY, Optional.empty()));
    }

    private TopologyGraph graph() {
        return new TopologyGraph("tps-1", READ, nodes, segments, attachments, conflicts, List.of(), List.of(),
                new TopologyGraph.Counts(nodes.size(), 0, nodes.size(), 0, 0, segments.size(), attachments.size(), 0, 0, 0),
                new TopologyGraph.Fingerprints("i", "o")).withMemberAddresses(memberAddresses);
    }

    // ------------------------------------------------------------------ the records

    private record Hop(String name, String type, String vendor, boolean firewall, String uid) {
    }

    private static Hop fw(String node) {
        return new Hop("GW-" + node, "mgmt", "Checkpoint", true, uid(node));
    }

    private static Hop sw(String name) {
        return new Hop(name, "router", "Nexus", false, null);
    }

    private static Hop aci(String name) {
        return new Hop(name, "aci", "Cisco", false, null);
    }

    private static Hop lb(String name) {
        return new Hop(name, "router", "F5", false, null);
    }

    private static AccessPathStore.PathRecord record(String source, String destination, Hop... hops) {
        Map<String, Object> route = new LinkedHashMap<>();
        route.put("hops", Stream.of(hops).map(h -> Map.of("name", h.name(), "type", h.type(), "vendor", h.vendor())).toList());
        route.put("firewalls", Stream.of(hops).filter(Hop::firewall).map(h -> Map.of("name", h.name())).toList());
        String detail;
        try {
            detail = new ObjectMapper().writeValueAsString(Map.of("routes", List.of(route)));
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
        return new AccessPathStore.PathRecord(source, destination, READ, detail, Stream.of(hops).filter(Hop::firewall)
                .map(h -> new AccessPathStore.HopRule(h.name(), h.vendor(), "rule-" + h.name(), h.uid())).toList());
    }

    /** {@code n} records of the same hops, each for its own destination. */
    private static List<AccessPathStore.PathRecord> records(int n, Hop... hops) {
        List<AccessPathStore.PathRecord> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(record(SOURCE, "203.0.113." + (200 + i), hops));
        }
        return out;
    }

    @SafeVarargs
    private static List<AccessPathStore.PathRecord> all(List<AccessPathStore.PathRecord>... lists) {
        return Stream.of(lists).flatMap(List::stream).toList();
    }

    private PathMiddle.Result middle(List<AccessPathStore.PathRecord> records) {
        return middle(records, List.of());
    }

    private PathMiddle.Result middle(List<AccessPathStore.PathRecord> records, List<PathMiddle.Site> sites) {
        return PathMiddle.of(graph(), records,
                n -> policies.getOrDefault(n.nodeId(), PathFirewallRules.Identifiers.NONE), sites, reads);
    }

    private static PathMiddle.Gateway gateway(PathMiddle.Result result, String address) {
        return result.gateways().stream().filter(g -> g.address().equals(address)).findFirst().orElseThrow();
    }

    private static PathMiddle.Device holder(PathMiddle.Result result, String address) {
        String id = gateway(result, address).deviceId();
        return result.devices().stream().filter(d -> d.id().equals(id)).findFirst().orElseThrow();
    }

    // ------------------------------------------------------------------ rule 2: which unit is a hop

    @Test
    void braceAndCaseNotationOfAUidIsTheSameValueAndAnotherUidIsNot() {
        firewall("a", "cl-a", 11, usual());
        Hop braced = new Hop("GW-x", "mgmt", "Checkpoint", true, "{" + uid("a").toUpperCase(java.util.Locale.ROOT) + "}");
        var found = middle(records(1, braced, sw("SW-TANGO-09")));
        assertEquals(List.of("SW-TANGO-09"), holder(found, OUT).members());

        Hop other = new Hop("GW-x", "mgmt", "Checkpoint", true, uid("somebody else"));
        assertFalse(middle(records(1, other, sw("SW-TANGO-09"))).built(), "a name alone is never a unit");
    }

    @Test
    void aPaloAltoHopIsTheUnitWhosePolicyHoldsEveryRuleNameOfTheHop() {
        unit("p", "palo_alto", "cl-p", usual());
        attach("p", "ts-out", "ethernet1/1", "198.51.100.11", "member");
        policies.put("p", new PathFirewallRules.Identifiers(Set.of(uid("ours")), Set.of("rule-GW-pa")));
        Hop palo = new Hop("GW-pa", "mgmt", "PaloAlto", true, uid("theirs"));
        assertEquals(List.of("SW-TANGO-09"), holder(middle(records(1, palo, sw("SW-TANGO-09"))), OUT).members());

        policies.put("p", new PathFirewallRules.Identifiers(Set.of(uid("theirs")), Set.of("another name")));
        assertFalse(middle(records(1, palo, sw("SW-TANGO-09"))).built(), "a Palo Alto UID is not compared");
    }

    // ------------------------------------------------------------------ rules 3 and 4

    @Test
    void severalCandidateUnitsAreUsedOnlyWhenTheyGiveTheSameNextHop() {
        firewall("a", "cl-a", 11, usual());
        firewall("b", null, 12, usual());
        policies.put("b", policies.get("a"));
        var agreed = middle(records(1, fw("a"), sw("SW-TANGO-09")));
        assertEquals(0, agreed.recordsDropped());
        assertEquals(1, gateway(agreed, OUT).records());

        nodes.removeIf(n -> n.nodeId().equals("b"));
        unit("b", "check_point", null, List.of(route("0.0.0.0/0", "198.51.100.2")));
        var disagreed = middle(records(1, fw("a"), sw("SW-TANGO-09")));
        assertEquals(1, disagreed.recordsDropped());
        assertFalse(disagreed.built());
    }

    @Test
    void theLongestPrefixRouteNamesTheAddressAndAConnectedRouteNamesNone() {
        firewall("a", "cl-a", 11, List.of(route("0.0.0.0/0", OUT), route("203.0.113.0/24", "198.51.100.2")));
        var specific = middle(records(1, fw("a"), sw("SW-TANGO-09")));
        assertEquals(List.of("198.51.100.2"), specific.gateways().stream().map(PathMiddle.Gateway::address).toList());

        nodes.clear();
        attachments.clear();
        firewall("a", "cl-a", 11, List.of(route("0.0.0.0/0", OUT), new InventoryRoute("c", "203.0.113.0/24",
                Optional.empty(), Optional.of("eth2"), "connected", Optional.empty())));
        assertFalse(middle(records(1, fw("a"), sw("SW-TANGO-09"))).built());
    }

    // ------------------------------------------------------------------ rule 5: who holds an address

    @Test
    void onwardRecordsNamingASwitchWinOverMoreNumerousReturnRecords() {
        firewall("a", "cl-a", 11, List.of(route("203.0.113.0/25", OUT), route("203.0.113.128/25", OUT)));
        var found = middle(all(records(1, fw("a"), sw("SW-TANGO-09")),
                records(3, sw("RT-BRAVO-01"), fw("a"))));
        assertEquals(List.of("SW-TANGO-09"), holder(found, OUT).members());
        assertEquals(1, gateway(found, OUT).records());
        assertEquals(3, gateway(found, OUT).against());
    }

    @Test
    void returnRecordsCountOnlyOnADefaultRouteOrAnAddressTwoFirewallsUse() {
        firewall("a", "cl-a", 11, List.of(route("203.0.113.0/25", IN)));
        var alone = records(1, sw("SW-TANGO-09"), fw("a"));
        assertFalse(middle(alone).built(), "one firewall, a specific route: traffic back may leave by another way");

        firewall("b", "cl-b", 12, List.of(route("203.0.113.0/25", IN)));
        assertEquals(List.of("SW-TANGO-09"), holder(middle(alone), IN).members());

        nodes.clear();
        attachments.clear();
        firewall("a", "cl-a", 11, List.of(route("0.0.0.0/0", IN)));
        assertEquals(List.of("SW-TANGO-09"), holder(middle(alone), IN).members());
    }

    @Test
    void aFabricBehindALoadBalancerHoldsTheAddressAndTheLoadBalancerStandsBesideTheFirewall() {
        firewall("a", "cl-a", 11, List.of(route("0.0.0.0/0", OUT)));
        var found = middle(all(records(3, fw("a"), lb("LB-TANGO-01")), records(1, aci("ACI-TANGO"), fw("a"))));
        assertEquals("aci", holder(found, OUT).kind());
        assertEquals(1, gateway(found, OUT).records());
        assertEquals(3, gateway(found, OUT).against());
        PathMiddle.Device balancer = found.devices().stream().filter(d -> d.kind().equals("load_balancer")).findFirst()
                .orElseThrow();
        assertEquals(List.of(new PathMiddle.Link(balancer.id(), "a", 3)), found.links());

        // Without the fabric the load balancer is who holds it.
        assertEquals("load_balancer", holder(middle(records(3, fw("a"), lb("LB-TANGO-01"))), OUT).kind());
    }

    @Test
    void equalCountsDecideNothing() {
        firewall("a", "cl-a", 11, usual());
        assertFalse(middle(all(records(1, fw("a"), sw("SW-TANGO")),
                List.of(record(SOURCE, "203.0.113.250", fw("a"), sw("SW-BRAVO"))))).built());
    }

    // ------------------------------------------------------------------ rules 6, 8 and 9

    @Test
    void numberedHopsBesideEachOtherAreDrawnAsOneSwitchWithItsTwoGateways() {
        firewall("a", "cl-a", 11, usual());
        firewall("b", "cl-b", 12, usual());
        var found = middle(List.of(
                record(SOURCE, "203.0.113.200", sw("SW-TANGO-02"), fw("a"), sw("SW-TANGO-01"), sw("SW-TANGO-02")),
                record(SOURCE, "203.0.113.201", sw("SW-TANGO-02"), fw("b"), sw("SW-TANGO-01"), sw("RT-BRAVO-01"))));
        PathMiddle.Device pair = holder(found, OUT);
        assertEquals(List.of("SW-TANGO-01", "SW-TANGO-02"), pair.members());
        assertTrue(pair.shownTogether());
        assertEquals(pair, holder(found, IN), "one object, two gateways");
        assertEquals(2, found.devices().size());
        assertEquals(1, found.links().size(), "the pair and the router beside it");
        assertEquals(2, found.records());
        assertEquals(READ, found.newestRecordAt());
    }

    @Test
    void theKindComesFromTypeAndVendorAndIsNeverGuessed() {
        assertEquals("switch", PathMiddle.kind("router", "Cisco Nexus"));
        assertEquals("router", PathMiddle.kind("router", "Cisco"));
        assertEquals("aci", PathMiddle.kind("aci", "Cisco"));
        assertEquals("load_balancer", PathMiddle.kind("router", "F5"));
        assertEquals("load_balancer", PathMiddle.kind("lb", "Citrix"));
        assertEquals("other", PathMiddle.kind("router", "Synthetic"));
        assertEquals("other", PathMiddle.kind("", ""));
    }

    // ------------------------------------------------------------------ rule 7

    @Test
    void aUnitWithoutARecordAttachesToAKnownGatewayButNamesNoGatewayOfItsOwn() {
        firewall("a", "cl-a", 11, usual());
        firewall("b", "cl-b", 12, List.of(route("0.0.0.0/0", OUT), route("10.0.0.0/8", "192.0.2.254")));
        memberAddresses.put("b", List.of(new TopologyGraph.MemberAddress("eth2", "198.51.100.14", false),
                new TopologyGraph.MemberAddress("eth2", "198.51.100.13", true),
                new TopologyGraph.MemberAddress("eth1", "192.0.2.13", true)));
        var found = middle(records(1, fw("a"), sw("SW-TANGO-09")));
        assertEquals(List.of(OUT), found.gateways().stream().map(PathMiddle.Gateway::address).toList(),
                "an address only units without a record use stays unknown");
        String id = gateway(found, OUT).id();
        assertEquals(List.of(
                new PathMiddle.Attachment(id, "a", "198.51.100.11", List.of(), "eth2", 1, true),
                new PathMiddle.Attachment(id, "b", "198.51.100.12", List.of("198.51.100.13", "198.51.100.14"), "eth2", 1,
                        true)), found.attachments());
        assertEquals("198.51.100.0/24", gateway(found, OUT).network());
        assertFalse(gateway(found, OUT).outside());
    }

    // ------------------------------------------------------------------ what a read device holds itself

    private static MiddleReadSource.Held held(String address) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null);
    }

    private static MiddleReadSource.Held virtual(int group, String address) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), group);
    }

    private static MiddleReadSource.Read readDevice(String id, String kind, String vendor, String name,
            MiddleReadSource.Held... addresses) {
        return new MiddleReadSource.Read(id, kind, vendor, Optional.of(name), READ, List.of(addresses));
    }

    private static MiddleReadSource.Read readSwitch(String id, String name, MiddleReadSource.Held... addresses) {
        return readDevice(id, "switch", "cisco_nxos", name, addresses);
    }

    /** The switch as a unit of the graph, as it is when switches are routing nodes. */
    private void switchUnit(String id, String name, String segment, String address) {
        nodes.add(new TopologyGraph.Node(id, TopologyGraph.NodeKind.ROUTER, "cisco_nxos", Optional.empty(), "default",
                Optional.of("default"), List.of(new TopologyGraph.Member("dev-" + id, Optional.of(name),
                        Optional.empty(), Optional.empty(), Optional.of(READ))), Optional.of("dev-" + id), Set.of(),
                List.of()));
        attach(id, segment, "Vlan10", address, "member");
    }

    @Test
    void aReadDeviceHoldsItsAddressWithoutAnyRecordAndOnlyUsedAddressesAreGateways() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held(OUT + "/24")));
        reads.add(readSwitch("dev-u", "SW-UNUSED-01", held("198.51.100.250/24")));

        var found = middle(List.of());
        assertTrue(found.built(), "a device read alone says what stands there");
        assertEquals(2, found.devices().size(), "the one nobody sends to stands in the network too");
        assertEquals(List.of(OUT), found.gateways().stream().map(PathMiddle.Gateway::address).toList());
        assertEquals("DEVICE_READ", holder(found, OUT).evidence());
        assertEquals("switch", holder(found, OUT).kind());
        assertEquals(List.of("SW-TANGO-07"), holder(found, OUT).members());
        assertFalse(holder(found, OUT).shownTogether());
        assertEquals(READ, holder(found, OUT).readAt());
        assertEquals(0, gateway(found, OUT).inferred());
        assertEquals(List.of("a"), found.attachments().stream().map(PathMiddle.Attachment::nodeId).toList());
    }

    @Test
    void aReadWinsOverRecordsAndThoseThatSayOtherwiseAreCountedAgainst() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held(OUT + "/24")));
        var found = middle(all(records(3, fw("a"), sw("SW-TANGO-09")),
                List.of(record(SOURCE, "203.0.113.250", fw("a"), sw("RT-BRAVO-01")))));

        assertEquals(1, found.devices().size(), "the device the records give the address is the one that was read");
        assertEquals("DEVICE_READ", holder(found, OUT).evidence());
        assertEquals(List.of("SW-TANGO-07"), holder(found, OUT).members(), "the device's own name");
        assertEquals(3, gateway(found, OUT).records());
        assertEquals(1, gateway(found, OUT).against());
    }

    @Test
    void aLoadBalancerOfTheRecordsIsNeverTheSwitchThatWasRead() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held(OUT + "/24")));
        var found = middle(records(2, fw("a"), lb("LB-TANGO-01")));

        assertEquals(List.of("SW-TANGO-07"), holder(found, OUT).members());
        assertEquals(0, gateway(found, OUT).records());
        assertEquals(2, gateway(found, OUT).against());
        assertEquals(1, found.devices().stream().filter(d -> d.kind().equals("load_balancer")).count(),
                "it still stands beside the firewall");
    }

    @Test
    void aFabricAndALoadBalancerThatWereReadHoldTheirAddresses() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readDevice("dev-apic", "aci", "cisco_apic", "APIC-TANGO-01", held(IN + "/24")));
        reads.add(readDevice("dev-ns", "load_balancer", "citrix_adc", "NS-TANGO-01", held(OUT)));
        var found = middle(List.of());

        assertEquals("aci", holder(found, IN).kind());
        assertEquals("load_balancer", holder(found, OUT).kind());
        assertEquals("DEVICE_READ", holder(found, OUT).evidence());
    }

    @Test
    void anAddressHeldOnAnotherNetworkIsNotThisGateway() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held(OUT + "/30")));
        var found = middle(List.of());
        assertEquals(List.of(), found.gateways());
        assertEquals(List.of("ts-out"), found.networksOf().stream().map(PathMiddle.NetworkOf::networkId).toList(),
                "its smaller network lies in that one");
    }

    @Test
    void switchesThatHoldOneHsrpGroupAndVirtualAddressAreOneProvenPair() {
        firewall("a", "cl-a", 11, usual());
        firewall("b", "cl-b", 12, List.of(route("0.0.0.0/0", "198.51.100.3")));
        reads.add(readSwitch("dev-s2", "SW-TANGO-02", held("198.51.100.3/24"), virtual(10, OUT + "/24")));
        reads.add(readSwitch("dev-s1", "SW-TANGO-01", held("198.51.100.2/24"), virtual(10, OUT + "/24")));
        var found = middle(List.of());

        assertEquals(1, found.devices().size());
        PathMiddle.Device pair = holder(found, OUT);
        assertEquals(List.of("SW-TANGO-01", "SW-TANGO-02"), pair.members());
        assertFalse(pair.shownTogether(), "the pair is proven");
        assertEquals(pair, holder(found, "198.51.100.3"), "one member's own address is the pair's");
    }

    @Test
    void aNumberedPairOfTheRecordsThatIsReadAsAPairIsOneProvenPair() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s1", "SW-TANGO-01", virtual(10, OUT + "/24")));
        reads.add(readSwitch("dev-s2", "SW-TANGO-02", virtual(10, OUT + "/24")));
        var found = middle(records(1, fw("a"), sw("SW-TANGO-01"), sw("SW-TANGO-02")));

        assertEquals(1, found.devices().size());
        assertEquals(List.of("SW-TANGO-01", "SW-TANGO-02"), holder(found, OUT).members());
        assertFalse(holder(found, OUT).shownTogether());
        assertEquals(1, gateway(found, OUT).records());
    }

    // ------------------------------------------------------------------ one object for one set of names

    @Test
    void aDeviceOfTheRecordsAndTheReadDeviceWithTheSameNamesAreOneBoxWithBothGatewaysAndBothEvidences() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s1", "sw-tango-01", virtual(10, IN + "/24")));
        reads.add(readSwitch("dev-s2", "sw-tango-02", virtual(10, IN + "/24")));
        var found = middle(records(1, fw("a"), sw("SW-TANGO-01"), sw("SW-TANGO-02")));

        assertEquals(1, found.devices().size());
        assertEquals("DEVICE_READ", found.devices().get(0).evidence());
        assertEquals(1, found.devices().get(0).records());
        assertFalse(found.devices().get(0).shownTogether());
        assertEquals(found.devices().get(0), holder(found, IN));
        assertEquals("PATH_RECORDS", gateway(found, OUT).evidence(), "the outside gateway is only the records'");
        assertEquals("DEVICE_READ", gateway(found, IN).evidence());
        assertEquals(1, gateway(found, OUT).records());
    }

    @Test
    void theSameNamesWithSitesThatContradictStayTwoObjects() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held(IN + "/24")));
        var sites = List.of(new PathMiddle.Site(Ipv4Prefix.parse("198.51.100.0/24").orElseThrow(), "Alpha"),
                new PathMiddle.Site(Ipv4Prefix.parse("192.0.2.0/24").orElseThrow(), "Bravo"));
        var found = middle(records(1, fw("a"), sw("SW-TANGO-07")), sites);

        assertEquals(2, found.devices().size());
        assertEquals("PATH_RECORDS", holder(found, OUT).evidence());
        assertEquals("DEVICE_READ", holder(found, IN).evidence());
    }

    @Test
    void twoReadDevicesWithOneNameSetAndAPartOfANameSetJoinNothing() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s1", "SW-TANGO-07", held(IN + "/24")));
        reads.add(readSwitch("dev-s2", "SW-TANGO-07", held("192.0.2.3/24")));
        firewall("b", "cl-b", 12, List.of(route("0.0.0.0/0", "192.0.2.3")));
        var twice = middle(records(1, fw("a"), sw("SW-TANGO-07")));
        assertEquals(3, twice.devices().size());
        assertEquals("PATH_RECORDS", holder(twice, OUT).evidence());

        reads.clear();
        reads.add(readSwitch("dev-s1", "SW-TANGO-07", held(IN + "/24")));
        var partial = middle(records(1, fw("a"), sw("SW-TANGO-07"), sw("SW-TANGO-08")));
        assertEquals("PATH_RECORDS", holder(partial, OUT).evidence());
        assertEquals("DEVICE_READ", holder(partial, IN).evidence());
        assertEquals(0, holder(partial, IN).records());
    }

    // ------------------------------------------------------------------ a gateway with no known device

    @Test
    void aDefaultGatewayOfThreeFirewallsWithoutARecordIsAnUnknownBoxAndOfTwoIsCounted() {
        firewall("a", "cl-a", 11, List.of(route("0.0.0.0/0", OUT)));
        firewall("b", "cl-b", 12, List.of(route("0.0.0.0/0", OUT)));
        var two = middle(List.of());
        assertFalse(two.built());
        assertEquals(Map.of("no_record", 1), two.leftOut());

        firewall("c", "cl-c", 13, List.of(route("0.0.0.0/0", OUT)));
        var three = middle(List.of());
        assertEquals(1, three.devices().size());
        PathMiddle.Device unknown = holder(three, OUT);
        assertEquals("unknown", unknown.kind());
        assertEquals(List.of(), unknown.members());
        assertEquals("", unknown.vendor());
        assertEquals("NONE", unknown.evidence());
        assertEquals("NONE", gateway(three, OUT).evidence());
        assertFalse(gateway(three, OUT).outside());
        assertEquals(Set.of("a", "b", "c"), units(three, gateway(three, OUT)));
        assertEquals(Map.of(), three.leftOut());
    }

    @Test
    void aRouteThatIsNeitherDefaultNorPublicMakesNoUnknownBoxAndAPublicAddressIsOutside() {
        for (int i = 1; i <= 3; i++) {
            firewall("f" + i, "cl-" + i, 10 + i, List.of(route("203.0.113.0/25", OUT)));
        }
        assertFalse(middle(List.of()).built());

        // Built at run time; a globally reachable address on a segment of the firewalls' own.
        String publicNet = String.join(".", "8", "0", "0");
        segments.add(segment("ts-pub", publicNet + ".0/24"));
        for (int i = 1; i <= 3; i++) {
            attach("f" + i, "ts-pub", "eth3", publicNet + "." + (10 + i), "member");
        }
        nodes.clear();
        for (int i = 1; i <= 3; i++) {
            unit("f" + i, "check_point", "cl-" + i, List.of(route("203.0.113.0/25", publicNet + ".1")));
        }
        var found = middle(List.of());
        assertEquals("unknown", holder(found, publicNet + ".1").kind());
        assertTrue(gateway(found, publicNet + ".1").outside());
    }

    @Test
    void oneSiteGetsAtMostThreeUnknownBoxesByFirewallsAndTheRestAreCounted() {
        for (int g = 1; g <= 4; g++) {
            for (int i = 0; i < 2 + g; i++) {
                String id = "g" + g + "f" + i;
                firewall(id, "cl-" + id, 10 + g * 10 + i, List.of(route("0.0.0.0/0", "198.51.100." + g)));
            }
        }
        var found = middle(List.of());
        assertEquals(List.of("198.51.100.2", "198.51.100.3", "198.51.100.4"),
                found.gateways().stream().map(PathMiddle.Gateway::address).sorted().toList());
        assertEquals(Map.of("no_record", 1), found.leftOut());
    }

    @Test
    void aMaskedSessionSeesNoAddressOfAnUnknownBox() {
        for (int i = 1; i <= 3; i++) {
            firewall("f" + i, "cl-" + i, 10 + i, List.of(route("0.0.0.0/0", OUT)));
        }
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        byte[] key = new byte[32];
        var names = new TopologyNamePseudonymizer(key);
        var ips = new SubnetPreservingIpMasker(key);
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null, names, ips,
                MiddleReadSource.NONE);
        Object masked = new PrivacyMaskingResponseBodyAdvice(ips, names)
                .maskObject(TopologyView.map(Optional.of(graph()), service, true), null);

        assertFalse(masked.toString().contains("198.51.100."), masked.toString());
        Map<?, ?> body = (Map<?, ?>) masked;
        assertEquals("unknown", first(body, "devices").get("kind"));
        assertEquals("NONE", first(body, "devices").get("evidence"));
        assertEquals("NONE", first(body, "gateways").get("evidence"));
    }

    @Test
    void anAddressTwoUnrelatedReadDevicesHoldHasNoHolderAndListsBoth() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s2", "SW-TANGO-02", virtual(20, OUT + "/24")));
        reads.add(readSwitch("dev-s1", "SW-TANGO-01", virtual(10, OUT + "/24")));
        var found = middle(records(2, fw("a"), sw("SW-BRAVO-01")));

        assertEquals(List.of(), found.gateways());
        assertEquals(List.of("SW-TANGO-01", "SW-TANGO-02"),
                found.devices().stream().flatMap(d -> d.members().stream()).toList(), "both stand there, neither holds it");
        assertEquals(0, found.devices().stream().mapToInt(PathMiddle.Device::records).sum(),
                "the records decide nothing either");
        assertEquals(List.of(new PathMiddle.Unheld(OUT, "198.51.100.0/24", List.of("SW-TANGO-01", "SW-TANGO-02"), 2)),
                found.unheld());
        assertEquals(Map.of("two_read_devices", 1, "no_record", 1), found.leftOut(), "the inside next hop has neither");
    }

    @Test
    void aSwitchThatIsAlsoAUnitOfTheGraphIsDrawnOnceAndTheAnswerDoesNotDependOnIt() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held(OUT + "/24")));
        var without = middle(List.of());
        assertEquals(Set.of(), without.drawnNodeIds());

        switchUnit("s", "SW-TANGO-07", "ts-out", OUT);
        var with = middle(List.of());
        assertEquals(without.devices(), with.devices());
        assertEquals(without.gateways(), with.gateways());
        assertEquals(without.attachments(), with.attachments());
        assertEquals(Set.of("s"), with.drawnNodeIds());

        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null, null, null,
                source(reads));
        Map<String, Object> map = TopologyView.map(Optional.of(graph()), service, false);
        assertEquals(List.of("a"), ((List<?>) map.get("nodes")).stream()
                .map(n -> ((Map<?, ?>) n).get("node_id")).toList());
        assertEquals(1, ((Map<?, ?>) map.get("counts")).get("units"));
        assertEquals(Set.of("a"), ((List<?>) map.get("links")).stream()
                .map(l -> ((Map<?, ?>) l).get("node_id")).collect(Collectors.toSet()));
        assertEquals(2, ((List<?>) TopologyView.map(Optional.of(graph())).get("nodes")).size(),
                "without the middle object the map is as before");
    }

    @Test
    void aNewReadRecomputesTheDrawingAndAMaskedSessionSeesPseudonymsOnly() {
        firewall("a", "cl-a", 11, usual());
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        byte[] key = new byte[32];
        var names = new TopologyNamePseudonymizer(key);
        var ips = new SubnetPreservingIpMasker(key);
        List<MiddleReadSource.Read> stored = new ArrayList<>();
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null, names, ips,
                source(stored));
        assertEquals("NONE", service.middle(graph(), false).orElseThrow().body().get("status"));

        stored.add(readDevice("dev-ns", "load_balancer", "citrix_adc", "NS-TANGO-01", held(OUT + "/24")));
        stored.add(readSwitch("dev-s1", "SW-TANGO-01", held(IN + "/24")));
        stored.add(readSwitch("dev-s2", "SW-TANGO-02", held(IN + "/24")));
        var advice = new PrivacyMaskingResponseBodyAdvice(ips, names);
        Object masked = advice.maskObject(TopologyView.map(Optional.of(graph()), service, true), null);
        String text = masked.toString();
        for (String secret : List.of("NS-TANGO-01", "SW-TANGO-01", "SW-TANGO-02", "198.51.100.", "192.0.2.")) {
            assertFalse(text.contains(secret), text);
        }
        Map<?, ?> body = (Map<?, ?>) masked;
        Map<?, ?> balancer = ((List<?>) ((Map<?, ?>) body.get("middle")).get("devices")).stream()
                .map(d -> (Map<?, ?>) d).filter(d -> "load_balancer".equals(String.valueOf(d.get("kind")))).findFirst()
                .orElseThrow();
        assertEquals("citrix_adc", balancer.get("vendor"));
        assertEquals("DEVICE_READ", balancer.get("evidence"));
        assertTrue(balancer.get("name").toString().startsWith("UNKNOWN-HOST-"));
        assertEquals(2, ((List<?>) first(body, "unheld").get("against")).size());
    }

    private static MiddleReadSource source(List<MiddleReadSource.Read> stored) {
        return new MiddleReadSource() {
            @Override
            public String stamp() {
                return String.valueOf(stored.size());
            }

            @Override
            public List<MiddleReadSource.Read> load() {
                return List.copyOf(stored);
            }
        };
    }

    // ------------------------------------------------------------------ rules 10 and 11

    @Test
    void sitesComeFromTheMostSpecificBlockAndTiesStayUnknown() {
        firewall("a", "cl-a", 11, usual());
        var sites = List.of(new PathMiddle.Site(Ipv4Prefix.parse("198.51.0.0/16").orElseThrow(), "Wide"),
                new PathMiddle.Site(Ipv4Prefix.parse("198.51.100.0/24").orElseThrow(), "Alpha"),
                new PathMiddle.Site(Ipv4Prefix.parse("192.0.2.0/24").orElseThrow(), "Bravo"));
        var found = middle(records(1, fw("a"), sw("SW-TANGO-09")), sites);
        assertEquals("Alpha", holder(found, OUT).site());
        assertEquals(List.of(), found.unitSites(), "one network each: tied");

        var one = middle(List.of(), sites.subList(0, 2));
        assertEquals(List.of(new PathMiddle.UnitSite("a", "Alpha")), one.unitSites());
    }

    @Test
    void aSingleDeviceWithTheSameNetworksAndAddressesIsAStandbyCopyUnlessTwoCouldBeItsOriginal() {
        firewall("a", "cl-a", 11, usual());
        firewall("s", null, 11, List.of());
        var found = middle(List.of());
        assertEquals(List.of(new PathMiddle.StandbyCopy(List.of("s"), List.of("a"), 2, 2)), found.standbyCopies());

        firewall("c", "cl-c", 11, usual());
        assertEquals(List.of(), middle(List.of()).standbyCopies());
    }

    // ------------------------------------------------------------------ one network, many segments of the graph

    private static final String SHARED_NET = "198.18.0.0/23";
    private static final String SHARED_GW = "198.18.0.1";
    private static final String SECOND_GW = "198.18.1.1";

    /** A firewall on its own segment of one network (the graph proved no join) with an outside address of its own. */
    private void behind(String id, String cluster, String piece, String address, String outsideSegment, String outside,
            List<InventoryRoute> routes) {
        if (segments.stream().noneMatch(s -> s.segmentId().equals(piece))) {
            segments.add(segment(piece, SHARED_NET));
        }
        unit(id, "check_point", cluster, routes);
        attach(id, piece, "eth1", address, cluster == null ? "member" : "cluster_virtual");
        attach(id, outsideSegment, "eth2", outside, cluster == null ? "member" : "cluster_virtual");
        policies.put(id, new PathFirewallRules.Identifiers(Set.of(uid(id)), Set.of()));
    }

    private void behind(String id, int host) {
        behind(id, "cl-" + id, "p-" + id, "198.18.0." + host, "ts-out", "198.51.100." + host,
                List.of(route("0.0.0.0/0", SHARED_GW)));
    }

    private static List<PathMiddle.Gateway> gatewaysAt(PathMiddle.Result result, String address) {
        return result.gateways().stream().filter(g -> g.address().equals(address)).toList();
    }

    private static Set<String> units(PathMiddle.Result result, PathMiddle.Gateway gateway) {
        return result.attachments().stream().filter(a -> a.gatewayId().equals(gateway.id()))
                .map(PathMiddle.Attachment::nodeId).collect(Collectors.toSet());
    }

    private static String deviceName(PathMiddle.Result result, PathMiddle.Gateway gateway) {
        return result.devices().stream().filter(d -> d.id().equals(gateway.deviceId())).findFirst().orElseThrow()
                .members().get(0);
    }

    /**
     * 24 firewalls with an address each and 12 standby copies on 30 segments of one /23 (36 attachments, 24 addresses), and
     * 3 more firewalls with a second gateway.
     */
    private void sharedNetwork() {
        for (int i = 1; i <= 24; i++) {
            behind("u%02d".formatted(i), "cl-" + i, "p%02d".formatted(i), "198.18.0." + (10 + i), "ts-out",
                    "198.51.100." + (10 + i), List.of(route("0.0.0.0/0", SHARED_GW)));
        }
        for (int i = 1; i <= 12; i++) {
            String copy = "s%02d".formatted(i);
            behind(copy, null, "p%02d".formatted(i <= 6 ? 24 + i : i), "198.18.0." + (10 + i), "ts-out",
                    "198.51.100." + (10 + i), List.of(route("0.0.0.0/0", SHARED_GW)));
            policies.put(copy, policies.get("u%02d".formatted(i)));
        }
        for (int i = 1; i <= 3; i++) {
            behind("t" + i, "cl-t" + i, "q" + i, "198.18.1." + (10 + i), "ts-out", "198.51.100." + (40 + i),
                    List.of(route("0.0.0.0/0", SECOND_GW)));
        }
    }

    private static List<AccessPathStore.PathRecord> sharedNetworkRecords() {
        List<AccessPathStore.PathRecord> out = new ArrayList<>();
        for (String id : List.of("u01", "u02", "u03")) {
            out.add(record(SOURCE, DESTINATION, fw(id), sw("SW-TANGO-01"), sw("SW-TANGO-02")));
        }
        out.add(record(SOURCE, DESTINATION, fw("t1"), sw("SW-TANGO-02"), sw("SW-TANGO-01")));
        return out;
    }

    @Test
    void thirtySegmentsOfOneNetworkAreOneSwitchPairWithItsGatewaysAndEveryUnit() {
        sharedNetwork();
        var found = middle(sharedNetworkRecords());

        assertEquals(1, found.devices().size());
        assertEquals(List.of("SW-TANGO-01", "SW-TANGO-02"), found.devices().get(0).members());
        assertEquals("switch", found.devices().get(0).kind());
        assertEquals(2, found.gateways().size());
        PathMiddle.Gateway many = gatewaysAt(found, SHARED_GW).get(0);
        assertEquals(SHARED_NET, many.network());
        assertEquals(30, many.pieces());
        assertEquals(27, many.inferred());
        assertEquals(3, many.records());
        assertEquals(0, many.against());
        assertEquals(36, units(found, many).size());
        assertEquals(36, found.attachments().stream().filter(a -> a.gatewayId().equals(many.id())).count(), "each once");
        assertEquals(24, found.attachments().stream().filter(a -> a.gatewayId().equals(many.id()))
                .map(PathMiddle.Attachment::address).distinct().count());
        PathMiddle.Gateway few = gatewaysAt(found, SECOND_GW).get(0);
        assertEquals(Set.of("t1", "t2", "t3"), units(found, few));
        assertEquals(2, few.inferred());
        assertEquals(12, found.standbyCopies().size());
        assertEquals(0, found.recordsDropped());
        assertEquals(Map.of(), found.leftOut());
    }

    @Test
    void thePathEnginesAnswerIsTheSameBeforeAndAfterTheDrawing() {
        sharedNetwork();
        TopologyGraph graph = graph();
        PathQuery query = PathQuery.of(SOURCE, DESTINATION, "tcp", 443).withIngress("u01", null);
        String before = PathEngine.analyze(graph, HopPolicySource.NONE, query, READ).toString();
        var found = PathMiddle.of(graph, sharedNetworkRecords(),
                n -> policies.getOrDefault(n.nodeId(), PathFirewallRules.Identifiers.NONE), List.of());
        assertTrue(found.built());
        assertEquals(before, PathEngine.analyze(graph, HopPolicySource.NONE, query, READ).toString());
    }

    @Test
    void anEqualPrefixWithAnEqualAddressIsAnotherNetwork() {
        behind("a", 10);
        behind("c", 30);
        behind("b", "cl-b", "p-b", "198.18.0.10", "ts-out", "198.51.100.20", List.of(route("0.0.0.0/0", SHARED_GW)));
        for (int i = 1; i <= 7; i++) {
            behind("e" + i, "cl-e" + i, "p-e" + i, "198.18.0.50", "ts-out", "198.51.100." + (50 + i),
                    List.of(route("0.0.0.0/0", SHARED_GW)));
        }
        var found = middle(records(1, fw("a"), sw("SW-TANGO")));

        assertEquals(1, found.gateways().size());
        assertEquals(Set.of("a", "c"), units(found, found.gateways().get(0)), "the recorded one keeps its place");
        assertEquals(Map.of("same_ip_elsewhere", 8), found.leftOut());
    }

    @Test
    void sitesThatContradictStayApartAndAUnitThatFitsBothIsNotPlaced() {
        segments.add(segment("ts-alpha", "198.51.100.0/25"));
        segments.add(segment("ts-bravo", "198.51.100.128/25"));
        List<InventoryRoute> routes = List.of(route("0.0.0.0/0", SHARED_GW));
        behind("a1", "cl-a1", "p1", "198.18.0.11", "ts-alpha", "198.51.100.11", routes);
        behind("a2", "cl-a2", "p2", "198.18.0.12", "ts-alpha", "198.51.100.12", routes);
        behind("b1", "cl-b1", "p3", "198.18.0.13", "ts-bravo", "198.51.100.141", routes);
        behind("b2", "cl-b2", "p4", "198.18.0.14", "ts-bravo", "198.51.100.142", routes);
        behind("c", "cl-c", "p5", "198.18.0.15", "ts-out", "198.51.100.200", routes);
        var sites = List.of(new PathMiddle.Site(Ipv4Prefix.parse("198.51.100.0/25").orElseThrow(), "Alpha"),
                new PathMiddle.Site(Ipv4Prefix.parse("198.51.100.128/25").orElseThrow(), "Bravo"));
        var found = middle(all(records(1, fw("a1"), sw("SW-TANGO")), records(1, fw("b1"), sw("SW-TANGO"))), sites);

        assertEquals(1, found.devices().size());
        assertEquals(Set.of(Set.of("a1", "a2"), Set.of("b1", "b2")),
                found.gateways().stream().map(g -> units(found, g)).collect(Collectors.toSet()));
        assertEquals(List.of(1, 1), found.gateways().stream().map(PathMiddle.Gateway::inferred).toList());
        assertEquals(Map.of("several_fit", 1), found.leftOut());
    }

    @Test
    void devicesThatContradictStayApartAndTheOthersJoinTheOneWithMoreRecords() {
        behind("a", 11);
        behind("b", 12);
        behind("c", 13);
        var found = middle(all(records(2, fw("a"), sw("SW-TANGO")), records(1, fw("b"), sw("SW-BRAVO"))));

        assertEquals(2, found.gateways().size());
        for (PathMiddle.Gateway g : found.gateways()) {
            boolean tango = deviceName(found, g).equals("SW-TANGO");
            assertEquals(tango ? Set.of("a", "c") : Set.of("b"), units(found, g));
            assertEquals(tango ? 2 : 1, g.records());
            assertEquals(0, g.against());
            assertEquals(tango ? 1 : 0, g.inferred());
        }

        var tied = middle(all(records(1, fw("a"), sw("SW-TANGO")), records(1, fw("b"), sw("SW-BRAVO"))));
        assertEquals(2, tied.gateways().size());
        assertEquals(Map.of("several_fit", 1), tied.leftOut());
    }

    @Test
    void theTwoFirewallsOfAReturnRecordAreCountedOverTheWholeNetwork() {
        List<InventoryRoute> specific = List.of(route("203.0.113.0/25", SHARED_GW));
        behind("a", "cl-a", "p-a", "198.18.0.11", "ts-out", "198.51.100.11", specific);
        var returning = records(1, sw("SW-TANGO-09"), fw("a"));
        assertEquals(Map.of("record_not_usable", 1), middle(returning).leftOut(), "one firewall only");

        behind("b", "cl-b", "p-b", "198.18.0.12", "ts-out", "198.51.100.12", specific);
        var found = middle(returning);
        assertEquals(Set.of("a", "b"), units(found, gatewaysAt(found, SHARED_GW).get(0)));
        assertEquals(Map.of(), found.leftOut());
    }

    @Test
    void aStandbyCopyWithAnotherRouteDoesNotDropTheRecord() {
        behind("a", 11);
        behind("s", null, "p-s", "198.18.0.11", "ts-out", "198.51.100.11", List.of(route("0.0.0.0/0", "198.18.0.2")));
        policies.put("s", policies.get("a"));
        var found = middle(records(1, fw("a"), sw("SW-TANGO-09")));

        assertEquals(0, found.recordsDropped());
        assertEquals(List.of(SHARED_GW), found.gateways().stream().map(PathMiddle.Gateway::address).toList());
        assertEquals(Map.of("no_record", 1), found.leftOut(), "the copy's own next hop");
    }

    @Test
    void aRouterThatWasReadStaysARouterHoweverManyFirewallsSendToIt() {
        behind("a", 11);
        behind("b", 12);
        behind("c", 13);
        reads.add(readDevice("dev-rt", "router", "cisco_iosxr", "RT-BRAVO-01", held(SHARED_GW + "/23")));
        var found = middle(records(1, fw("a"), new Hop("RT-BRAVO-01", "router", "Cisco", false, null)));

        assertEquals("router", holder(found, SHARED_GW).kind());
        assertEquals("DEVICE_READ", holder(found, SHARED_GW).evidence());
        assertEquals(List.of("RT-BRAVO-01"), holder(found, SHARED_GW).members());
    }

    @Test
    void routersAreJoinedLinkedAndListedByTheSameEvidenceAsSwitches() {
        reads.add(readDevice("dev-r1", "router", "cisco_iosxr", "RT-CORE-01", held("198.18.10.1/24"),
                virtual(10, "198.18.10.254/24"), held("198.18.0.1/30")));
        reads.add(readDevice("dev-r2", "router", "cisco_iosxr", "RT-CORE-02", held("198.18.10.2/24"),
                virtual(10, "198.18.10.254/24")));
        reads.add(readSwitch("dev-s", "SW-TANGO-07", held("198.18.0.2/30")));
        reads.add(readDevice("dev-r3", "router", "cisco_ios", "RT-ALONE-01", held("198.18.20.1/24")));
        var found = middle(List.of());

        assertEquals(List.of("SW-TANGO-07 - RT-CORE-01 x1"), linkNames(found));
        assertEquals(List.of(List.of("RT-ALONE-01")),
                found.otherSwitches().stream().map(PathMiddle.Device::members).toList());
        assertEquals("router", found.otherSwitches().get(0).kind());
    }

    @Test
    void aCiscoRouterThatThreeFirewallsSendToIsDrawnAsASwitch() {
        Hop router = new Hop("RT-BRAVO-01", "router", "Cisco", false, null);
        behind("a", 11);
        behind("b", 12);
        assertEquals("router", middle(records(1, fw("a"), router)).devices().get(0).kind());

        behind("c", 13);
        PathMiddle.Device drawn = middle(records(1, fw("a"), router)).devices().get(0);
        assertEquals("switch", drawn.kind());
        assertEquals("Cisco", drawn.vendor());
    }

    @Test
    void aNextHopAFirewallHoldsOrAnOverrideDeclaredApartJoinsNothing() {
        behind("a", 11);
        behind("b", 12);
        conflicts.add(new TopologyGraph.Conflict("tc-1", TopologyGraph.ConflictKind.DUPLICATE_PRIVATE_PREFIX,
                Optional.empty(), Optional.empty(), Optional.empty(), Ipv4Prefix.parse(SHARED_NET), Optional.empty(),
                List.of("a", "b"), TopologyGraph.Resolution.OVERRIDDEN));
        var declared = middle(records(1, fw("a"), sw("SW-TANGO")));
        assertEquals(Map.of("declared_apart", 1), declared.leftOut());

        conflicts.clear();
        behind("h", "cl-h", "p-h", SHARED_GW, "ts-out", "198.51.100.99", List.of());
        var held = middle(records(1, fw("a"), sw("SW-TANGO")));
        assertEquals(Set.of("a"), units(held, held.gateways().get(0)));
        assertEquals(Map.of("held_by_firewall", 1), held.leftOut());
    }

    // ------------------------------------------------------------------ the whole answer

    @Test
    void noRecordAndNoDeviceReadGivesNone() {
        firewall("a", "cl-a", 11, usual());
        var found = middle(List.of());
        assertFalse(found.built());
        assertEquals(0, found.records());
        assertEquals(List.of(), found.devices());
        assertEquals(List.of(), found.gateways());
        assertEquals(List.of(), found.attachments());
    }

    @Test
    void shuffledInputGivesTheSameAnswer() {
        firewall("a", "cl-a", 11, usual());
        firewall("b", "cl-b", 12, usual());
        List<AccessPathStore.PathRecord> records = new ArrayList<>(all(
                records(2, sw("SW-BRAVO-01"), fw("a"), sw("SW-TANGO-01"), sw("SW-TANGO-02")),
                records(2, fw("b"), lb("LB-TANGO-01"), aci("ACI-TANGO"))));
        var expected = middle(records);
        for (int seed = 1; seed <= 5; seed++) {
            Collections.shuffle(records, new Random(seed));
            Collections.shuffle(nodes, new Random(seed));
            Collections.shuffle(attachments, new Random(seed));
            assertEquals(expected, middle(records));
        }
    }

    @Test
    void theMapCarriesTheObjectAndAMaskedSessionSeesPseudonymsNumberedSitesAndTheMapsAddresses() {
        firewall("a", "cl-a", 11, usual());
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(1, READ));
        when(store.newestPathRecords(PathMiddleService.MAX_RECORDS))
                .thenReturn(records(1, fw("a"), sw("SW-TANGO-09")));
        var ipam = mock(IpamNetworkRepository.class);
        var attributes = new IpamNetworkRepository.Attributes(null, null, null, null, null, null, "Synthetic Campus", null,
                null, null);
        when(ipam.all()).thenReturn(List.of(new IpamNetworkRepository.Network("n1", "CSV",
                new IpamNetworkRepository.ImportRow("default", "198.51.100.0/24", false, null, null, attributes),
                IpamNetworkRepository.Assigned.NONE, IpamNetworkRepository.Assigned.NONE,
                IpamNetworkRepository.Assigned.NONE, null, null, null, null, READ, null)));
        byte[] key = new byte[32];
        var names = new TopologyNamePseudonymizer(key);
        var ips = new SubnetPreservingIpMasker(key);
        var service = new PathMiddleService(store, () -> n -> policies.getOrDefault(n.nodeId(),
                PathFirewallRules.Identifiers.NONE), ipam, names, ips, MiddleReadSource.NONE);

        Map<String, Object> plain = TopologyView.map(Optional.of(graph()), service, false);
        Map<String, Object> without = TopologyView.map(Optional.of(graph()));
        assertFalse(without.containsKey("middle"));
        assertEquals(without, plain.entrySet().stream().filter(e -> !e.getKey().equals("middle")).collect(
                LinkedHashMap::new, (m, e) -> m.put(e.getKey(), e.getValue()), LinkedHashMap::putAll),
                "nothing else in the answer changed");
        assertEquals("Synthetic Campus", first(plain, "devices").get("site"));
        assertEquals("SW-TANGO-09", first(plain, "devices").get("name"));

        var advice = new PrivacyMaskingResponseBodyAdvice(ips, names);
        Object masked = advice.maskObject(TopologyView.map(Optional.of(graph()), service, true), null);
        String text = masked.toString();
        assertFalse(text.contains("SW-TANGO-09"), text);
        assertFalse(text.contains("Synthetic Campus"), text);
        assertFalse(text.contains("198.51.100."), text);
        Map<?, ?> body = (Map<?, ?>) masked;
        assertEquals("Site 1", first(body, "devices").get("site"));
        assertTrue(first(body, "devices").get("name").toString().startsWith("UNKNOWN-HOST-"));
        assertEquals("md-1", first(body, "devices").get("id"));
        assertEquals("md-1", first(body, "gateways").get("device_id"));
        Set<String> linkAddresses = ((List<?>) body.get("links")).stream()
                .map(l -> String.valueOf(((Map<?, ?>) l).get("address")).replaceAll("/.*", "")).collect(Collectors.toSet());
        assertTrue(linkAddresses.contains(String.valueOf(first(body, "attachments").get("address"))),
                "the masked address equals the map's: " + linkAddresses);

        verify(store, times(1)).newestPathRecords(PathMiddleService.MAX_RECORDS);
    }

    // ------------------------------------------------------------------ a read device stands in a network

    private static MiddleReadSource.Held self(String address, boolean floating) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null, floating, false);
    }

    private static MiddleReadSource.Held service(String address) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null, false, true);
    }

    private static MiddleReadSource.NextHop to(String address, boolean defaultRoute) {
        return new MiddleReadSource.NextHop(address, defaultRoute);
    }

    private static MiddleReadSource.Read balancer(String id, String name, List<MiddleReadSource.NextHop> nextHops,
            int otherDomain, MiddleReadSource.Held... addresses) {
        return new MiddleReadSource.Read(id, "load_balancer", "f5_bigip", Optional.of(name), READ, List.of(addresses),
                nextHops, otherDomain);
    }

    private static void addsUp(PathMiddle.Result result) {
        result.coverage().forEach(c -> assertEquals(c.read(),
                c.drawn() + c.notDrawn().values().stream().mapToInt(Integer::intValue).sum(), c.kind()));
    }

    @Test
    void aLoadBalancerInsideAFirewallsNetworkIsAttachedThoughNobodyRoutesToIt() {
        firewall("a", "cl-a", 11, usual());
        reads.add(balancer("dev-f5", "LB-TANGO-01", List.of(to("192.0.2.11", true), to("192.0.2.200", false)), 0,
                self("192.0.2.50/24", false), service("198.51.100.77")));
        var found = middle(List.of());

        assertEquals(1, found.devices().size());
        assertEquals(PathMiddle.DEVICE_READ, found.devices().get(0).evidence());
        assertEquals(List.of(), found.gateways());
        assertEquals(List.of(new PathMiddle.NetworkOf("md-1", "ts-in", "192.0.2.50", "DEVICE_READ", false)),
                found.networksOf(), "the virtual server address alone puts it in no network");
        assertEquals(List.of(new PathMiddle.NextHopOf("md-1", "192.0.2.11", "a", true),
                new PathMiddle.NextHopOf("md-1", "192.0.2.200", null, false)), found.nextHops());
        assertEquals(List.of(new PathMiddle.Link("md-1", "a", 0)), found.links());
        assertEquals(List.of(new PathMiddle.Coverage("load_balancer", 1, 1, Map.of())), found.coverage());
    }

    @Test
    void twoUnitsWithOneFloatingAddressOnOneNetworkAreOneObject() {
        firewall("a", "cl-a", 11, usual());
        reads.add(balancer("dev-f5b", "LB-TANGO-02", List.of(), 0, self("192.0.2.22/24", false),
                self("192.0.2.20/24", true)));
        reads.add(balancer("dev-f5a", "LB-TANGO-01", List.of(), 0, self("192.0.2.21/24", false),
                self("192.0.2.20/24", true)));
        var found = middle(List.of());

        assertEquals(1, found.devices().size());
        assertEquals(List.of("LB-TANGO-01", "LB-TANGO-02"), found.devices().get(0).members());
        assertFalse(found.devices().get(0).shownTogether(), "proven, not a drawing choice");
        assertEquals(List.of("192.0.2.20 true", "192.0.2.21 false", "192.0.2.22 false"),
                found.networksOf().stream().map(n -> n.address() + " " + n.floating()).toList());
        assertEquals(List.of(new PathMiddle.Coverage("load_balancer", 2, 2, Map.of())), found.coverage());
    }

    @Test
    void anEqualPrivateNetworkInTwoSitesIsAmbiguousUntilAnotherNetworkSaysTheSite() {
        segments.add(segment("p-a", "198.18.0.0/24"));
        segments.add(segment("p-b", "198.18.0.0/24"));
        unit("a", "check_point", "cl-a", List.of());
        attach("a", "p-a", "eth1", "198.18.0.11", "cluster_virtual");
        attach("a", "ts-in", "eth2", "192.0.2.11", "cluster_virtual");
        unit("b", "check_point", "cl-b", List.of());
        attach("b", "p-b", "eth1", "198.18.0.12", "cluster_virtual");
        attach("b", "ts-out", "eth2", "198.51.100.12", "cluster_virtual");
        var sites = List.of(new PathMiddle.Site(Ipv4Prefix.parse("192.0.2.0/24").orElseThrow(), "Alpha"),
                new PathMiddle.Site(Ipv4Prefix.parse("198.51.100.0/24").orElseThrow(), "Bravo"));
        reads.add(balancer("dev-f5", "LB-TANGO-01", List.of(), 0, self("198.18.0.100/24", false)));

        var unknown = middle(List.of(), sites);
        assertEquals(List.of(), unknown.devices());
        assertEquals(List.of(), unknown.networksOf());
        assertEquals(List.of(new PathMiddle.Coverage("load_balancer", 1, 0, Map.of("AMBIGUOUS_NETWORK", 1))),
                unknown.coverage());

        reads.set(0, balancer("dev-f5", "LB-TANGO-01", List.of(), 0, self("198.18.0.100/24", false),
                self("192.0.2.100/24", false)));
        assertEquals(List.of("p-a", "ts-in"),
                middle(List.of(), sites).networksOf().stream().map(PathMiddle.NetworkOf::networkId).toList());
    }

    @Test
    void aNextHopASwitchHoldsIsFoundAndLinksTheTwo() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-sw", "SW-TANGO-01", held("192.0.2.2/24")));
        reads.add(new MiddleReadSource.Read("dev-ns", "load_balancer", "citrix_adc", Optional.of("NS-TANGO-01"), READ,
                List.of(self("192.0.2.60/24", false)), List.of(to("192.0.2.2", true)), 0));
        var found = middle(List.of());

        assertEquals(List.of("switch", "load_balancer"), found.devices().stream().map(PathMiddle.Device::kind).toList());
        assertEquals(List.of(new PathMiddle.NextHopOf("md-2", "192.0.2.2", "md-1", true)), found.nextHops());
        assertEquals(List.of(new PathMiddle.Link("md-1", "md-2", 0, 1)), found.links());
    }

    @Test
    void everyReadDeviceIsCountedAsDrawnOrWithOneReason() {
        firewall("a", "cl-a", 11, usual());
        reads.add(balancer("dev-1", "LB-TANGO-01", List.of(), 0, self("192.0.2.50/28", false)));
        reads.add(balancer("dev-2", "LB-TANGO-02", List.of(), 0, self("203.0.113.130/25", false)));
        reads.add(balancer("dev-3", "LB-TANGO-03", List.of(), 0, service("192.0.2.51")));
        reads.add(balancer("dev-4", "LB-TANGO-04", List.of(), 2));
        reads.add(readSwitch("dev-5", "SW-TANGO-01"));
        var found = middle(List.of());

        assertEquals(1, found.devices().size());
        assertEquals(List.of(new PathMiddle.Coverage("switch", 1, 0, Map.of("NO_ADDRESS", 1)),
                new PathMiddle.Coverage("load_balancer", 4, 1,
                        Map.of("NO_NETWORK_IN_MAP", 1, "NO_ADDRESS", 1, "OTHER_ROUTE_DOMAIN", 1))), found.coverage());
        addsUp(found);
    }

    @Test
    void theStandingDevicesChangeNothingInThePathEnginesAnswerAndAreMaskedForAiview() {
        firewall("a", "cl-a", 11, usual());
        reads.add(balancer("dev-f5", "LB-TANGO-01", List.of(to("192.0.2.11", true)), 1, self("192.0.2.50/24", false)));
        TopologyGraph graph = graph();
        PathQuery query = PathQuery.of(SOURCE, DESTINATION, "tcp", 443).withIngress("a", null);
        String before = PathEngine.analyze(graph, HopPolicySource.NONE, query, READ).toString();
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        byte[] key = new byte[32];
        var names = new TopologyNamePseudonymizer(key);
        var ips = new SubnetPreservingIpMasker(key);
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null, names, ips,
                source(reads));

        Object masked = new PrivacyMaskingResponseBodyAdvice(ips, names)
                .maskObject(TopologyView.map(Optional.of(graph), service, true), null);
        assertEquals(before, PathEngine.analyze(graph, HopPolicySource.NONE, query, READ).toString());

        String text = masked.toString();
        assertFalse(text.contains("LB-TANGO-01"), text);
        assertFalse(text.contains("192.0.2."), text);
        Map<?, ?> body = (Map<?, ?>) masked;
        assertEquals("ts-in", String.valueOf(first(body, "networks_of").get("network_id")));
        assertEquals("a", String.valueOf(first(body, "next_hops").get("holder_id")));
        assertEquals(true, first(body, "next_hops").get("default"));
        assertEquals("load_balancer", String.valueOf(first(body, "coverage").get("kind")));
        assertEquals(1, first(body, "coverage").get("drawn"));
        assertEquals("f5_bigip", String.valueOf(first(body, "devices").get("vendor")));
        assertEquals(String.valueOf(first(body, "next_hops").get("device_id")),
                String.valueOf(first(body, "devices").get("id")));
    }

    // ------------------------------------------------------------------ a load balancer behind its default gateway

    /** A network that no firewall of the estate holds an address on. */
    private static final String BEHIND = "198.18.5.1";

    private static MiddleReadSource.Read fabric(String id, String name, MiddleReadSource.Held... addresses) {
        return readDevice(id, "aci", "cisco_apic", name, addresses);
    }

    private static MiddleReadSource.Read behindFabric(String id, String name, String address, String gateway) {
        return balancer(id, name, List.of(to(gateway, true)), 0, self(address + "/24", false));
    }

    private static List<String> attached(PathMiddle.Result result) {
        return result.devices().stream().map(d -> d.kind() + " " + d.attachedBy()).toList();
    }

    @Test
    void aLoadBalancerBehindAFabricGatewayIsAttachedToTheFabric() {
        firewall("a", "cl-a", 11, usual());
        reads.add(behindFabric("dev-f5", "LB-TANGO-01", "198.18.5.10", BEHIND));
        reads.add(fabric("dev-apic", "APIC-TANGO-01", held(BEHIND + "/24")));
        reads.add(fabric("dev-apic2", "APIC-TANGO-02", held("198.18.9.1/24")));
        var found = middle(List.of());

        assertTrue(found.built());
        assertEquals(List.of("aci null", "load_balancer DEFAULT_GATEWAY"), attached(found),
                "the fabric is drawn for the balancer it holds; the one that holds none is not");
        assertEquals(List.of(new PathMiddle.Link("md-1", "md-2", 0, 1)), found.links());
        assertEquals(List.of(new PathMiddle.NextHopOf("md-2", BEHIND, "md-1", true)), found.nextHops());
        assertEquals(List.of(), found.networksOf());
        assertEquals(List.of(new PathMiddle.Coverage("aci", 2, 1, Map.of("NO_NETWORK_IN_MAP", 1)),
                new PathMiddle.Coverage("load_balancer", 1, 1, Map.of())), found.coverage());
        addsUp(found);
    }

    @Test
    void theSameDefaultGatewayInTwoFabricsDecidesNothing() {
        firewall("a", "cl-a", 11, usual());
        reads.add(behindFabric("dev-f5", "LB-TANGO-01", "198.18.5.10", BEHIND));
        reads.add(fabric("dev-apic", "APIC-TANGO-01", held(BEHIND + "/24")));
        reads.add(fabric("dev-apic2", "APIC-TANGO-02", held(BEHIND + "/24")));
        var found = middle(List.of());

        assertEquals(List.of(), found.devices());
        assertEquals(List.of(new PathMiddle.Coverage("aci", 2, 0, Map.of("NO_NETWORK_IN_MAP", 2)),
                new PathMiddle.Coverage("load_balancer", 1, 0, Map.of("AMBIGUOUS_NETWORK", 1))), found.coverage());
    }

    @Test
    void aFirewallThatHoldsTheDefaultGatewaySaysWhichOfTwoEqualNetworksItIs() {
        segments.add(segment("p-a", "198.18.0.0/24"));
        segments.add(segment("p-b", "198.18.0.0/24"));
        unit("a", "check_point", "cl-a", List.of());
        attach("a", "p-a", "eth1", "198.18.0.11", "cluster_virtual");
        unit("b", "check_point", "cl-b", List.of());
        attach("b", "p-b", "eth1", "198.18.0.12", "cluster_virtual");
        reads.add(behindFabric("dev-f5", "LB-TANGO-01", "198.18.0.100", "198.18.0.11"));
        var found = middle(List.of());

        assertEquals(List.of("load_balancer DEFAULT_GATEWAY"), attached(found));
        assertEquals(List.of(new PathMiddle.Link("md-1", "a", 0)), found.links());
        assertEquals(List.of(new PathMiddle.NextHopOf("md-1", "198.18.0.11", "a", true)), found.nextHops());
        assertEquals(List.of(new PathMiddle.Coverage("load_balancer", 1, 1, Map.of())), found.coverage());
    }

    @Test
    void aLoadBalancerWithANetworkAndAGatewayStaysAttachedByTheNetwork() {
        firewall("a", "cl-a", 11, usual());
        reads.add(behindFabric("dev-f5", "LB-TANGO-01", "192.0.2.50", IN));
        reads.add(fabric("dev-apic", "APIC-TANGO-01", held(IN + "/24")));
        // A gateway the firewalls send to, with no network of its own: its default gateway is elsewhere.
        reads.add(balancer("dev-ns", "NS-TANGO-02", List.of(to(BEHIND, true)), 0, held(OUT),
                self("198.18.5.20/24", false)));
        reads.add(fabric("dev-apic2", "APIC-TANGO-02", held(BEHIND + "/24")));
        var found = middle(List.of());

        assertEquals(List.of("aci NETWORK", "aci null", "load_balancer NETWORK", "load_balancer NETWORK"),
                attached(found), "the second fabric is drawn for the network it shares, not for a default gateway");
        assertEquals(List.of("ts-in"),
                found.networksOf().stream().map(PathMiddle.NetworkOf::networkId).distinct().toList());
    }

    @Test
    void aDefaultGatewayThatNobodyReadHoldsIsCountedWithItsReason() {
        firewall("a", "cl-a", 11, usual());
        reads.add(behindFabric("dev-1", "LB-TANGO-01", "198.18.5.10", BEHIND));
        reads.add(behindFabric("dev-2", "LB-TANGO-02", "198.18.6.10", "198.18.6.1"));
        reads.add(balancer("dev-3", "LB-TANGO-03", List.of(to("198.18.7.1", false)), 0, self("198.18.7.10/24", false)));
        // The same address on a smaller network is not this gateway.
        reads.add(fabric("dev-apic", "APIC-TANGO-01", held("198.18.6.1/30")));
        var found = middle(List.of());

        assertEquals(List.of(), found.devices());
        assertEquals(List.of(new PathMiddle.Coverage("aci", 1, 0, Map.of("NO_NETWORK_IN_MAP", 1)),
                new PathMiddle.Coverage("load_balancer", 3, 0,
                        Map.of("DEFAULT_GATEWAY_NOT_READ", 2, "NO_NETWORK_IN_MAP", 1))), found.coverage());
        addsUp(found);
    }

    @Test
    void attachingByDefaultGatewayChangesNothingInThePathEnginesAnswerAndIsMaskedForAiview() {
        firewall("a", "cl-a", 11, usual());
        reads.add(behindFabric("dev-f5", "LB-TANGO-01", "198.18.5.10", BEHIND));
        reads.add(fabric("dev-apic", "APIC-TANGO-01", held(BEHIND + "/24")));
        TopologyGraph graph = graph();
        PathQuery query = PathQuery.of(SOURCE, DESTINATION, "tcp", 443).withIngress("a", null);
        String before = PathEngine.analyze(graph, HopPolicySource.NONE, query, READ).toString();
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        byte[] key = new byte[32];
        var names = new TopologyNamePseudonymizer(key);
        var ips = new SubnetPreservingIpMasker(key);
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null, names, ips,
                source(reads));

        Object masked = new PrivacyMaskingResponseBodyAdvice(ips, names)
                .maskObject(TopologyView.map(Optional.of(graph), service, true), null);
        assertEquals(before, PathEngine.analyze(graph, HopPolicySource.NONE, query, READ).toString());

        String text = masked.toString();
        assertFalse(text.contains("LB-TANGO-01") || text.contains("APIC-TANGO-01"), text);
        assertFalse(text.contains("198.18.5."), text);
        List<?> devices = (List<?>) ((Map<?, ?>) ((Map<?, ?>) masked).get("middle")).get("devices");
        assertEquals("DEFAULT_GATEWAY", String.valueOf(((Map<?, ?>) devices.get(1)).get("attached_by")));
    }

    private static Map<?, ?> first(Map<?, ?> body, String list) {
        return (Map<?, ?>) ((List<?>) ((Map<?, ?>) body.get("middle")).get(list)).get(0);
    }
    // ------------------------------------------------------------------ links by the networks two devices share

    private static MiddleReadSource.Held management(String address) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null, false, false, true, false);
    }

    private static MiddleReadSource.Held keepalive(String address) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null, false, false, false, true);
    }

    /** Every link as "first member - first member x shared networks". */
    private static List<String> linkNames(PathMiddle.Result result) {
        Map<String, String> names = result.devices().stream()
                .collect(Collectors.toMap(PathMiddle.Device::id, d -> d.members().get(0)));
        return result.links().stream()
                .map(l -> names.get(l.a()) + " - " + names.get(l.b()) + " x" + l.sharedNetworks()).sorted().toList();
    }

    @Test
    void twoSwitchesThatShareANetworkAreLinkedThoughNoFirewallIsThere() {
        reads.add(readSwitch("dev-1", "SW-TANGO-01", held("198.18.0.1/30"), held("198.18.0.5/30")));
        reads.add(readSwitch("dev-2", "SW-TANGO-02", held("198.18.0.2/30"), held("198.18.0.6/30")));
        var found = middle(List.of());

        assertEquals(List.of("SW-TANGO-01 - SW-TANGO-02 x2"), linkNames(found));
        assertEquals(List.of(PathMiddle.DEVICE_READ, PathMiddle.DEVICE_READ),
                found.devices().stream().map(PathMiddle.Device::evidence).toList());
        assertEquals(Map.of("switch", 2), found.linked());
        assertEquals(List.of(), found.otherSwitches());
        assertEquals(List.of(), found.unreadLinks(), "both ends are read");
    }

    @Test
    void aPairWithTwoNeighboursHasOneLineToEach() {
        reads.add(readSwitch("dev-1", "SW-CORE-01", held("198.18.10.1/24"), virtual(10, "198.18.10.254/24"),
                held("198.18.0.1/30")));
        reads.add(readSwitch("dev-2", "SW-CORE-02", held("198.18.10.2/24"), virtual(10, "198.18.10.254/24"),
                held("198.18.0.5/30")));
        reads.add(readSwitch("dev-3", "SW-TANGO-07", held("198.18.0.2/30")));
        reads.add(readSwitch("dev-4", "SW-TANGO-08", held("198.18.0.6/30")));
        var found = middle(List.of());

        assertEquals(List.of("SW-CORE-01 - SW-TANGO-07 x1", "SW-CORE-01 - SW-TANGO-08 x1"), linkNames(found));
    }

    @Test
    void aManagementNetworkAKeepaliveContextAndAnAddressInTwoPlacesLinkNothing() {
        reads.add(readSwitch("dev-1", "SW-TANGO-01", management("198.18.1.1/24")));
        reads.add(readSwitch("dev-2", "SW-TANGO-02", management("198.18.1.2/24")));
        reads.add(readSwitch("dev-3", "SW-TANGO-03", keepalive("198.18.2.1/30")));
        reads.add(readSwitch("dev-4", "SW-TANGO-04", keepalive("198.18.2.2/30")));
        // One address of the network held twice: it is used in several places.
        reads.add(readSwitch("dev-5", "SW-TANGO-05", held("198.18.3.1/30")));
        reads.add(readSwitch("dev-6", "SW-TANGO-06", held("198.18.3.2/30")));
        reads.add(readSwitch("dev-7", "SW-TANGO-07", held("198.18.3.1/30")));
        var found = middle(List.of());

        assertEquals(List.of(), found.links());
        assertEquals(List.of(), found.devices());
        assertEquals(7, found.otherSwitches().size(), "not drawn, still listed");
        assertEquals(Map.of(), found.linked());
        assertEquals(List.of(), found.unreadLinks(), "none of these ends is a link nobody reads");
    }

    @Test
    void theManagementNetworkPlacesOnlyADeviceThatHasNoOtherNetwork() {
        firewall("a", "cl-a", 11, usual());
        reads.add(readSwitch("dev-1", "SW-TANGO-01", management("192.0.2.40/24"), held("198.18.0.1/30")));
        reads.add(readSwitch("dev-2", "SW-TANGO-02", management("192.0.2.41/24")));
        var found = middle(List.of());

        assertEquals(List.of(List.of("SW-TANGO-02")), found.devices().stream().map(PathMiddle.Device::members).toList());
        assertEquals(List.of(new PathMiddle.NetworkOf("md-1", "ts-in", "192.0.2.41", "DEVICE_READ", false, true)),
                found.networksOf());
        assertEquals(List.of(List.of("SW-TANGO-01")),
                found.otherSwitches().stream().map(PathMiddle.Device::members).toList());
    }

    @Test
    void aPointToPointEndNobodyReadAnswersIsCountedOnItsDevice() {
        reads.add(readSwitch("dev-1", "SW-TANGO-01", held("198.18.0.9/30"), held("198.18.0.13/30"),
                held("198.18.0.14/30"), held("198.18.5.1/24"), held("198.18.0.16/31")));
        var found = middle(List.of());

        assertEquals(List.of(2), found.otherSwitches().stream().map(PathMiddle.Device::unreadLinks).toList());
        assertEquals(List.of(
                new PathMiddle.UnreadLink("md-1", "198.18.0.16", "198.18.0.16/31", List.of("198.18.0.17")),
                new PathMiddle.UnreadLink("md-1", "198.18.0.9", "198.18.0.8/30", List.of("198.18.0.10"))),
                found.unreadLinks().stream().sorted(Comparator.comparing(PathMiddle.UnreadLink::address)).toList(),
                "not the link whose two ends it holds itself, nor a network larger than /29");
        assertEquals(List.of(), found.devices(), "no device is invented for the far side");
    }

    @Test
    void theSharedLinksAreMaskedForAiview() {
        reads.add(readSwitch("dev-1", "SW-TANGO-01", held("198.18.0.1/30"), held("198.18.0.9/30")));
        reads.add(readSwitch("dev-2", "SW-TANGO-02", held("198.18.0.2/30")));
        reads.add(readSwitch("dev-3", "SW-TANGO-03", held("198.18.7.1/30")));
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        byte[] key = new byte[32];
        var names = new TopologyNamePseudonymizer(key);
        var ips = new SubnetPreservingIpMasker(key);
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null, names, ips,
                source(reads));

        Object masked = new PrivacyMaskingResponseBodyAdvice(ips, names)
                .maskObject(TopologyView.map(Optional.of(graph()), service, true), null);
        String text = masked.toString();
        assertFalse(text.contains("SW-TANGO-"), text);
        assertFalse(text.contains("198.18."), text);
        Map<?, ?> body = (Map<?, ?>) masked;
        assertEquals(1, first(body, "links").get("shared_networks"));
        assertEquals("DEVICE_READ", String.valueOf(first(body, "links").get("evidence")));
        assertEquals("md-1", String.valueOf(first(body, "unread_links").get("device_id")));
        assertEquals(1, ((List<?>) ((Map<?, ?>) body.get("middle")).get("other_switches")).size());
    }

    @Test
    void linksAndUnreadEndsStopAtTheLimitAndSayHowManyMore() {
        reads.add(readSwitch("dev-1", "SW-TANGO-01", held("198.18.0.1/30"), held("198.18.0.5/30"),
                held("198.18.0.9/30"), held("198.18.0.13/30")));
        reads.add(readSwitch("dev-2", "SW-TANGO-02", held("198.18.0.2/30")));
        reads.add(readSwitch("dev-3", "SW-TANGO-03", held("198.18.0.6/30")));
        var found = PathMiddle.of(graph(), List.of(), n -> PathFirewallRules.Identifiers.NONE, List.of(), reads,
                new PathMiddle.Limits(500, 1_000, 10_000, 1));

        assertEquals(1, found.links().size());
        assertEquals(1, found.cut().links());
        assertEquals(1, found.unreadLinks().size());
        assertEquals(1, found.unreadLinksCut());
    }

    // ------------------------------------------------------------------ one address, two devices: the firewalls' site

    private static List<PathMiddle.Site> located(String... blockThenSite) {
        List<PathMiddle.Site> out = new ArrayList<>();
        for (int i = 0; i < blockThenSite.length; i += 2) {
            out.add(new PathMiddle.Site(Ipv4Prefix.parse(blockThenSite[i]).orElseThrow(), blockThenSite[i + 1]));
        }
        return out;
    }

    /** The inside network is in Alpha, so the firewall is; the outside network has no location of its own. */
    private static final List<PathMiddle.Site> TWO_PLACES = located("192.0.2.0/24", "Alpha", "198.18.1.0/24", "Alpha",
            "198.18.2.0/24", "Bravo");

    private void twoHolders(MiddleReadSource.Held... second) {
        reads.clear();
        reads.add(readSwitch("dev-s1", "SW-TANGO-01", held(OUT + "/24"), held("198.18.1.1/24")));
        List<MiddleReadSource.Held> addresses = new ArrayList<>(List.of(held(OUT + "/24")));
        addresses.addAll(List.of(second));
        reads.add(readSwitch("dev-s2", "SW-TANGO-02", addresses.toArray(MiddleReadSource.Held[]::new)));
    }

    @Test
    void ofTwoDevicesThatHoldOneAddressTheOneInTheFirewallsSiteHoldsItWhenTheOtherIsElsewhere() {
        firewall("a", "cl-a", 11, usual());
        twoHolders(held("198.18.2.1/24"));
        var found = middle(List.of(), TWO_PLACES);

        assertEquals(List.of("SW-TANGO-01"), holder(found, OUT).members());
        assertEquals(PathMiddle.DEVICE_READ, holder(found, OUT).evidence());
        assertEquals(List.of(), found.unheld());
        assertFalse(found.leftOut().containsKey("two_read_devices"));
    }

    @Test
    void anAddressStaysUnheldWhereTheSitesDoNotRuleAllButOneOut() {
        firewall("a", "cl-a", 11, usual());
        // The second is nowhere known: it cannot be ruled out.
        twoHolders();
        assertEquals(1, middle(List.of(), TWO_PLACES).unheld().size());
        // Both are in the firewall's site.
        twoHolders(held("198.18.1.2/24"));
        assertEquals(1, middle(List.of(), TWO_PLACES).unheld().size());
        // The firewall's site is not known.
        twoHolders(held("198.18.2.1/24"));
        var unsited = middle(List.of(), located("198.18.1.0/24", "Alpha", "198.18.2.0/24", "Bravo"));
        assertEquals(1, unsited.unheld().size());
        // The network has one location of its own: both hold an address in it.
        var oneNetwork = middle(List.of(), located("192.0.2.0/24", "Alpha", "198.18.1.0/24", "Alpha", "198.18.2.0/24",
                "Bravo", "198.51.100.0/24", "Alpha"));
        assertEquals(1, oneNetwork.unheld().size());
        assertEquals(List.of(), oneNetwork.gateways());
        assertEquals(1, oneNetwork.leftOut().get("two_read_devices"));
    }

    @Test
    void oneAddressInTwoSitesIsHeldByEachSitesOwnDevice() {
        segments.add(segment("p-a", "198.18.0.0/24"));
        segments.add(segment("p-b", "198.18.0.0/24"));
        unit("a", "check_point", "cl-a", List.of(route("0.0.0.0/0", "198.18.0.1")));
        attach("a", "p-a", "eth1", "198.18.0.11", "cluster_virtual");
        attach("a", "ts-in", "eth2", "192.0.2.11", "cluster_virtual");
        unit("b", "check_point", "cl-b", List.of(route("0.0.0.0/0", "198.18.0.1")));
        attach("b", "p-b", "eth1", "198.18.0.12", "cluster_virtual");
        attach("b", "ts-out", "eth2", "198.51.100.12", "cluster_virtual");
        var sites = located("192.0.2.0/24", "Alpha", "198.51.100.0/24", "Bravo", "198.18.1.0/24", "Alpha",
                "198.18.2.0/24", "Bravo");
        reads.add(readSwitch("dev-s1", "SW-TANGO-01", held("198.18.0.1/24"), held("198.18.1.1/24")));
        reads.add(readSwitch("dev-s2", "SW-TANGO-02", held("198.18.0.1/24"), held("198.18.2.1/24")));
        var found = middle(List.of(), sites);

        assertEquals(List.of(), found.unheld());
        assertEquals(Map.of("SW-TANGO-01", Set.of("a"), "SW-TANGO-02", Set.of("b")),
                gatewaysAt(found, "198.18.0.1").stream()
                        .collect(Collectors.toMap(g -> deviceName(found, g), g -> units(found, g))));
    }

    // ------------------------------------------------------------------ a standby copy is not a second place

    private void originalAndSingle(String singleHost) {
        segments.add(segment("p-a", "198.18.0.0/24"));
        segments.add(segment("p-s", "198.18.0.0/24"));
        unit("a", "check_point", "cl-a", List.of());
        attach("a", "p-a", "eth1", "198.18.0.11", "cluster_virtual");
        attach("a", "ts-in", "eth2", "192.0.2.11", "cluster_virtual");
        unit("s", "check_point", null, List.of());
        attach("s", "p-s", "eth1", "198.18.0." + singleHost, "member");
        attach("s", "ts-in", "eth2", "192.0.2." + singleHost, "member");
        reads.add(balancer("dev-f5", "LB-TANGO-01", List.of(), 0, self("198.18.0.100/24", false)));
    }

    @Test
    void theSegmentOfAStandbyCopyDoesNotMakeANetworkAmbiguous() {
        originalAndSingle("11");
        var found = middle(List.of());

        assertEquals(1, found.standbyCopies().size());
        assertEquals(List.of("p-a"), found.networksOf().stream().map(PathMiddle.NetworkOf::networkId).toList());
        assertEquals(List.of(new PathMiddle.Coverage("load_balancer", 1, 1, Map.of())), found.coverage());
    }

    @Test
    void theSegmentOfAnotherFirewallStillMakesTheNetworkAmbiguous() {
        originalAndSingle("12");
        var found = middle(List.of());

        assertEquals(List.of(), found.standbyCopies());
        assertEquals(List.of(), found.networksOf());
        assertEquals(List.of(new PathMiddle.Coverage("load_balancer", 1, 0, Map.of("AMBIGUOUS_NETWORK", 1))),
                found.coverage());
    }

    // ------------------------------------------------------------------ a default gateway on a network not stood in

    /** The balancer stands inside; its other network is in two places, and only the firewalls there say which. */
    private PathMiddle.Result standingWithGateway(String secondHost, String gateway, boolean defaultRoute) {
        firewall("c", "cl-c", 13, usual());
        segments.add(segment("p-a", "198.18.0.0/24"));
        segments.add(segment("p-b", "198.18.0.0/24"));
        unit("a", "check_point", "cl-a", List.of());
        attach("a", "p-a", "eth1", "198.18.0.11", "cluster_virtual");
        unit("b", "check_point", "cl-b", List.of());
        attach("b", "p-b", "eth1", "198.18.0." + secondHost, "cluster_virtual");
        reads.add(balancer("dev-f5", "LB-TANGO-01", List.of(to(gateway, defaultRoute)), 0,
                self("192.0.2.50/24", false), self("198.18.0.100/24", false)));
        return middle(List.of());
    }

    @Test
    void aStandingLoadBalancerIsLinkedToTheFirewallThatHoldsItsDefaultGatewayElsewhere() {
        var found = standingWithGateway("12", "198.18.0.11", true);

        assertEquals(List.of("ts-in"), found.networksOf().stream().map(PathMiddle.NetworkOf::networkId).toList());
        assertEquals(List.of(new PathMiddle.NextHopOf("md-1", "198.18.0.11", "a", true)), found.nextHops());
        assertEquals(List.of(new PathMiddle.Link("md-1", "a", 0)), found.links());
        assertEquals(Map.of("load_balancer", 1), found.linked());
    }

    @Test
    void aDefaultGatewayThatTwoFirewallsHoldInTwoPlacesLinksNothing() {
        var found = standingWithGateway("11", "198.18.0.11", true);

        assertEquals(List.of(new PathMiddle.NextHopOf("md-1", "198.18.0.11", null, true)), found.nextHops());
        assertEquals(List.of(), found.links());
    }

    @Test
    void aNextHopThatIsNoDefaultRouteIsNotLookedForOnANetworkNotStoodIn() {
        var found = standingWithGateway("12", "198.18.0.11", false);

        assertEquals(List.of(new PathMiddle.NextHopOf("md-1", "198.18.0.11", null, false)), found.nextHops());
        assertEquals(List.of(), found.links());
    }
}
