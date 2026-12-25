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
        return new TopologyGraph("tps-1", READ, nodes, segments, attachments, List.of(), List.of(), List.of(),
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
                n -> policies.getOrDefault(n.nodeId(), PathFirewallRules.Identifiers.NONE), sites);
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

    @Test
    void aSwitchThatWasReadHoldsItsAddressWhateverTheRecordsSay() {
        firewall("a", "cl-a", 11, usual());
        nodes.add(new TopologyGraph.Node("s", TopologyGraph.NodeKind.ROUTER, "cisco_nxos", Optional.empty(), "default",
                Optional.of("default"), List.of(new TopologyGraph.Member("dev-s", Optional.of("SW-TANGO-07"),
                        Optional.empty(), Optional.empty(), Optional.of(READ))), Optional.of("dev-s"), Set.of(), List.of()));
        attach("s", "ts-out", "Vlan10", OUT, "member");

        var unread = middle(List.of());
        assertTrue(unread.built(), "a device read alone says what stands there");
        assertEquals("DEVICE_READ", holder(unread, OUT).evidence());
        assertEquals(List.of("SW-TANGO-07"), holder(unread, OUT).members());
        assertEquals(READ, holder(unread, OUT).readAt());
        assertEquals(List.of("a"), unread.attachments().stream().map(PathMiddle.Attachment::nodeId).toList());

        var found = middle(records(2, fw("a"), sw("RT-BRAVO-01")));
        assertEquals("DEVICE_READ", holder(found, OUT).evidence());
        assertEquals(2, gateway(found, OUT).against());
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
                PathFirewallRules.Identifiers.NONE), ipam, names, ips);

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

    private static Map<?, ?> first(Map<?, ?> body, String list) {
        return (Map<?, ?>) ((List<?>) ((Map<?, ?>) body.get("middle")).get(list)).get(0);
    }
}
