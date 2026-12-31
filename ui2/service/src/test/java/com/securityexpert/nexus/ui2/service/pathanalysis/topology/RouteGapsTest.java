package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryHaFact;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;

/** The map's two totals split by reason, each reason on its own synthetic estate. */
class RouteGapsTest {

    private static final Instant AT = Instant.parse("2026-12-24T00:00:00Z");
    private static final String CP = TopologyInput.VENDOR_CHECK_POINT;
    private static final String PAN = TopologyInput.VENDOR_PALO_ALTO;
    private int seq;

    private InventoryInterface iface(String name, String routingContext, String role, String... addresses) {
        List<InventoryAddress> list = Arrays.stream(addresses)
                .map(a -> new InventoryAddress("ad-" + (seq++), a, InventoryAddress.FAMILY_IPV4, role)).toList();
        return new InventoryInterface("if-" + (seq++), name, Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP, list, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.ofNullable(routingContext), Optional.of(InventoryInterface.GRADE_RUNTIME));
    }

    private InventoryInterface tunnel(String name, String... addresses) {
        var i = own(name, addresses);
        return new InventoryInterface(i.interfaceId(), i.name(), i.parent(), InventoryInterface.KIND_TUNNEL, i.state(),
                i.addresses(), i.vlanId(), i.macAddress(), i.zone(), i.routingContext(), i.evidenceGrade());
    }

    private InventoryInterface own(String name, String... addresses) {
        return iface(name, null, InventoryAddress.ROLE_MEMBER, addresses);
    }

    private InventoryRoute route(String destination, String nextHop, String interfaceName, String table) {
        return new InventoryRoute("r-" + (seq++), destination, Optional.of(nextHop), Optional.ofNullable(interfaceName),
                InventoryRoute.PROTOCOL_STATIC, Optional.ofNullable(table));
    }

    private static InventoryContext context(String name, List<InventoryInterface> interfaces, InventoryRoute... routes) {
        return new InventoryContext(name, interfaces, List.of(routes));
    }

    private TopologyInput.DeviceFacts device(String id, String vendor, String cluster, String haRole,
            InventoryContext... contexts) {
        List<InventoryHaFact> ha = haRole == null ? List.of() : List.of(new InventoryHaFact("ha-" + (seq++),
                InventoryContext.PHYSICAL, haRole, Optional.empty(), InventoryHaFact.SOURCE_CP_CPHAPROB_STAT));
        var run = new InventoryRun("run-" + id, id, "job-" + id, AT, contexts.length, List.of(contexts), ha);
        return new TopologyInput.DeviceFacts(id, vendor, Optional.of("FW-TANGO-" + id), Optional.ofNullable(cluster),
                Optional.of(run));
    }

    private static TopologyGraph build(TopologyInput.DeviceFacts... devices) {
        return TopologyBuilder.build(TopologyFixtures.input(List.of(devices), List.of()));
    }

    private static Map<String, Integer> counts(List<RouteGaps.Split> splits) {
        Map<String, Integer> out = new LinkedHashMap<>();
        splits.forEach(s -> out.put(s.reason(), s.count()));
        return out;
    }

    private static void assertSums(TopologyExits.Result r) {
        assertEquals(r.unitsWithoutRoutes(), r.unitsWithoutRoutesByReason().stream().mapToInt(RouteGaps.Split::count).sum());
        assertEquals(r.unplacedRoutes(), r.unplacedRoutesByReason().stream().mapToInt(RouteGaps.Split::count).sum());
    }

    private static TopologyExits.Result without(TopologyGraph g, String reason, int count) {
        TopologyExits.Result r = TopologyExits.of(g);
        assertEquals(Map.of(reason, count), counts(r.unitsWithoutRoutesByReason()));
        assertSums(r);
        return r;
    }

    private static void unplaced(TopologyGraph g, String reason) {
        TopologyExits.Result r = TopologyExits.of(g);
        assertEquals(Map.of(reason, 1), counts(r.unplacedRoutesByReason()));
        assertSums(r);
    }

    @Test
    void noRouteInAnyStoredRead() {
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")))));
        var r = without(g, "NO_ROUTE_READ", 1);
        assertEquals(List.of(g.nodes().get(0).nodeId()), r.unitsWithoutRoutesByReason().get(0).nodeIds());
    }

    @Test
    void routesOnlyForAnotherContext() {
        var g = build(device("01", CP, null, null,
                context("physical", List.of(own("eth1", "192.0.2.1/24")),
                        route("198.51.100.0/24", "192.0.2.254", "eth1", null)),
                context("2", List.of(own("eth2", "198.51.100.1/24")))));
        without(g, "NO_ROUTE_FOR_CONTEXT", 1);
    }

    @Test
    void aContextWithPortsOnlySaysSoInsteadOfACollectionGap() {
        var g = build(device("01", PAN, null, null,
                context("physical", List.of(own("ethernet1/1"), tunnel("tunnel"))),
                context("1", List.of(own("ethernet1/1.10", "192.0.2.1/24")),
                        route("198.51.100.0/24", "192.0.2.254", "ethernet1/1.10", "default"))));
        without(g, "NO_ADDRESS_IN_CONTEXT", 1);
    }

    private InventoryInterface port(String name, String state, String... addresses) {
        var i = own(name, addresses);
        return new InventoryInterface(i.interfaceId(), i.name(), i.parent(), i.kind(), state, i.addresses(), i.vlanId(),
                i.macAddress(), i.zone(), i.routingContext(), i.evidenceGrade());
    }

    private static final String DOWN = InventoryInterface.STATE_DOWN;

    /** A unit of context 2 (and one of the physical context, which has the routes). */
    private String contextTwoReason(String vendor, InventoryInterface... interfaces) {
        var g = build(device("01", vendor, null, null,
                context("physical", List.of(own("eth1", "192.0.2.1/24")),
                        route("198.51.100.0/24", "192.0.2.254", "eth1", null)),
                context("2", List.of(interfaces))));
        var r = TopologyExits.of(g);
        assertSums(r);
        assertEquals(1, r.unitsWithoutRoutes(), "the unit stays in the total whatever the word");
        return r.unitsWithoutRoutesByReason().get(0).reason();
    }

    @Test
    void everyInterfaceOfTheContextDownSaysSo() {
        assertEquals("ALL_INTERFACES_DOWN", contextTwoReason(PAN,
                port("ethernet1/2", DOWN, "198.51.100.1/24"), port("ethernet1/3", DOWN)));
        assertEquals("NO_ROUTE_FOR_CONTEXT", contextTwoReason(PAN,
                port("ethernet1/2", DOWN, "198.51.100.1/24"), port("ethernet1/3", InventoryInterface.STATE_UP)));
        assertEquals("NO_ROUTE_FOR_CONTEXT", contextTwoReason(PAN,
                port("ethernet1/2", DOWN, "198.51.100.1/24"), port("ethernet1/3", InventoryInterface.STATE_UNKNOWN)));
    }

    @Test
    void addressesOnHaInterfacesOnlySaySo() {
        assertEquals("HA_ADDRESS_ONLY", contextTwoReason(PAN, own("ha1-a", "198.51.100.1/30"),
                own("ha1-b", "198.51.100.5/30"), own("ha2"), own("ethernet1/3")));
        assertEquals("NO_ROUTE_FOR_CONTEXT", contextTwoReason(PAN, own("ha1-a", "198.51.100.1/30"),
                own("ethernet1/3", "198.51.100.9/24")));
        assertEquals("NO_ROUTE_FOR_CONTEXT", contextTwoReason(PAN, own("hallway", "198.51.100.1/30")));
        assertEquals("NO_ROUTE_FOR_CONTEXT", contextTwoReason(CP, own("ha1", "198.51.100.1/30")),
                "the HA interface names are Palo Alto's");
    }

    @Test
    void bothWordsNeedTheReadOfEveryMember() {
        var routes = route("198.51.100.0/24", "192.0.2.254", "eth1", null);
        var physical = context("physical", List.of(own("eth1", "192.0.2.1/24")), routes);
        var down = context("2", List.of(port("ethernet1/2", DOWN, "203.0.113.1/24")));
        var both = build(device("01", PAN, "c-1", "ACTIVE", physical, down),
                device("02", PAN, "c-1", "STANDBY", physical, down));
        without(both, "ALL_INTERFACES_DOWN", 1);
        var oneUp = build(device("01", PAN, "c-1", "ACTIVE", physical, down),
                device("02", PAN, "c-1", "STANDBY", physical,
                        context("2", List.of(own("ethernet1/2", "203.0.113.2/24")))));
        without(oneUp, "NO_ROUTE_FOR_CONTEXT", 1);
        var contextNotRead = build(device("01", PAN, "c-1", "ACTIVE", physical, down),
                device("02", PAN, "c-1", "STANDBY", physical));
        without(contextNotRead, "NO_ROUTE_FOR_CONTEXT", 1);
        var noRead = build(device("01", PAN, "c-1", "ACTIVE", physical, down),
                new TopologyInput.DeviceFacts("02", PAN, Optional.of("FW-TANGO-02"), Optional.of("c-1"), Optional.empty()));
        without(noRead, "NO_ROUTE_FOR_CONTEXT", 1);
    }

    @Test
    void routesOnlyInAnotherTable() {
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")),
                route("198.51.100.0/24", "192.0.2.254", "eth1", "pbr-7"))));
        without(g, "ROUTES_IN_OTHER_TABLE", 1);
    }

    @Test
    void theActiveMemberIsNotProvenButRoutesAreStored() {
        var routes = route("198.51.100.0/24", "192.0.2.254", "eth1", null);
        var g = build(
                device("01", CP, "c-1", "STANDBY", context("physical", List.of(), routes)),
                device("02", CP, "c-1", "STANDBY", context("physical", List.of(), routes)));
        without(g, "ACTIVE_MEMBER_NOT_PROVEN", 1);
    }

    @Test
    void anUnprovenClusterWithNoRouteAnywhereIsNoRouteRead() {
        var g = build(device("01", CP, "c-1", "STANDBY", context("physical", List.of())),
                device("02", CP, "c-1", "STANDBY", context("physical", List.of())));
        without(g, "NO_ROUTE_READ", 1);
    }

    @Test
    void routesAreStoredOnlyForTheOtherMember() {
        var g = build(device("01", CP, "c-1", "ACTIVE", context("physical", List.of())),
                device("02", CP, "c-1", "STANDBY", context("physical", List.of(),
                        route("198.51.100.0/24", "192.0.2.254", "eth1", null))));
        without(g, "ROUTES_ON_OTHER_MEMBER", 1);
        // The passive-site copy the service holds keeps what the build saw.
        without(g.withPassiveSite(Set.of("odm")), "ROUTES_ON_OTHER_MEMBER", 1);
    }

    @Test
    void aGraphWithoutEvidenceSaysUnknown() {
        var node = new TopologyGraph.Node("tn-a", TopologyGraph.NodeKind.ROUTING_CONTEXT, CP, Optional.empty(),
                "physical", Optional.of("main"), List.of(), Optional.empty(), Set.of(), List.of());
        var other = new TopologyGraph.Node("tn-b", TopologyGraph.NodeKind.ROUTING_CONTEXT, CP, Optional.empty(),
                "physical", Optional.of("main"), List.of(), Optional.empty(), Set.of(),
                List.of(route("198.51.100.0/24", "192.0.2.254", "eth1", null)));
        var g = new TopologyGraph("tps-1", AT, List.of(node, other), List.of(), List.of(), List.of(), List.of(),
                List.of(), new TopologyGraph.Counts(2, 0, 2, 0, 0, 0, 0, 0, 0, 0),
                new TopologyGraph.Fingerprints("i", "o"));
        without(g, "UNKNOWN", 1);
        unplaced(g, "UNKNOWN");
    }

    @Test
    void nextHopThatIsNoIpv4Address() {
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")),
                route("198.51.100.0/24", "2001:db8::1", "eth1", null))));
        unplaced(g, "NEXT_HOP_NOT_IPV4");
    }

    @Test
    void nextHopOnAMemberAddressThatDoesNotAttachTheCluster() {
        var hop = route("203.0.113.0/24", "198.51.100.14", "eth2", null);
        var g = build(
                device("01", CP, "c-1", "ACTIVE",
                        context("physical", List.of(own("eth2", "198.51.100.2/28")), hop)),
                device("02", CP, "c-1", "STANDBY",
                        context("physical", List.of(own("eth2", "198.51.100.3/28")), hop)));
        unplaced(g, "MEMBER_ADDRESS_NOT_ATTACHED");
    }

    @Test
    void nextHopOnANetworkOfAnotherContext() {
        var g = build(device("01", CP, null, null,
                context("physical", List.of(own("eth1", "192.0.2.1/24"))),
                context("2", List.of(own("eth2", "198.51.100.1/24")),
                        route("203.0.113.0/24", "192.0.2.254", "eth2", null))));
        unplaced(g, "NETWORK_ON_OTHER_CONTEXT");
    }

    @Test
    void nextHopOnANetworkOfAnotherVirtualRouter() {
        var g = build(device("01", PAN, null, null, context("vsys1", List.of(
                        iface("e1/1", "vr-a", InventoryAddress.ROLE_MEMBER, "192.0.2.1/24"),
                        iface("e1/2", "vr-b", InventoryAddress.ROLE_MEMBER, "198.51.100.1/24")),
                route("203.0.113.0/24", "198.51.100.254", "e1/1", "vr-a"),
                route("203.0.113.0/25", "192.0.2.254", "e1/1", "vr-a"),
                route("203.0.113.128/25", "198.51.100.200", "e1/2", "vr-b"))));
        unplaced(g, "NETWORK_ON_OTHER_CONTEXT");
    }

    @Test
    void nextHopOnAnInterfaceWithoutAVirtualRouter() {
        var g = build(device("01", PAN, null, null, context("vsys1", List.of(
                        iface("e1/1", "vr-a", InventoryAddress.ROLE_MEMBER, "192.0.2.1/24"),
                        iface("e1/2", "vr-b", InventoryAddress.ROLE_MEMBER, "192.0.2.129/25"),
                        own("e1/3", "198.51.100.1/24")),
                route("203.0.113.0/24", "198.51.100.254", "e1/1", "vr-a"),
                route("203.0.113.0/25", "192.0.2.200", "e1/2", "vr-b"))));
        unplaced(g, "INTERFACE_WITHOUT_VIRTUAL_ROUTER");
    }

    @Test
    void theInterfacePrefixIsUnknown() {
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1")),
                route("198.51.100.0/24", "192.0.2.254", "eth1", null))));
        unplaced(g, "INTERFACE_PREFIX_UNKNOWN");
    }

    @Test
    void theInterfaceAddressWasNotRead() {
        var g = build(device("01", CP, null, null, context("physical",
                List.of(own("eth1", "192.0.2.1/24"), own("eth9")),
                route("198.51.100.0/24", "203.0.113.1", "eth9", null))));
        unplaced(g, "INTERFACE_ADDRESS_NOT_READ");
    }

    @Test
    void theRoutesInterfaceIsNotInTheRead() {
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")),
                route("198.51.100.0/24", "203.0.113.1", "eth9", null))));
        unplaced(g, "INTERFACE_NOT_IN_READ");
    }

    @Test
    void aTunnelWithoutAnAddressIsNamedAsSuch() {
        var g = build(device("01", PAN, null, null, context("vsys1",
                List.of(own("ethernet1/1", "192.0.2.1/24"), tunnel("tunnel.7")),
                route("198.51.100.0/24", "203.0.113.1", "tunnel.7", "default"))));
        unplaced(g, "TUNNEL_WITHOUT_ADDRESS");
    }

    @Test
    void theNetworkKnownOnlyFromAConnectedRouteIsNotAttached() {
        var connected = new InventoryRoute("r-connected", "203.0.113.0/24", Optional.empty(), Optional.of("eth9"),
                InventoryRoute.PROTOCOL_CONNECTED, Optional.empty());
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")),
                connected, route("198.51.100.0/24", "203.0.113.1", "eth9", null))));
        unplaced(g, "NETWORK_ONLY_IN_ROUTE_TABLE");
    }

    @Test
    void theUnitHasNoAttachedNetwork() {
        var g = build(device("01", CP, null, null, context("physical", List.of(),
                route("198.51.100.0/24", "203.0.113.1", null, null))));
        unplaced(g, "NO_ATTACHED_NETWORK");
    }

    @Test
    void nextHopInNoConnectedNetworkOfTheUnit() {
        var g = build(device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")),
                route("198.51.100.0/24", "203.0.113.1", "eth1", null))));
        unplaced(g, "NEXT_HOP_OUTSIDE_NETWORKS");
    }

    @Test
    void aReasonListsAtMostTwentyUnitsAndCountsThemAll() {
        List<TopologyInput.DeviceFacts> devices = new ArrayList<>();
        for (int i = 10; i < 35; i++) {
            devices.add(device(String.valueOf(i), CP, null, null, context("physical", List.of())));
        }
        var split = TopologyExits.of(build(devices.toArray(TopologyInput.DeviceFacts[]::new)))
                .unitsWithoutRoutesByReason().get(0);
        assertEquals(25, split.count());
        assertEquals(25, split.units());
        assertEquals(RouteGaps.MAX_UNIT_REFS, split.nodeIds().size());
    }

    @Test
    void theMapAnswerCarriesTheSplitBesideTheUnchangedTotals() {
        var g = build(
                device("01", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.1/24")))),
                device("02", CP, null, null, context("physical", List.of(own("eth1", "192.0.2.2/24")),
                        route("198.51.100.0/24", "203.0.113.1", "eth1", null),
                        route("198.51.100.0/25", "203.0.113.2", "eth1", null))));
        @SuppressWarnings("unchecked")
        var counts = (Map<String, Object>) TopologyView.map(Optional.of(g)).get("counts");
        assertEquals(1, counts.get("units_without_routes"));
        assertEquals(2, counts.get("unplaced_routes"));
        var unplacedRows = (List<?>) counts.get("unplaced_routes_by_reason");
        var row = (Map<?, ?>) unplacedRows.get(0);
        assertEquals("NEXT_HOP_OUTSIDE_NETWORKS", row.get("reason_code"));
        assertEquals(2, row.get("count"));
        assertEquals(1, row.get("units"));
        assertEquals(1, ((List<?>) row.get("node_ids")).size());
        assertTrue(((List<?>) counts.get("units_without_routes_by_reason")).size() == 1);
    }
}
