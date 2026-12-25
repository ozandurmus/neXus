package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryHaFact;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.ConflictKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeFlag;

/** A virtual firewall's cluster address without a mask takes the network of its route without a next hop. Synthetic. */
class TopologyRouteWithoutNextHopPrefixTest {

    private static final Instant AT = Instant.parse("2026-11-07T06:00:00Z");

    private static InventoryRoute route(String destination, String iface, String protocol, String nextHop, String kind) {
        return new InventoryRoute("r-" + destination + iface + protocol, destination, Optional.ofNullable(nextHop),
                Optional.of(iface), protocol, Optional.empty(), Optional.of(true), Optional.empty(), Optional.empty(),
                Optional.ofNullable(kind));
    }

    private static InventoryRoute noNextHop(String destination) {
        return route(destination, "eth1", InventoryRoute.PROTOCOL_STATIC, null, null);
    }

    private static InventoryRoute unrelatedConnected() {
        return route("198.51.100.0/28", "eth1", InventoryRoute.PROTOCOL_CONNECTED, null, InventoryRoute.NEXT_HOP_CONNECTED);
    }

    private static TopologyGraph build(List<InventoryRoute> routes, String... managementAddresses) {
        var address = new InventoryAddress("a-1", "192.0.2.1", InventoryAddress.FAMILY_IPV4,
                InventoryAddress.ROLE_CLUSTER_VIRTUAL);
        var iface = new InventoryInterface("if-1", "eth1", Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP, List.of(address));
        var run = new InventoryRun("run-x", "dev-x", "job-x", AT, 1,
                List.of(new InventoryContext("2", List.of(iface), routes)),
                List.of(new InventoryHaFact("ha", "2", "ACTIVE", Optional.empty(), "cp_cphaprob_stat")));
        var device = new TopologyInput.DeviceFacts("dev-x", TopologyInput.VENDOR_CHECK_POINT, Optional.of("FW-TANGO-04"),
                Optional.of("cls-ref"), Optional.of(run));
        List<TopologyInput.ManagementVs> management = managementAddresses.length == 0 ? List.of()
                : List.of(new TopologyInput.ManagementVs("uid-one", Set.of(managementAddresses)));
        return TopologyBuilder.build(new TopologyInput("tps-no-next-hop", AT, List.of(device), List.of(),
                "synthetic-topology-golden-salt-0001".getBytes(StandardCharsets.UTF_8), management));
    }

    private static boolean unknown(TopologyGraph g) {
        return g.conflicts().stream().anyMatch(c -> c.kind() == ConflictKind.ADDRESS_PREFIX_UNKNOWN);
    }

    private static List<String> addresses(TopologyGraph g) {
        return g.attachments().stream().flatMap(a -> a.address().stream()).toList();
    }

    @Test
    void theRouteWithoutANextHopGivesTheNetworkAndIsNotCorroboratedByAConnectedRoute() {
        TopologyGraph g = build(List.of(unrelatedConnected(), noNextHop("192.0.2.0/24")));

        assertFalse(unknown(g));
        assertEquals(List.of("192.0.2.1/24"), addresses(g));
        assertFalse(g.attachments().get(0).corroborated());
        assertEquals(Optional.empty(), g.attachments().get(0).evidenceGrade(), "runtime evidence of the device");
    }

    @Test
    void theRouteComesBeforeTheManagementMask() {
        TopologyGraph g = build(List.of(noNextHop("192.0.2.0/24")), "192.0.2.1/26");

        assertEquals(List.of("192.0.2.1/24"), addresses(g));
        assertFalse(g.nodes().get(0).flags().contains(NodeFlag.MANAGEMENT_DERIVED_PREFIX));
    }

    @Test
    void twoContainingRoutesWithoutANextHopStayUnknownAndTheManagementMaskIsStillTheLastSource() {
        List<InventoryRoute> two = List.of(noNextHop("192.0.2.0/24"), noNextHop("192.0.2.0/26"));

        assertTrue(unknown(build(two)));
        assertEquals(List.of(), addresses(build(two)));
        TopologyGraph managed = build(two, "192.0.2.1/25");
        assertEquals(List.of("192.0.2.1/25"), addresses(managed));
        assertTrue(managed.nodes().get(0).flags().contains(NodeFlag.MANAGEMENT_DERIVED_PREFIX));
    }

    @Test
    void aRouteThroughAGatewayADefaultAHostRouteOrAnotherInterfaceNeverCounts() {
        TopologyGraph g = build(List.of(unrelatedConnected(),
                route("192.0.2.0/24", "eth1", InventoryRoute.PROTOCOL_STATIC, "198.51.100.2", InventoryRoute.NEXT_HOP_IP),
                noNextHop("0.0.0.0/0"), noNextHop("192.0.2.1/32"),
                route("192.0.2.0/25", "eth2", InventoryRoute.PROTOCOL_STATIC, null, null),
                route("192.0.2.0/26", "eth1", InventoryRoute.PROTOCOL_STATIC, null, InventoryRoute.NEXT_HOP_DISCARD)));

        assertTrue(unknown(g));
        assertEquals(List.of(), addresses(g));
    }

    @Test
    void theContainingConnectedRouteStillWins() {
        TopologyGraph g = build(List.of(noNextHop("192.0.2.0/24"), route("192.0.2.0/28", "eth1",
                InventoryRoute.PROTOCOL_CONNECTED, null, InventoryRoute.NEXT_HOP_CONNECTED)));

        assertEquals(List.of("192.0.2.1/28"), addresses(g));
        assertTrue(g.attachments().get(0).corroborated());
    }
}
