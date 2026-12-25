package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/** A destination inside the network of a route without a next hop is on that segment: delivered, not an unknown hop. */
class PathEngineRouteWithoutNextHopTest {

    private static InventoryInterface iface(String name, String address) {
        return new InventoryInterface("if-" + name, name, Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP, List.of(new InventoryAddress("a-" + name, address,
                        InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER)));
    }

    private static InventoryRoute route(String destination, String iface, String protocol) {
        return new InventoryRoute("r-" + destination, destination, Optional.empty(), Optional.of(iface), protocol,
                Optional.empty(), Optional.of(true), Optional.empty(), Optional.empty(),
                InventoryRoute.PROTOCOL_CONNECTED.equals(protocol) ? Optional.of(InventoryRoute.NEXT_HOP_CONNECTED)
                        : Optional.empty());
    }

    @Test
    void theDestinationBehindAGatewaylessRouteIsDelivered() {
        var context = new InventoryContext("2",
                List.of(iface("eth1", "192.0.2.1"), iface("eth2", "198.51.100.1/24")),
                List.of(route("203.0.113.0/28", "eth1", InventoryRoute.PROTOCOL_CONNECTED),
                        route("192.0.2.0/24", "eth1", InventoryRoute.PROTOCOL_STATIC),
                        route("198.51.100.0/24", "eth2", InventoryRoute.PROTOCOL_CONNECTED)));
        var run = new InventoryRun("run-x", "dev-x", "job-x", Instant.parse("2026-11-04T06:00:00Z"), 1,
                List.of(context));
        var graph = TopologyBuilder.build(new TopologyInput("tps-no-next-hop", PathFixtures.BUILT_AT,
                List.of(new TopologyInput.DeviceFacts("dev-x", TopologyInput.VENDOR_CHECK_POINT, Optional.of("FW-TANGO-04"),
                        Optional.empty(), Optional.of(run))),
                List.of(), PathFixtures.SALT));

        PathResult result = PathEngine.analyze(graph, new PathFixtures.Policies(),
                PathQuery.of("198.51.100.20", "192.0.2.50", "tcp", 443), PathFixtures.COMPUTED_AT);

        assertEquals(1, result.branches().size());
        assertEquals("DELIVERED", result.branches().get(0).termination());
        assertEquals(Optional.of("eth1"), result.branches().get(0).hops().get(0).egress().interfaceName());
    }
}
