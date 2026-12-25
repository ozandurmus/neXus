package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;

/** The exits list on a synthetic graph: two firewalls and one unread unit on one segment. */
class TopologyExitsTest {

    private static final String SEG = "ts-1";
    private int seq;

    private InventoryRoute route(String destination, String nextHop) {
        return new InventoryRoute("r-" + (seq++), destination, Optional.of(nextHop), Optional.of("eth1"), "static",
                Optional.empty());
    }

    private static TopologyGraph.Node unit(String id, String device, List<InventoryRoute> routes) {
        return new TopologyGraph.Node(id, TopologyGraph.NodeKind.ROUTING_CONTEXT, "check_point", Optional.empty(),
                "physical", Optional.of("main"),
                List.of(new TopologyGraph.Member(device, Optional.empty(), Optional.empty(), Optional.empty(),
                        Optional.empty())),
                Optional.of(device), Set.of(), routes);
    }

    private static TopologyGraph.Attachment attached(String node, String address) {
        return new TopologyGraph.Attachment("ta-" + node, node, SEG, Optional.of("eth1"), Optional.of(address),
                Optional.empty(), Optional.empty(), true, TopologyGraph.Attachment.Source.INVENTORY, Optional.empty());
    }

    private TopologyGraph graph(List<TopologyGraph.Node> nodes) {
        List<TopologyGraph.Attachment> attachments = new ArrayList<>();
        attachments.add(attached("tn-a", "192.0.2.1/24"));
        attachments.add(attached("tn-b", "192.0.2.2/24"));
        attachments.add(attached("tn-c", "192.0.2.3/24"));
        return new TopologyGraph("tps-1", Instant.parse("2026-12-24T00:00:00Z"), nodes,
                List.of(new TopologyGraph.Segment(SEG, Ipv4Prefix.parse("192.0.2.0/24"),
                        TopologyGraph.SegmentKind.SHARED, Optional.empty())),
                attachments, List.of(), List.of(), List.of(), new TopologyGraph.Counts(3, 0, 3, 0, 0, 1, 3, 0, 0, 0),
                new TopologyGraph.Fingerprints("i", "o"));
    }

    @Test
    void countsSortsByShareMarksDefaultAndLeavesHeldAddressesOut() {
        var result = TopologyExits.of(graph(List.of(
                unit("tn-a", "dev-tango-04", List.of(
                        route("198.51.100.0/28", "192.0.2.254"),
                        route("198.51.100.16/28", "192.0.2.254"),
                        route("198.51.100.32/28", "192.0.2.2"),      // held by the second unit
                        route("198.51.100.48/28", "192.0.2.1"),      // the unit's own address
                        route("198.51.100.64/28", "203.0.113.9"),    // on no attached network
                        route("0.0.0.0/0", "192.0.2.253"))),
                unit("tn-b", "dev-juliet-06", List.of(route("198.51.100.0/28", "192.0.2.254"))),
                unit("tn-c", "dev-bravo-02", List.of()))));

        assertEquals(List.of("192.0.2.254", "192.0.2.253"), result.exits().stream().map(TopologyExits.Exit::address).toList());
        var first = result.exits().get(0);
        assertEquals(3, first.routeCount());
        assertEquals(2, first.firewallCount());
        assertEquals(SEG, first.segmentId());
        assertEquals(List.of("tn-a", "tn-b"), first.nodeIds());
        assertEquals(false, first.defaultRoute());
        assertEquals(75.0, first.sharePercent());
        var second = result.exits().get(1);
        assertEquals(1, second.routeCount());
        assertEquals(1, second.firewallCount());
        assertTrue(second.defaultRoute());
        assertEquals(25.0, second.sharePercent());
        assertEquals(4, result.totalRoutes());
        assertEquals(1, result.unplacedRoutes());
        assertEquals(1, result.unitsWithoutRoutes());
    }
}
