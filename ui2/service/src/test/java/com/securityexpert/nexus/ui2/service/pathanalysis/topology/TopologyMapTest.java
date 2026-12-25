package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;

/** The Network map's drawing model on a synthetic graph: two firewalls, a switch, a cloud and one unread next hop. */
class TopologyMapTest {

    private static final Instant OLD = Instant.parse("2026-12-20T00:00:00Z");
    private static final Instant NEW = Instant.parse("2026-12-24T00:00:00Z");

    private static TopologyGraph.Node unit(String id, String vendor, Instant readAt, List<InventoryRoute> routes) {
        return new TopologyGraph.Node(id, TopologyGraph.NodeKind.ROUTING_CONTEXT, vendor, Optional.empty(), "physical",
                Optional.of("main"),
                List.of(new TopologyGraph.Member("dev-" + id, Optional.empty(), Optional.empty(), Optional.empty(),
                        Optional.ofNullable(readAt))),
                Optional.of("dev-" + id), Set.of(), routes);
    }

    private static TopologyGraph.Attachment attached(String node, String segment, String address) {
        return new TopologyGraph.Attachment("ta-" + node + segment, node, segment, Optional.of("eth1"),
                Optional.of(address), Optional.empty(), Optional.empty(), true,
                TopologyGraph.Attachment.Source.INVENTORY, Optional.empty());
    }

    /** As the builder writes it: a cloud carries no address, so the next hop behind it stays unread. */
    private static TopologyGraph.Attachment cloudAttached(String node, String segment) {
        return new TopologyGraph.Attachment("ta-" + node + segment, node, segment, Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), false, TopologyGraph.Attachment.Source.INVENTORY, Optional.empty());
    }

    private static TopologyGraph.Segment segment(String id, String network) {
        return new TopologyGraph.Segment(id, Ipv4Prefix.parse(network), TopologyGraph.SegmentKind.SHARED,
                Optional.empty());
    }

    private static TopologyGraph graph() {
        var route = new InventoryRoute("r-1", "198.51.100.0/24", Optional.of("192.0.2.254"), Optional.of("eth1"),
                "static", Optional.empty());
        var cloud = new TopologyGraph.Node("tn-cloud", TopologyGraph.NodeKind.CLOUD, "unknown", Optional.empty(), "",
                Optional.empty(), List.of(), Optional.empty(), Set.of(), List.of());
        return new TopologyGraph("tps-1", NEW,
                List.of(unit("tn-a", "check_point", NEW, List.of(route)), unit("tn-b", "palo_alto", OLD, List.of()),
                        unit("tn-s", "cisco_nxos", null, List.of()), cloud),
                // The stub network comes first in the graph: the shared one must still be kept first when cut.
                List.of(segment("ts-stub", "198.51.100.64/26"), segment("ts-shared", "192.0.2.0/24")),
                List.of(attached("tn-a", "ts-shared", "192.0.2.1/24"), attached("tn-b", "ts-shared", "192.0.2.2/24"),
                        attached("tn-s", "ts-shared", "192.0.2.3/24"), cloudAttached("tn-cloud", "ts-shared"),
                        attached("tn-a", "ts-stub", "198.51.100.65/26")),
                List.of(), List.of(), List.of(), new TopologyGraph.Counts(3, 0, 4, 0, 1, 2, 5, 0, 0, 0),
                new TopologyGraph.Fingerprints("i", "o"));
    }

    @Test
    void cloudsAreNotUnitsAndTheUnreadNextHopStandsInTheirPlace() {
        var map = TopologyMap.of(graph());
        assertEquals(List.of("tn-a", "tn-b", "tn-s"), map.units().stream().map(TopologyGraph.Node::nodeId).toList());
        assertEquals(List.of("ts-shared", "ts-stub"),
                map.networks().stream().map(n -> n.segment().segmentId()).toList());
        assertEquals(List.of("tn-a", "tn-b", "tn-s"), map.networks().get(0).nodeIds());
        assertEquals(4, map.links().size());
        assertTrue(map.links().stream().noneMatch(a -> a.nodeId().equals("tn-cloud")));
        assertEquals(1, map.exits().size());
        assertEquals("192.0.2.254", map.exits().get(0).address());
        assertEquals(List.of("tn-a"), map.exits().get(0).nodeIds());
        assertEquals(2, map.unitsWithoutRoutes());
        assertEquals(1, map.unitsWithoutCollectedAt());
        assertEquals(Optional.of(OLD), map.oldestCollectedAt());
        assertEquals(new TopologyMap.Limits(3, 2, 4, 1), map.totals());
    }

    @Test
    void everyListIsBoundedAndTheTotalsSayWhatWasLeftOut() {
        var map = TopologyMap.of(graph(), new TopologyMap.Limits(2, 1, 1, 0));
        assertEquals(2, map.units().size());
        assertEquals(List.of("ts-shared"), map.networks().stream().map(n -> n.segment().segmentId()).toList());
        assertEquals(List.of("tn-a", "tn-b"), map.networks().get(0).nodeIds());
        assertEquals(1, map.links().size());
        assertEquals(0, map.exits().size());
        assertEquals(new TopologyMap.Limits(3, 2, 4, 1), map.totals());
    }
}
