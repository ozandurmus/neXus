package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;

/**
 * The next-hop addresses where paths leave the known network: those no device of the held graph holds, with the routes
 * and firewalls that point at them. It tells which switch or router to enrol next. Computed from the graph alone; no
 * table, no device contact. The same routes as the builder's next-hop step are read (not inactive, forwarded to an
 * address).
 *
 * <p>A row is one address on one segment: the same private address on two unrelated segments is two rows. A firewall
 * is a cluster unit or a device, so several virtual systems of one box count once.</p>
 */
public final class TopologyExits {

    /**
     * @param network      the segment's network, empty when the segment declares none
     * @param vsxLink      the address lies on a VSX warp link, which stays unpaired: not a switch or router to add
     * @param sharePercent share of all routes that leave the known network, one decimal
     * @param segmentId    the segment the address lies on
     * @param nodeIds      the units whose routes point at it, sorted
     */
    public record Exit(String address, Optional<Ipv4Prefix> network, int routeCount, int firewallCount,
            boolean defaultRoute, boolean vsxLink, double sharePercent, String segmentId, List<String> nodeIds) {
        public Exit {
            nodeIds = List.copyOf(nodeIds);
        }
    }

    /**
     * @param totalRoutes       routes over every row (the denominator of each share)
     * @param unplacedRoutes    routes whose next hop lies on no attached network of its unit: not listed, not counted
     * @param unitsWithoutRoutes routing units with no route read, so their exits are UNKNOWN
     * @param unitsWithoutRoutesByReason {@code unitsWithoutRoutes} split by {@link RouteGaps.UnitReason}
     * @param unplacedRoutesByReason {@code unplacedRoutes} split by {@link RouteGaps.RouteReason}
     */
    public record Result(List<Exit> exits, int totalRoutes, int unplacedRoutes, int unitsWithoutRoutes,
            List<RouteGaps.Split> unitsWithoutRoutesByReason, List<RouteGaps.Split> unplacedRoutesByReason) {
        public Result {
            exits = List.copyOf(exits);
            unitsWithoutRoutesByReason = List.copyOf(unitsWithoutRoutesByReason);
            unplacedRoutesByReason = List.copyOf(unplacedRoutesByReason);
        }
    }

    private static final class Tally {
        private final String address;
        private final Optional<Ipv4Prefix> network;
        private final boolean vsxLink;
        private final String segmentId;
        private final Set<String> firewalls = new TreeSet<>();
        private final Set<String> nodeIds = new TreeSet<>();
        private int routes;
        private boolean defaultRoute;

        private Tally(String address, String segmentId, Optional<Ipv4Prefix> network, boolean vsxLink) {
            this.address = address;
            this.segmentId = segmentId;
            this.network = network;
            this.vsxLink = vsxLink;
        }
    }

    private TopologyExits() {
    }

    public static Result of(TopologyGraph g) {
        Set<String> held = new TreeSet<>();
        for (TopologyGraph.Attachment a : g.attachments()) {
            a.address().flatMap(Ipv4Prefix::parseHost)
                    .ifPresent(h -> held.add(a.segmentId() + "|" + h.hostText()));
        }
        Set<String> vsxSegments = new TreeSet<>();
        g.nodes().stream().filter(n -> n.flags().contains(TopologyGraph.NodeFlag.VSX_WARP_CLOUD))
                .forEach(n -> g.attachmentsOf(n.nodeId()).forEach(a -> vsxSegments.add(a.segmentId())));
        Map<String, Optional<Ipv4Prefix>> networks = new LinkedHashMap<>();
        g.segments().forEach(s -> networks.put(s.segmentId(), s.network()));

        Map<String, Tally> tallies = new LinkedHashMap<>();
        int total = 0;
        int unplaced = 0;
        int withoutRoutes = 0;
        var unitReasons = new RouteGaps.Tally<>(RouteGaps.UnitReason.class);
        var routeReasons = new RouteGaps.Tally<>(RouteGaps.RouteReason.class);
        Map<String, Boolean> hasNetwork = new HashMap<>();
        Set<String> withNetwork = new TreeSet<>();
        g.segments().stream().filter(s -> s.network().isPresent()).forEach(s -> withNetwork.add(s.segmentId()));
        for (TopologyGraph.Node node : g.nodes()) {
            // Counts are about firewalls; a switch or fabric node only holds next hops here.
            if (node.kind() == TopologyGraph.NodeKind.CLOUD || node.kind().routingOnly()) {
                continue;
            }
            if (node.routes().isEmpty()) {
                withoutRoutes++;
                unitReasons.add(RouteGaps.unitReason(g, node.nodeId()), node.nodeId());
                continue;
            }
            String firewall = node.clusterMemberRef().orElseGet(() -> node.members().stream()
                    .map(TopologyGraph.Member::deviceId).findFirst().orElse(node.nodeId()));
            for (InventoryRoute route : node.routes()) {
                if (route.active().filter(a -> !a).isPresent() || route.nextHop().isEmpty()
                        || route.nextHopKind().filter(k -> !InventoryRoute.NEXT_HOP_IP.equals(k)).isPresent()) {
                    continue;
                }
                TopologyGraph.NextHop hop = g.resolveNextHop(node.nodeId(), route.interfaceName(), route.nextHop().get());
                String found;
                if (hop instanceof TopologyGraph.NextHop.ToCloud to) {
                    found = to.segmentId();
                } else if (hop instanceof TopologyGraph.NextHop.Unheld unheld) {
                    found = unheld.segmentId();
                } else {
                    if (hop instanceof TopologyGraph.NextHop.Unreachable) {
                        unplaced++;
                        routeReasons.add(RouteGaps.routeReason(g, node.nodeId(), route,
                                id -> hasNetwork.computeIfAbsent(id, n -> g.attachmentsOf(n).stream()
                                        .anyMatch(a -> withNetwork.contains(a.segmentId())))), node.nodeId());
                    }
                    continue;
                }
                String address = Ipv4Prefix.parseHost(route.nextHop().get()).orElseThrow().hostText();
                String segmentId = found;
                String key = segmentId + "|" + address;
                if (held.contains(key)) {
                    continue;
                }
                Tally t = tallies.computeIfAbsent(key, k -> new Tally(address, segmentId,
                        networks.getOrDefault(segmentId, Optional.empty()), vsxSegments.contains(segmentId)));
                t.routes++;
                t.firewalls.add(firewall);
                t.nodeIds.add(node.nodeId());
                t.defaultRoute |= isDefault(route);
                total++;
            }
        }
        List<Exit> exits = new ArrayList<>();
        for (Tally t : tallies.values()) {
            exits.add(new Exit(t.address, t.network, t.routes, t.firewalls.size(), t.defaultRoute, t.vsxLink,
                    Math.round(t.routes * 1000.0 / total) / 10.0, t.segmentId, List.copyOf(t.nodeIds)));
        }
        exits.sort(Comparator.comparingInt(Exit::routeCount).reversed()
                .thenComparing(Comparator.comparingInt(Exit::firewallCount).reversed())
                .thenComparing(e -> !e.defaultRoute())
                .thenComparingLong(e -> Ipv4Prefix.parseHost(e.address()).orElseThrow().host())
                .thenComparing(e -> e.network().map(Ipv4Prefix::toString).orElse("")));
        return new Result(exits, total, unplaced, withoutRoutes, unitReasons.splits(), routeReasons.splits());
    }

    private static boolean isDefault(InventoryRoute route) {
        return "default".equalsIgnoreCase(route.destination().strip())
                || Ipv4Prefix.parse(route.destination()).filter(p -> p.length() == 0).isPresent();
    }
}
