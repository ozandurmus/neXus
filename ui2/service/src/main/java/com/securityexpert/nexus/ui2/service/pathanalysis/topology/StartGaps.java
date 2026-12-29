package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;

/**
 * What the graph holds of a source address, to say why a path had no start or several. It only reads what the build saw,
 * with the words of the Network map ({@link RouteGaps}); nothing here is read by the path engine, and no start is chosen.
 */
public final class StartGaps {

    /** A stored network whose only attachments are clouds. */
    public static final String ONLY_A_CLOUD_ATTACHED = "ONLY_A_CLOUD_ATTACHED";

    /**
     * @param attached         the longest network holding the address on which a unit hangs
     * @param unattached       the longest network holding the address that the reads know and no unit hangs on
     * @param unattachedReasons why those networks are not attached
     * @param routed           the longest destination, the default route aside, by which a unit routes to the address
     * @param unplacedReasons  why routes of firewall units toward the address cannot be placed on a network
     */
    public record Found(Optional<Ipv4Prefix> attached, Optional<Ipv4Prefix> unattached, List<String> unattachedReasons,
            Optional<Ipv4Prefix> routed, List<String> unplacedReasons) {
    }

    private StartGaps() {
    }

    public static Found of(TopologyGraph g, long address) {
        Set<String> clouds = g.nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.CLOUD)
                .map(TopologyGraph.Node::nodeId).collect(Collectors.toSet());
        Set<String> withUnit = g.attachments().stream().filter(a -> !clouds.contains(a.nodeId()))
                .map(TopologyGraph.Attachment::segmentId).collect(Collectors.toSet());
        List<Ipv4Prefix> attached = new ArrayList<>();
        List<Ipv4Prefix> unattached = new ArrayList<>();
        Set<String> why = new TreeSet<>();
        for (TopologyGraph.Segment s : g.segments()) {
            s.network().filter(n -> n.contains(address)).ifPresent(n -> {
                if (withUnit.contains(s.segmentId())) {
                    attached.add(n);
                } else {
                    unattached.add(n);
                    why.add(ONLY_A_CLOUD_ATTACHED);
                }
            });
        }
        List<Ipv4Prefix> routed = new ArrayList<>();
        Set<String> unplaced = new TreeSet<>();
        Set<String> withNetwork = g.segments().stream().filter(s -> s.network().isPresent())
                .map(TopologyGraph.Segment::segmentId).collect(Collectors.toSet());
        for (TopologyGraph.Node node : g.nodes()) {
            if (node.kind() == TopologyGraph.NodeKind.CLOUD) {
                continue;
            }
            g.routeEvidence(node.nodeId()).ifPresent(e -> {
                holding(e.memberNetworks(), address, RouteGaps.RouteReason.MEMBER_ADDRESS_NOT_ATTACHED, unattached, why);
                holding(e.otherContextNetworks(), address, RouteGaps.RouteReason.NETWORK_ON_OTHER_CONTEXT, unattached, why);
                holding(e.noRouterNetworks(), address, RouteGaps.RouteReason.INTERFACE_WITHOUT_VIRTUAL_ROUTER, unattached,
                        why);
                e.connectedNetworks().forEach((name, networks) -> {
                    if (e.interfacesPrefixUnknown().contains(name)) {
                        holding(networks, address, RouteGaps.RouteReason.INTERFACE_PREFIX_UNKNOWN, unattached, why);
                    } else if (!e.interfacesWithAddress().contains(name)) {
                        holding(networks, address, RouteGaps.RouteReason.NETWORK_ONLY_IN_ROUTE_TABLE, unattached, why);
                    }
                });
            });
            int best = 0;
            List<InventoryRoute> toward = new ArrayList<>();
            for (InventoryRoute route : node.routes()) {
                if (route.active().filter(a -> !a).isPresent()) {
                    continue;
                }
                Optional<Ipv4Prefix> destination = Ipv4Prefix.parse(route.destination().strip())
                        .filter(p -> p.length() > 0 && p.contains(address));
                if (destination.isEmpty() || destination.get().length() < best) {
                    continue;
                }
                if (destination.get().length() > best) {
                    best = destination.get().length();
                    toward.clear();
                }
                routed.add(destination.get());
                toward.add(route);
            }
            // The map counts unplaced routes of firewalls only.
            if (node.kind().routingOnly()) {
                continue;
            }
            for (InventoryRoute route : toward) {
                if (route.nextHop().isEmpty()
                        || route.nextHopKind().filter(k -> !InventoryRoute.NEXT_HOP_IP.equals(k)).isPresent()) {
                    continue;
                }
                if (g.resolveNextHop(node.nodeId(), route.interfaceName(), route.nextHop().get())
                        instanceof TopologyGraph.NextHop.Unreachable) {
                    unplaced.add(RouteGaps.routeReason(g, node.nodeId(), route, id -> g.attachmentsOf(id).stream()
                            .anyMatch(a -> withNetwork.contains(a.segmentId()))).name());
                }
            }
        }
        return new Found(longest(attached), longest(unattached), List.copyOf(why), longest(routed), List.copyOf(unplaced));
    }

    private static void holding(List<Ipv4Prefix> networks, long address, RouteGaps.RouteReason reason,
            List<Ipv4Prefix> found, Set<String> why) {
        networks.stream().filter(n -> n.contains(address)).forEach(n -> {
            found.add(n);
            why.add(reason.name());
        });
    }

    private static Optional<Ipv4Prefix> longest(List<Ipv4Prefix> networks) {
        return networks.stream().max(Comparator.comparingInt(Ipv4Prefix::length));
    }
}
