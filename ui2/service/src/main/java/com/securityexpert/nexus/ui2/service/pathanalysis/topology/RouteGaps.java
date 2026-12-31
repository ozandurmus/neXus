package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;

/**
 * Why a firewall unit of the graph has no route, and why one of its routes cannot be placed on a network. Words for the
 * map's counts only: nothing here is read by the path engine, and nothing is guessed -- what fits no reason is
 * {@code UNKNOWN}.
 */
public final class RouteGaps {

    /** Ceiling of the unit references one reason lists. */
    public static final int MAX_UNIT_REFS = 20;

    /** Why a unit ends without a route. Exactly one applies; the order below is the order of the answer. */
    public enum UnitReason {
        /** No latest stored read of any member of the unit holds a route, in any context. */
        NO_ROUTE_READ,
        /**
         * The context has an IPv4 address and no route, and every interface of it is {@code down} in every member's latest
         * read. A state that was not read is not {@code down}.
         */
        ALL_INTERFACES_DOWN,
        /**
         * The context has no route, and every address of it, in every member's latest read, stands on an interface the
         * vendor names as an HA interface.
         */
        HA_ADDRESS_ONLY,
        /** The members' reads hold routes for another context (VSID or vsys), none for this unit's context. */
        NO_ROUTE_FOR_CONTEXT,
        /**
         * As above, and no member's read holds an IPv4 address on any interface of this context (physical ports only,
         * for one), so nothing read says there is anything to route here.
         */
        NO_ADDRESS_IN_CONTEXT,
        /** The reads hold routes for this context, none in the routing table this unit is routed by. */
        ROUTES_IN_OTHER_TABLE,
        /** A cluster without exactly one proven active member, while a member's read does hold the routes. */
        ACTIVE_MEMBER_NOT_PROVEN,
        /** A proven active member whose read holds no route for the unit, while another member's read does. */
        ROUTES_ON_OTHER_MEMBER,
        UNKNOWN
    }

    /** Why a route's next hop lies on no attached network of its unit. The first that applies is the reason. */
    public enum RouteReason {
        /** The next hop is not one IPv4 host address. */
        NEXT_HOP_NOT_IPV4,
        /** It lies in the network of a member's own address, which does not attach a Check Point cluster unit. */
        MEMBER_ADDRESS_NOT_ATTACHED,
        /** It lies in a network the unit's members hold in another context or virtual router. */
        NETWORK_ON_OTHER_CONTEXT,
        /** It lies in the network of an interface whose virtual router was not recorded, so it is not attached. */
        INTERFACE_WITHOUT_VIRTUAL_ROUTER,
        /** The route's interface has an address whose prefix could not be determined, so it was not attached. */
        INTERFACE_PREFIX_UNKNOWN,
        /**
         * No address was read on the interface the route names, while the unit's own connected route on that interface
         * covers the next hop: the network is known from the route table only, so nothing is attached.
         */
        NETWORK_ONLY_IN_ROUTE_TABLE,
        /** No member's read of this context lists the interface the route names. */
        INTERFACE_NOT_IN_READ,
        /** The route's interface is a tunnel with no IPv4 address read; a tunnel may have none. */
        TUNNEL_WITHOUT_ADDRESS,
        /** No IPv4 address was read on the interface the route names. */
        INTERFACE_ADDRESS_NOT_READ,
        /** The route names no interface and the unit has no attached network at all. */
        NO_ATTACHED_NETWORK,
        /** The unit has attached networks and the next hop lies in none of them. */
        NEXT_HOP_OUTSIDE_NETWORKS,
        UNKNOWN
    }

    /**
     * What the builder saw of one firewall unit, kept for the two questions above.
     *
     * @param withoutRoutes empty when the unit has routes
     * @param listedInterfaces every interface any member's read lists for the unit's context
     * @param tunnelsWithoutAddress those of them that are tunnels with no IPv4 address on any member
     * @param connectedNetworks the unit's own connected routes, by the interface each names
     */
    record Evidence(Optional<UnitReason> withoutRoutes, List<Ipv4Prefix> memberNetworks,
            List<Ipv4Prefix> otherContextNetworks, List<Ipv4Prefix> noRouterNetworks, Set<String> interfacesWithAddress,
            Set<String> interfacesPrefixUnknown, Set<String> listedInterfaces, Set<String> tunnelsWithoutAddress,
            Map<String, List<Ipv4Prefix>> connectedNetworks) {
        Evidence {
            memberNetworks = List.copyOf(memberNetworks);
            otherContextNetworks = List.copyOf(otherContextNetworks);
            noRouterNetworks = List.copyOf(noRouterNetworks);
            interfacesWithAddress = Set.copyOf(interfacesWithAddress);
            interfacesPrefixUnknown = Set.copyOf(interfacesPrefixUnknown);
            listedInterfaces = Set.copyOf(listedInterfaces);
            tunnelsWithoutAddress = Set.copyOf(tunnelsWithoutAddress);
            connectedNetworks = Map.copyOf(connectedNetworks);
        }
    }

    /**
     * One reason's share of a total.
     *
     * @param count   units without routes, or unplaced routes
     * @param units   distinct units behind the count
     * @param nodeIds at most {@link #MAX_UNIT_REFS} of them, sorted
     */
    public record Split(String reason, int count, int units, List<String> nodeIds) {
        public Split {
            nodeIds = List.copyOf(nodeIds);
        }
    }

    /** Collects counts per reason; the answer lists only the reasons that occurred, in the enum's order. */
    static final class Tally<R extends Enum<R>> {
        private final Map<R, Integer> counts;
        private final Map<R, Set<String>> units;

        Tally(Class<R> reasons) {
            this.counts = new java.util.EnumMap<>(reasons);
            this.units = new java.util.EnumMap<>(reasons);
        }

        void add(R reason, String nodeId) {
            counts.merge(reason, 1, Integer::sum);
            units.computeIfAbsent(reason, k -> new TreeSet<>()).add(nodeId);
        }

        List<Split> splits() {
            List<Split> out = new ArrayList<>();
            counts.forEach((reason, n) -> out.add(new Split(reason.name(), n, units.get(reason).size(),
                    units.get(reason).stream().limit(MAX_UNIT_REFS).toList())));
            return out;
        }
    }

    private RouteGaps() {
    }

    static UnitReason unitReason(TopologyGraph g, String nodeId) {
        return g.routeEvidence(nodeId).flatMap(Evidence::withoutRoutes).orElse(UnitReason.UNKNOWN);
    }

    /**
     * @param hasNetwork whether a unit has any attached network, asked only when nothing more specific applies
     */
    static RouteReason routeReason(TopologyGraph g, String nodeId, InventoryRoute route,
            Function<String, Boolean> hasNetwork) {
        Optional<Ipv4Prefix.HostAddress> hop = route.nextHop().flatMap(Ipv4Prefix::parseHost)
                .filter(h -> h.length().isEmpty() || h.length().get() == 32);
        if (hop.isEmpty()) {
            return RouteReason.NEXT_HOP_NOT_IPV4;
        }
        Optional<Evidence> held = g.routeEvidence(nodeId);
        if (held.isEmpty()) {
            return RouteReason.UNKNOWN;
        }
        Evidence e = held.get();
        long address = hop.get().host();
        if (contains(e.memberNetworks(), address)) {
            return RouteReason.MEMBER_ADDRESS_NOT_ATTACHED;
        }
        if (contains(e.otherContextNetworks(), address)) {
            return RouteReason.NETWORK_ON_OTHER_CONTEXT;
        }
        if (contains(e.noRouterNetworks(), address)) {
            return RouteReason.INTERFACE_WITHOUT_VIRTUAL_ROUTER;
        }
        Optional<String> named = route.interfaceName();
        if (named.filter(e.interfacesPrefixUnknown()::contains).isPresent()) {
            return RouteReason.INTERFACE_PREFIX_UNKNOWN;
        }
        if (named.isPresent() && !e.interfacesWithAddress().contains(named.get())) {
            return withoutAddress(e, named.get(), address);
        }
        return hasNetwork.apply(nodeId) ? RouteReason.NEXT_HOP_OUTSIDE_NETWORKS
                : named.isEmpty() ? RouteReason.NO_ATTACHED_NETWORK : RouteReason.UNKNOWN;
    }

    private static RouteReason withoutAddress(Evidence e, String interfaceName, long nextHop) {
        if (contains(e.connectedNetworks().getOrDefault(interfaceName, List.of()), nextHop)) {
            return RouteReason.NETWORK_ONLY_IN_ROUTE_TABLE;
        }
        if (!e.listedInterfaces().contains(interfaceName)) {
            return RouteReason.INTERFACE_NOT_IN_READ;
        }
        return e.tunnelsWithoutAddress().contains(interfaceName) ? RouteReason.TUNNEL_WITHOUT_ADDRESS
                : RouteReason.INTERFACE_ADDRESS_NOT_READ;
    }

    private static boolean contains(List<Ipv4Prefix> networks, long address) {
        return networks.stream().anyMatch(p -> p.contains(address));
    }
}
