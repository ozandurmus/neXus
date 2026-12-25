package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.HopPolicySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathEngine;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathQuery;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;

/**
 * Which firewalls and switches traffic from one source crosses on its way to a set of destinations, and where the walk ends: the
 * {@link PathEngine} walk with no policy bound, so only its routing decides. It holds no second path walk and no verdict
 * rule of its own.
 *
 * <p>Destinations that every unit on the way routes alike are walked once: each walk answers for the whole address block
 * around the walked address in which no route or interface network of any crossed unit starts or ends, so every
 * longest-prefix answer is the same. A range is split where that block ends. The number of walks is limited; what is left
 * is returned as not computed, never dropped. One instance serves one run and is not thread safe.</p>
 */
public final class RouteFollower {

    public static final int DEFAULT_WALKS = 2_000;
    /** Address blocks looked at in one run, cached ones included. */
    static final int MAX_STEPS = 500_000;
    /** Units one source may enter at. */
    private static final int MAX_STARTS = 4;

    public enum End {
        /** The last unit has the destination network connected. */
        REACHED,
        /** A route of the last unit drops the traffic. */
        DISCARDED,
        /** The route leads to an address no enrolled unit holds. */
        LEAVES_TOPOLOGY,
        AMBIGUOUS_NEXT_HOP,
        LOOP,
        LIMIT,
        /** The walk could not go on; {@link Way#reason} says why. */
        STOPPED
    }

    /**
     * One crossed unit. {@code routingOnly}: a switch, which forwards by its routes and has no policy. {@code doubts}: why
     * the route through it is not proven (fixed engine codes); {@code caveats}: facts the reader should know that do not put
     * the route in doubt.
     */
    public record Unit(String nodeId, boolean routingOnly, List<String> doubts, List<String> caveats) {
        public Unit {
            doubts = List.copyOf(doubts);
            caveats = List.copyOf(caveats);
        }
    }

    /** One route alternative: the units in order and how it ends. {@code reason} is a fixed engine code. */
    public record Way(List<Unit> units, End end, String reason, boolean byDefaultRoute) {
        public Way {
            units = List.copyOf(units);
        }
    }

    /** @param returnDiffers the engine found the routes back to the source crossing other units */
    public record Walk(List<Way> ways, boolean returnDiffers) {
        public Walk {
            ways = List.copyOf(ways);
        }
    }

    public record Part(Intervals addresses, Walk walk) {
    }

    /** @param notComputed destinations left over when a limit was reached */
    public record Followed(List<Part> parts, Intervals notComputed) {
        public Followed {
            parts = List.copyOf(parts);
        }
    }

    private record Cached(long first, long last, Walk walk) {
    }

    private record Key(String source, List<String> starts) {
    }

    private final TopologyGraph graph;
    private final Instant now;
    private final int walkLimit;
    private final Map<String, TopologyGraph.Node> nodes = new LinkedHashMap<>();
    private final Map<String, long[]> boundaries = new HashMap<>();
    private final Map<Key, TreeMap<Long, Cached>> cache = new HashMap<>();
    private int walks;
    private int steps;

    public RouteFollower(TopologyGraph graph, Instant now, int walkLimit) {
        this.graph = Objects.requireNonNull(graph, "graph");
        this.now = Objects.requireNonNull(now, "now");
        this.walkLimit = walkLimit;
        graph.nodes().stream().filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD).forEach(n -> nodes.put(n.nodeId(), n));
    }

    public int walks() {
        return walks;
    }

    /**
     * The units the source enters at, among the {@code entry} units: those with the source on their narrowest interface
     * network; else the only entry unit; else the one the engine's own ingress inference names. Empty: not provable.
     */
    public List<String> starts(Intervals source, Collection<String> entry) {
        List<String> candidates = entry.stream().filter(nodes::containsKey).distinct().sorted().toList();
        if (candidates.isEmpty()) {
            return List.of();
        }
        long first = source.ranges().get(0)[0];
        Map<String, Integer> attached = new TreeMap<>();
        for (String id : candidates) {
            graph.attachmentsOf(id).forEach(a -> graph.segment(a.segmentId()).flatMap(TopologyGraph.Segment::network)
                    .filter(network -> network.contains(first))
                    .ifPresent(network -> attached.merge(id, network.length(), Math::max)));
        }
        List<String> found;
        if (!attached.isEmpty()) {
            int best = attached.values().stream().mapToInt(Integer::intValue).max().orElseThrow();
            found = attached.entrySet().stream().filter(e -> e.getValue() == best).map(Map.Entry::getKey).toList();
        } else if (candidates.size() == 1) {
            found = candidates;
        } else {
            walks++;
            PathResult probe = PathEngine.analyze(graph, HopPolicySource.NONE,
                    PathQuery.of(Intervals.addressText(first), Intervals.addressText(first), "tcp", 1), now);
            found = probe.ingress().candidates().stream().map(PathResult.IngressCandidate::nodeId)
                    .filter(candidates::contains).distinct().toList();
            if (found.size() != 1) {
                return List.of();
            }
        }
        return found.size() > MAX_STARTS ? List.of() : found;
    }

    /** The walks from {@code starts} toward every address of {@code destinations}; {@code source} is one set of addresses. */
    public Followed follow(Intervals source, List<String> starts, Intervals destinations) {
        String from = Intervals.addressText(source.ranges().get(0)[0]);
        TreeMap<Long, Cached> known = cache.computeIfAbsent(new Key(from, List.copyOf(starts)), k -> new TreeMap<>());
        Map<Walk, List<Intervals>> parts = new LinkedHashMap<>();
        List<Intervals> left = new ArrayList<>();
        for (long[] range : destinations.ranges()) {
            long at = range[0];
            while (at <= range[1]) {
                var floor = known.floorEntry(at);
                Cached cached = floor == null || floor.getValue().last() < at ? null : floor.getValue();
                if (++steps > MAX_STEPS || cached == null && walks >= walkLimit) {
                    left.add(Intervals.of(Intervals.ADDRESS_MAX, at, range[1]));
                    break;
                }
                if (cached == null) {
                    cached = walk(from, starts, at);
                    known.put(cached.first(), cached);
                }
                long end = Math.min(cached.last(), range[1]);
                parts.computeIfAbsent(cached.walk(), k -> new ArrayList<>())
                        .add(Intervals.of(Intervals.ADDRESS_MAX, at, end));
                at = end + 1;
            }
        }
        List<Part> out = new ArrayList<>();
        parts.forEach((walk, sets) -> out.add(new Part(Intervals.union(Intervals.ADDRESS_MAX, sets), walk)));
        return new Followed(out, Intervals.union(Intervals.ADDRESS_MAX, left));
    }

    private Cached walk(String source, List<String> starts, long destination) {
        walks++;
        Set<Way> ways = new LinkedHashSet<>();
        Set<String> crossed = new TreeSet<>(starts);
        boolean returnDiffers = false;
        for (String start : starts) {
            PathResult result = PathEngine.analyze(graph, HopPolicySource.NONE,
                    PathQuery.of(source, Intervals.addressText(destination), "tcp", 1).withIngress(start, null), now);
            for (PathResult.Branch branch : result.branches()) {
                branch.hops().forEach(h -> crossed.add(h.nodeId()));
                ways.add(way(branch));
                returnDiffers |= PathReasons.ASYMMETRIC.equals(branch.returnPath().status());
            }
            if (result.branches().isEmpty()) {
                ways.add(new Way(List.of(), End.STOPPED, result.reason(), false));
            }
            if (result.ecmpTruncated()) {
                ways.add(new Way(List.of(), End.LIMIT, PathReasons.ECMP_TRUNCATED, false));
            }
        }
        long first = 0;
        long last = Intervals.ADDRESS_MAX;
        for (String id : crossed) {
            long[] bounds = boundaries.computeIfAbsent(id, this::boundaries);
            int found = Arrays.binarySearch(bounds, destination);
            int after = found >= 0 ? found + 1 : -found - 1;
            if (after > 0) first = Math.max(first, bounds[after - 1]);
            if (after < bounds.length) last = Math.min(last, bounds[after] - 1);
        }
        return new Cached(first, last, new Walk(List.copyOf(ways), returnDiffers));
    }

    /** Where a longest-prefix answer of a unit can change: the first address of, and the first after, each network. */
    private long[] boundaries(String nodeId) {
        TreeSet<Long> out = new TreeSet<>();
        TopologyGraph.Node node = nodes.get(nodeId);
        if (node != null) {
            for (InventoryRoute route : node.routes()) {
                if (route.active().filter(active -> !active).isEmpty()) {
                    Ipv4Prefix.parse(route.destination().strip()).ifPresent(p -> add(out, p));
                }
            }
            graph.attachmentsOf(nodeId).forEach(a -> graph.segment(a.segmentId()).flatMap(TopologyGraph.Segment::network)
                    .ifPresent(p -> add(out, p)));
        }
        return out.stream().mapToLong(Long::longValue).toArray();
    }

    private static void add(Set<Long> out, Ipv4Prefix prefix) {
        out.add(prefix.network());
        out.add(prefix.network() + (1L << (32 - prefix.length())));
    }

    private static Way way(PathResult.Branch branch) {
        List<Unit> units = new ArrayList<>();
        for (PathResult.Hop hop : branch.hops()) {
            // No policy is bound, so every reason but these three comes from the routes or the unit's own facts.
            List<String> doubts = hop.reasons().stream().filter(r -> !PathReasons.POLICY_BINDING_UNPROVEN.equals(r)
                    && !PathReasons.ROUTING_ONLY.equals(r) && !PathReasons.ROUTE_DISCARD.equals(r)).toList();
            units.add(new Unit(hop.nodeId(), hop.switchUnit().isPresent(), doubts, hop.caveats()));
        }
        String termination = branch.termination();
        End end;
        if (PathReasons.DELIVERED.equals(termination)) {
            end = End.REACHED;
        } else if (PathReasons.BLOCKED.equals(termination)) {
            end = End.DISCARDED;
        } else if (PathReasons.EXITS_KNOWN_TOPOLOGY.equals(termination)) {
            end = End.LEAVES_TOPOLOGY;
        } else if (PathReasons.ROUTING_LOOP.equals(termination)) {
            end = End.LOOP;
        } else if (PathReasons.HOP_LIMIT.equals(termination) || PathReasons.ANALYSIS_BUDGET.equals(termination)) {
            end = End.LIMIT;
        } else if (PathReasons.NEXT_HOP_AMBIGUOUS.equals(termination)) {
            end = End.AMBIGUOUS_NEXT_HOP;
        } else {
            end = End.STOPPED;
        }
        boolean byDefault = end == End.LEAVES_TOPOLOGY && !branch.hops().isEmpty()
                && branch.hops().get(branch.hops().size() - 1).notes().contains(PathReasons.EXIT_VIA_DEFAULT_ROUTE);
        return new Way(units, end, branch.reason(), byDefault);
    }
}
