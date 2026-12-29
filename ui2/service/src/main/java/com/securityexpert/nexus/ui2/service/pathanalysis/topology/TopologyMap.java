package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The bounded drawing model of one held graph (the Network map): units, the networks they hang on, and the places where
 * routes go to a device nobody has read ({@link TopologyExits}). Cloud nodes are not units here; those places stand in
 * their stead. Computed from the graph alone: no table, no device contact, and no second path logic.
 *
 * <p>Every list has a ceiling and says how many it left out. When networks are cut, those that join two or more units are
 * kept before those that hang on one, so the links between devices survive first.</p>
 */
public final class TopologyMap {

    /** Ceilings of one drawing; a real estate today is far below each of them. */
    public record Limits(int units, int networks, int links, int exits) {
        public static final Limits DEFAULT = new Limits(1_500, 5_000, 20_000, 500);
    }

    /** One network and the units on it (sorted, never a cloud). */
    public record Network(TopologyGraph.Segment segment, List<String> nodeIds) {
    }

    /**
     * @param totals           how many of each the graph holds, before any cut
     * @param oldestCollectedAt the oldest inventory read behind any unit; empty when none says when it was read
     */
    public record Result(List<TopologyGraph.Node> units, List<Network> networks, List<TopologyGraph.Attachment> links,
            List<TopologyExits.Exit> exits, Limits totals, int unitsWithoutRoutes, int unplacedRoutes,
            List<RouteGaps.Split> unitsWithoutRoutesByReason, List<RouteGaps.Split> unplacedRoutesByReason,
            int unitsWithoutCollectedAt, Optional<Instant> oldestCollectedAt) {
    }

    private TopologyMap() {
    }

    public static Result of(TopologyGraph g) {
        return of(g, Limits.DEFAULT);
    }

    static Result of(TopologyGraph g, Limits limits) {
        List<TopologyGraph.Node> allUnits = g.nodes().stream()
                .filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD).toList();
        List<TopologyGraph.Node> units = head(allUnits, limits.units());
        Set<String> kept = units.stream().map(TopologyGraph.Node::nodeId).collect(Collectors.toSet());
        Set<String> every = allUnits.stream().map(TopologyGraph.Node::nodeId).collect(Collectors.toSet());

        Map<String, List<TopologyGraph.Attachment>> bySegment = g.attachments().stream()
                .filter(a -> every.contains(a.nodeId()))
                .collect(Collectors.groupingBy(TopologyGraph.Attachment::segmentId, LinkedHashMap::new,
                        Collectors.toList()));
        int totalNetworks = 0;
        int totalLinks = 0;
        List<Network> candidates = new ArrayList<>();
        for (TopologyGraph.Segment s : g.segments()) {
            List<TopologyGraph.Attachment> on = bySegment.getOrDefault(s.segmentId(), List.of());
            if (on.isEmpty()) {
                continue;
            }
            totalNetworks++;
            totalLinks += on.size();
            List<String> ids = on.stream().map(TopologyGraph.Attachment::nodeId).filter(kept::contains).distinct()
                    .sorted().toList();
            if (!ids.isEmpty()) {
                candidates.add(new Network(s, ids));
            }
        }
        // Stable: shared networks first, otherwise the graph's own order.
        candidates.sort(Comparator.comparingInt((Network n) -> n.nodeIds().size() > 1 ? 0 : 1));
        List<Network> networks = head(candidates, limits.networks());

        List<TopologyGraph.Attachment> links = new ArrayList<>();
        for (Network n : networks) {
            for (TopologyGraph.Attachment a : bySegment.get(n.segment().segmentId())) {
                if (kept.contains(a.nodeId()) && links.size() < limits.links()) {
                    links.add(a);
                }
            }
        }

        TopologyExits.Result found = TopologyExits.of(g);
        List<TopologyExits.Exit> exits = head(found.exits().stream()
                .filter(e -> e.nodeIds().stream().anyMatch(kept::contains)).toList(), limits.exits());

        Map<String, Instant> readAt = new HashMap<>();
        allUnits.forEach(n -> oldest(n).ifPresent(at -> readAt.put(n.nodeId(), at)));
        return new Result(units, networks, List.copyOf(links), exits,
                new Limits(allUnits.size(), totalNetworks, totalLinks, found.exits().size()),
                found.unitsWithoutRoutes(), found.unplacedRoutes(), found.unitsWithoutRoutesByReason(),
                found.unplacedRoutesByReason(), allUnits.size() - readAt.size(),
                readAt.values().stream().min(Comparator.naturalOrder()));
    }

    /** The oldest read among the unit's members: the age of the evidence the unit is drawn from. */
    private static Optional<Instant> oldest(TopologyGraph.Node n) {
        return n.members().stream().map(m -> m.collectedAt().orElse(null)).filter(Objects::nonNull)
                .min(Comparator.naturalOrder());
    }

    private static <T> List<T> head(List<T> list, int max) {
        return list.size() <= max ? list : List.copyOf(list.subList(0, max));
    }
}
