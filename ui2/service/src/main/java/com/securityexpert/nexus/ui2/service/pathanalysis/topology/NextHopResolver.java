package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Attachment;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NextHop;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Node;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Segment;

/** Indexes built once per graph so a next-hop lookup costs one node's attachments, not the whole snapshot. */
final class NextHopResolver {

    private final Map<String, Segment> segmentById = new HashMap<>();
    private final Map<String, List<Attachment>> attachmentsByNode = new HashMap<>();
    /** segment id -> host address text -> node ids attached there at that address. */
    private final Map<String, Map<String, Set<String>>> holders = new HashMap<>();
    private final Map<String, String> cloudBySegment = new HashMap<>();
    private final Set<TopologyGraph.SegmentAddress> disputed;

    NextHopResolver(List<Node> nodes, List<Segment> segments, List<Attachment> attachments,
            Set<TopologyGraph.SegmentAddress> disputed) {
        this.disputed = disputed;
        segments.forEach(s -> segmentById.put(s.segmentId(), s));
        Set<String> clouds = new TreeSet<>();
        nodes.stream().filter(n -> n.kind() == NodeKind.CLOUD).forEach(n -> clouds.add(n.nodeId()));
        for (Attachment a : attachments) {
            attachmentsByNode.computeIfAbsent(a.nodeId(), k -> new ArrayList<>()).add(a);
            if (clouds.contains(a.nodeId())) {
                cloudBySegment.putIfAbsent(a.segmentId(), a.nodeId());
            }
            a.address().flatMap(Ipv4Prefix::parseHost).ifPresent(h -> holders
                    .computeIfAbsent(a.segmentId(), k -> new HashMap<>())
                    .computeIfAbsent(h.hostText(), k -> new TreeSet<>()).add(a.nodeId()));
        }
    }

    NextHop resolve(String nodeId, Optional<String> egressInterface, String nextHopAddress) {
        return resolve(nodeId, egressInterface, nextHopAddress, Set.of(), Map.of(), Map.of()).hop();
    }

    /**
     * @param passive units of the passive site, left out beside a holder that is not one; empty applies no such rule
     * @param settled disputed addresses that only a passive unit disputes, with their holder
     * @param neighbours units on another segment that only a passive unit kept apart
     */
    TopologyGraph.PathNextHop resolve(String nodeId, Optional<String> egressInterface, String nextHopAddress,
            Set<String> passive, Map<TopologyGraph.SegmentAddress, String> settled,
            Map<TopologyGraph.SegmentNode, Set<TopologyGraph.SegmentNode>> neighbours) {
        Optional<Ipv4Prefix.HostAddress> hop = Ipv4Prefix.parseHost(nextHopAddress)
                .filter(h -> h.length().isEmpty() || h.length().get() == 32);
        if (hop.isEmpty()) {
            return asIs(new NextHop.Unreachable());
        }
        long address = hop.get().host();
        Optional<Attachment> egress = attachmentsByNode.getOrDefault(nodeId, List.of()).stream()
                .filter(a -> segmentById.get(a.segmentId()).network().filter(p -> p.contains(address)).isPresent())
                .min(Comparator.comparing((Attachment a) -> egressInterface.isEmpty()
                                || !a.interfaceName().equals(egressInterface))
                        .thenComparing(a -> -segmentById.get(a.segmentId()).network().orElseThrow().length())
                        .thenComparing(Attachment::segmentId));
        if (egress.isEmpty()) {
            return asIs(new NextHop.Unreachable());
        }
        String segmentId = egress.get().segmentId();
        Set<String> held = new TreeSet<>(holders.getOrDefault(segmentId, Map.of())
                .getOrDefault(Ipv4Prefix.text(address), Set.of()));
        held.remove(nodeId);
        TopologyGraph.SegmentAddress at = new TopologyGraph.SegmentAddress(segmentId, Ipv4Prefix.text(address));
        if (!held.isEmpty() && disputed.contains(at)) {
            String holder = settled.get(at);
            return holder != null && held.contains(holder)
                    ? new TopologyGraph.PathNextHop(new NextHop.ToNode(holder, segmentId), true, Optional.empty())
                    : asIs(new NextHop.Ambiguous(segmentId, List.copyOf(held)));
        }
        List<String> beside = held.stream().filter(id -> !passive.contains(id)).toList();
        boolean leftOut = !beside.isEmpty() && beside.size() < held.size();
        List<String> holding = leftOut ? beside : List.copyOf(held);
        if (holding.size() == 1) {
            return new TopologyGraph.PathNextHop(new NextHop.ToNode(holding.get(0), segmentId), leftOut, Optional.empty());
        }
        if (holding.size() > 1) {
            return new TopologyGraph.PathNextHop(new NextHop.Ambiguous(segmentId, holding), leftOut, Optional.empty());
        }
        List<TopologyGraph.SegmentNode> across = neighbours
                .getOrDefault(new TopologyGraph.SegmentNode(segmentId, nodeId), Set.of()).stream()
                .filter(n -> holders.getOrDefault(n.segmentId(), Map.of())
                        .getOrDefault(Ipv4Prefix.text(address), Set.of()).contains(n.nodeId()))
                .toList();
        if (across.size() == 1) {
            return new TopologyGraph.PathNextHop(new NextHop.ToNode(across.get(0).nodeId(), across.get(0).segmentId()),
                    true, Optional.of(segmentId));
        }
        String cloud = cloudBySegment.get(segmentId);
        return asIs(cloud != null ? new NextHop.ToCloud(cloud, segmentId) : new NextHop.Unheld(segmentId));
    }

    private static TopologyGraph.PathNextHop asIs(NextHop hop) {
        return new TopologyGraph.PathNextHop(hop, false, Optional.empty());
    }
}
