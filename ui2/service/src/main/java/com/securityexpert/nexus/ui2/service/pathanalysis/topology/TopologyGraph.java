package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;

/**
 * The in-memory topology of one snapshot (PO record 2026-11-03 D-1: the graph is built from inventory and never stored
 * node by node). Immutable once built. Every id here is opaque: a keyed hash under a per-snapshot secret salt that is
 * never persisted or returned, so no address or name can be recovered from an id (design §3).
 *
 * <p>Routes are references to the {@code device_route} rows of the input runs, kept in memory for the path engine
 * (stage A4); they are never copied into a table.</p>
 */
public final class TopologyGraph {

    private final String snapshotId;
    private final Instant builtAt;
    private final List<Node> nodes;
    private final List<Segment> segments;
    private final List<Attachment> attachments;
    private final List<Conflict> conflicts;
    private final List<OverrideResult> overrides;
    private final List<NextHopEdge> nextHops;
    private final Counts counts;
    private final Fingerprints fingerprints;
    private final NextHopResolver resolver;
    private final Set<SegmentAddress> disputedAddresses;
    private final Set<SegmentNode> standbyGateways;
    private final Map<String, FabricModel.VrfPolicy> fabricPolicies;
    private final Map<String, List<MemberAddress>> memberAddresses;
    private final Map<SegmentAddress, List<Claim>> disputedClaims;
    /** Units of the passive site (PO record 2026-12-28); read by the path engine only, never by the drawing. */
    private final Set<String> passiveNodes;
    /** Disputed addresses that are not disputed once the passive units are left out, with the unit that holds each. */
    private final Map<SegmentAddress, String> settledWithoutPassive;
    private final List<HeldApart> heldApart;
    /** (segment, unit) to the (segment, unit) pairs a path also reaches it from, once passive duplicates are set aside. */
    private final Map<SegmentNode, Set<SegmentNode>> pathNeighbours;
    /** Empty when the load balancer setting is off. */
    private final Optional<LoadBalancers> loadBalancers;
    /** Per firewall unit, what the build saw that explains a missing or unplaced route; read by the map's counts only. */
    private Map<String, RouteGaps.Evidence> routeEvidence = Map.of();

    /**
     * A cluster member's own address on one of a unit's interfaces. Not an attachment: a Check Point cluster is reached
     * at its virtual address. For drawing only, never read by the path engine.
     */
    public record MemberAddress(String interfaceName, String address, boolean activeMember) {
    }

    /** A virtual address on a segment that no single switch is proven to hold: a next hop to it stays ambiguous. */
    public record SegmentAddress(String segmentId, String address) {
    }

    /** One unit's claim on a disputed virtual address, and whether it says it is the active holder. */
    public record Claim(String nodeId, boolean active) {
    }

    /**
     * A fabric VRF that stayed apart from the devices a route corroborates it with because one address would be held
     * twice, with the segment of each.
     */
    public record HeldApart(String fabricNodeId, String fabricSegmentId, Map<String, String> deviceSegments) {
        public HeldApart {
            deviceSegments = Map.copyOf(deviceSegments);
        }
    }

    /** A switch on a segment where another switch is the active holder of a virtual address it also speaks for. */
    public record SegmentNode(String segmentId, String nodeId) {
    }

    /**
     * Node kinds; B/C kinds ({@code lb_virtual_server}, {@code aci_vrf}) are reserved (F§1.4). {@code ROUTER} is the
     * reserved {@code router} kind: a switch or router VRF that routes and neither allows nor denies (switch-nodes amendment
     * 2026-12-24). {@code FABRIC_VRF} is one VRF of an ACI fabric, routing only in the same way (ACI-nodes amendment
     * 2026-12-24). {@code LOAD_BALANCER} is one routing context of a BIG-IP or NetScaler (load balancer path hop contract
     * section 1, DRAFT): it never allows or denies.
     */
    public enum NodeKind {
        ROUTING_CONTEXT, CLUSTER_UNIT, CLOUD, ROUTER, FABRIC_VRF, LOAD_BALANCER;

        /** A unit that is never a firewall: it has no security policy that is evaluated here. */
        public boolean routingOnly() {
            return this == ROUTER || this == FABRIC_VRF || this == LOAD_BALANCER;
        }
    }

    /** Facts on a node; none of them is an identity. */
    public enum NodeFlag {
        /** Gaia non-main routing tables are present: the main table is evaluated, the hop carries this flag (design §4). */
        PBR_PRESENT,
        /** A cluster unit whose active member is not provable from collected HA facts. */
        ACTIVE_MEMBER_UNPROVEN,
        /** A cluster unit with only one member's inventory collected: one-sided, not corroborated. */
        CLUSTER_UNCORROBORATED,
        /** Members of a cluster unit disagree on HA facts or VIPs (RELATIONSHIP_INCONSISTENT); the unit is kept. */
        CLUSTER_MEMBERS_DISAGREE,
        /** Active and standby route sets differ (HA_ROUTE_DRIFT conflict); routing uses the active member. */
        HA_ROUTE_DRIFT,
        /** Interfaces derived from stored configuration (PAN-OS 12, V184 CONFIG_DERIVED), not a runtime read. */
        CONFIG_DERIVED_INTERFACES,
        /** At least one VIP prefix on this node came from Check Point management data (MANAGEMENT_DERIVED), not a runtime read. */
        MANAGEMENT_DERIVED_PREFIX,
        /** A VSX warp-link cloud (design §4: stays a cloud until a measured fixture proves the pairing). */
        VSX_WARP_CLOUD,
        /** A switch read left entries out, or a class of it was not read: routes or interfaces may be missing. */
        SWITCH_EVIDENCE_INCOMPLETE,
        /** HSRP is enabled on the switch (or its state is unknown) and its groups were never read. */
        SWITCH_HSRP_NOT_READ,
        /** The switch has NAT enabled; its translations are not read. */
        SWITCH_NAT_PRESENT,
        /** A class of the fabric read is missing or an object could not be placed: routes may be missing. */
        FABRIC_EVIDENCE_INCOMPLETE,
        /** A load balancer's routes are configuration, not the device's own table. */
        LB_CONFIG_DERIVED_ROUTES
    }

    /**
     * Two load balancer units answered together by the path calculation (contract section 1.1): a next hop to one of the
     * shared addresses that both hold reaches {@code leadNodeId}, and the hop names both. Nothing is merged: both stay
     * units of the graph.
     */
    public record LoadBalancerPair(String leadNodeId, String otherNodeId, Set<String> sharedAddresses) {
        public LoadBalancerPair {
            sharedAddresses = Set.copyOf(sharedAddresses);
        }
    }

    /**
     * What the map says about load balancers, as numbers.
     *
     * @param entered                  units that are on the map
     * @param notEntered               reason word to the units it kept out
     * @param missingClasses           class row to the units without a complete read of it
     * @param nextHopAddressesHeldByTwo addresses (per network) that routes name as next hop and exactly two load
     *                                 balancers hold
     * @param answeredTogether         those of them whose two holders are answered together
     */
    public record LoadBalancerCounts(int entered, Map<String, Integer> notEntered, Map<String, Integer> missingClasses,
            int nextHopAddressesHeldByTwo, int answeredTogether) {
    }

    /** {@code rows}: by node id, what the hop rules read of each load balancer node. */
    public record LoadBalancers(List<LoadBalancerPair> pairs, LoadBalancerCounts counts,
            Map<String, LoadBalancerRows> rows) {
        public LoadBalancers {
            pairs = List.copyOf(pairs);
            rows = Map.copyOf(rows);
        }
    }

    public enum SegmentKind {
        /** Three or more units, or two units on a prefix longer than /31 or shorter than /30. */
        SHARED,
        /** {@code /30}-{@code /31} with exactly two units: drawn as a direct edge (design §4). */
        POINT_TO_POINT,
        /** One unit only. */
        STUB,
        /** A VSX {@code wrp*} link, never joined with another unit. */
        VSX_WARP,
        /** Declared by a {@code FORCE_LINK} override, never discovered. */
        MANUAL
    }

    /** One member device of a node, with the HA role its own run reported for the node's context (empty = UNKNOWN). */
    public record Member(String deviceId, Optional<String> hostname, Optional<String> haRole, Optional<String> runId,
            Optional<Instant> collectedAt) {
    }

    /**
     * @param context      {@code physical}, a VSID or a vsys id -- the vocabulary of {@code device_interface.context}
     * @param routingTable the routing instance ({@code main} on Check Point; the Palo Alto virtual router); empty for a cloud
     * @param activeMemberDeviceId the member whose tables route for the unit; empty when not provable
     * @param routes       the active member's main-table routes (in memory only; empty for a cloud)
     */
    public record Node(String nodeId, NodeKind kind, String vendor, Optional<String> clusterMemberRef, String context,
            Optional<String> routingTable, List<Member> members, Optional<String> activeMemberDeviceId,
            Set<NodeFlag> flags, List<InventoryRoute> routes) {
        public Node {
            members = List.copyOf(members);
            flags = Set.copyOf(flags);
            routes = List.copyOf(routes);
        }
    }

    public record Segment(String segmentId, Optional<Ipv4Prefix> network, SegmentKind kind, Optional<String> overrideId) {
    }

    /**
     * One unit's presence on a segment through a real interface (or, for {@link Source#OVERRIDE}, through the declared
     * link). {@code address} is the address the unit is reached at: the VIP for a Check Point cluster unit, the member
     * address otherwise.
     */
    public record Attachment(String attachmentId, String nodeId, String segmentId, Optional<String> interfaceName,
            Optional<String> address, Optional<String> addressRole, Optional<String> zone, boolean corroborated,
            Source source, Optional<String> evidenceGrade) {
        public enum Source { INVENTORY, OVERRIDE }
    }

    public enum ConflictKind {
        DUPLICATE_PRIVATE_PREFIX, OVERLAPPING_PREFIX, DUPLICATE_ADDRESS, HA_ROUTE_DRIFT, CLUSTER_MEMBERS_DISAGREE,
        INTERFACE_WITHOUT_CONTEXT, ADDRESS_PREFIX_UNKNOWN, NEXT_HOP_UNREACHABLE, NEXT_HOP_AMBIGUOUS, OVERRIDE_NO_MATCH
    }

    /** {@code OPEN}, or {@code OVERRIDDEN} when an override resolved it in this build. */
    public enum Resolution { OPEN, OVERRIDDEN }

    /** A conflict names the relationship by opaque ids; {@code network} is the only address it carries. */
    public record Conflict(String conflictId, ConflictKind kind, Optional<String> deviceId, Optional<String> peerDeviceId,
            Optional<String> context, Optional<Ipv4Prefix> network, Optional<String> overrideId, List<String> nodeIds,
            Resolution resolution) {
        public Conflict {
            nodeIds = List.copyOf(nodeIds);
        }
    }

    public enum OverrideStatus { APPLIED, NO_EFFECT, NO_MATCH }

    /** Why an override did not match (empty when it matched). Unmatched overrides are reported, never dropped. */
    public enum NoMatchReason { DEVICE_REMOVED, ENDPOINT_NOT_FOUND, ENDPOINT_AMBIGUOUS, SAME_NODE }

    public record OverrideResult(String overrideId, OverrideStatus status, Optional<NoMatchReason> reason) {
    }

    /** How a node's routes reach the next units: distinct targets per egress segment (no route values). */
    public record NextHopEdge(String fromNodeId, String segmentId, String toNodeId, int routeCount) {
    }

    public record Counts(int devices, int devicesWithoutInventory, int nodes, int clusterUnits, int clouds, int segments,
            int attachments, int conflicts, int overridesApplied, int overridesUnmatched) {
    }

    /** SHA-256 over sorted opaque refs: {@code device_id|run_id|collected_at} and {@code override_id|revoked_at}. */
    public record Fingerprints(String inventory, String overrides) {
    }

    public TopologyGraph(String snapshotId, Instant builtAt, List<Node> nodes, List<Segment> segments,
            List<Attachment> attachments, List<Conflict> conflicts, List<OverrideResult> overrides,
            List<NextHopEdge> nextHops, Counts counts, Fingerprints fingerprints) {
        this(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts, fingerprints,
                Set.of(), Set.of());
    }

    public TopologyGraph(String snapshotId, Instant builtAt, List<Node> nodes, List<Segment> segments,
            List<Attachment> attachments, List<Conflict> conflicts, List<OverrideResult> overrides,
            List<NextHopEdge> nextHops, Counts counts, Fingerprints fingerprints,
            Set<SegmentAddress> disputedAddresses, Set<SegmentNode> standbyGateways) {
        this(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts, fingerprints,
                disputedAddresses, standbyGateways, Map.of());
    }

    public TopologyGraph(String snapshotId, Instant builtAt, List<Node> nodes, List<Segment> segments,
            List<Attachment> attachments, List<Conflict> conflicts, List<OverrideResult> overrides,
            List<NextHopEdge> nextHops, Counts counts, Fingerprints fingerprints,
            Set<SegmentAddress> disputedAddresses, Set<SegmentNode> standbyGateways,
            Map<String, FabricModel.VrfPolicy> fabricPolicies) {
        this(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts, fingerprints,
                disputedAddresses, standbyGateways, fabricPolicies, Map.of(), Map.of(), Set.of(), List.of(), Optional.empty());
    }

    private TopologyGraph(String snapshotId, Instant builtAt, List<Node> nodes, List<Segment> segments,
            List<Attachment> attachments, List<Conflict> conflicts, List<OverrideResult> overrides,
            List<NextHopEdge> nextHops, Counts counts, Fingerprints fingerprints,
            Set<SegmentAddress> disputedAddresses, Set<SegmentNode> standbyGateways,
            Map<String, FabricModel.VrfPolicy> fabricPolicies, Map<String, List<MemberAddress>> memberAddresses,
            Map<SegmentAddress, List<Claim>> disputedClaims, Set<String> passiveNodes, List<HeldApart> heldApart,
            Optional<LoadBalancers> loadBalancers) {
        this.loadBalancers = loadBalancers;
        this.memberAddresses = Map.copyOf(memberAddresses);
        this.disputedClaims = Map.copyOf(disputedClaims);
        this.passiveNodes = Set.copyOf(passiveNodes);
        this.settledWithoutPassive = settled(this.disputedClaims, this.passiveNodes);
        this.heldApart = List.copyOf(heldApart);
        this.pathNeighbours = neighbours(this.heldApart, attachments, this.passiveNodes);
        this.fabricPolicies = Map.copyOf(fabricPolicies);
        this.disputedAddresses = Set.copyOf(disputedAddresses);
        this.standbyGateways = Set.copyOf(standbyGateways);
        this.snapshotId = snapshotId;
        this.builtAt = builtAt;
        this.nodes = List.copyOf(nodes);
        this.segments = List.copyOf(segments);
        this.attachments = List.copyOf(attachments);
        this.conflicts = List.copyOf(conflicts);
        this.overrides = List.copyOf(overrides);
        this.nextHops = List.copyOf(nextHops);
        this.counts = counts;
        this.fingerprints = fingerprints;
        this.resolver = new NextHopResolver(this.nodes, this.segments, this.attachments, this.disputedAddresses);
    }

    /** The same graph with the route evidence; set last by the builder, before the graph is handed out. */
    TopologyGraph withRouteEvidence(Map<String, RouteGaps.Evidence> evidence) {
        TopologyGraph g = new TopologyGraph(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides,
                nextHops, counts, fingerprints, disputedAddresses, standbyGateways, fabricPolicies, memberAddresses,
                disputedClaims, passiveNodes, heldApart, loadBalancers);
        g.routeEvidence = Map.copyOf(evidence);
        return g;
    }

    Optional<RouteGaps.Evidence> routeEvidence(String nodeId) {
        return Optional.ofNullable(routeEvidence.get(nodeId));
    }

    /** The same graph with the cluster members' own addresses by node id. */
    public TopologyGraph withMemberAddresses(Map<String, List<MemberAddress>> addresses) {
        return new TopologyGraph(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts,
                fingerprints, disputedAddresses, standbyGateways, fabricPolicies, addresses, disputedClaims, passiveNodes,
                heldApart, loadBalancers);
    }

    /** The same graph with who claims each disputed address. */
    TopologyGraph withDisputedClaims(Map<SegmentAddress, List<Claim>> claims) {
        return new TopologyGraph(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts,
                fingerprints, disputedAddresses, standbyGateways, fabricPolicies, memberAddresses, claims, passiveNodes,
                heldApart, loadBalancers);
    }

    /**
     * The same graph with the units of the passive site marked by these name parts; empty marks none. Nothing is removed
     * and nothing that is drawn changes: only {@link #resolvePathNextHop} and the path engine read the mark.
     */
    public TopologyGraph withPassiveSite(Set<String> nameParts) {
        TopologyGraph marked = new TopologyGraph(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides,
                nextHops, counts, fingerprints, disputedAddresses, standbyGateways, fabricPolicies, memberAddresses,
                disputedClaims, PassiveSite.nodesOf(nodes, nameParts), heldApart, loadBalancers);
        marked.routeEvidence = routeEvidence;
        return marked;
    }

    /** The same graph with the fabric joins that duplicate addresses refused. */
    TopologyGraph withHeldApart(List<HeldApart> apart) {
        return new TopologyGraph(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts,
                fingerprints, disputedAddresses, standbyGateways, fabricPolicies, memberAddresses, disputedClaims,
                passiveNodes, apart, loadBalancers);
    }

    /** The same graph with what it says about load balancers. */
    TopologyGraph withLoadBalancers(LoadBalancers said) {
        return new TopologyGraph(snapshotId, builtAt, nodes, segments, attachments, conflicts, overrides, nextHops, counts,
                fingerprints, disputedAddresses, standbyGateways, fabricPolicies, memberAddresses, disputedClaims,
                passiveNodes, heldApart, Optional.of(said));
    }

    /** Empty when the load balancer setting is off. */
    public Optional<LoadBalancerCounts> loadBalancerCounts() {
        return loadBalancers.map(LoadBalancers::counts);
    }

    /** The stored rows of a load balancer node; empty for any other node. */
    public Optional<LoadBalancerRows> loadBalancerRows(String nodeId) {
        return loadBalancers.map(l -> l.rows().get(nodeId));
    }

    /** The pair a unit is answered together in; empty for every unit that is answered alone. */
    public Optional<LoadBalancerPair> loadBalancerPair(String nodeId) {
        return loadBalancers.flatMap(l -> l.pairs().stream()
                .filter(p -> p.leadNodeId().equals(nodeId) || p.otherNodeId().equals(nodeId)).findFirst());
    }

    /**
     * A next hop held by exactly the two units of a pair, at one of their shared addresses, reaches the pair's lead;
     * every other outcome stays as it is.
     */
    public NextHop answeredTogether(NextHop hop, String address) {
        if (!(hop instanceof NextHop.Ambiguous ambiguous) || ambiguous.nodeIds().size() != 2) {
            return hop;
        }
        Optional<String> host = Ipv4Prefix.parseHost(address).map(Ipv4Prefix.HostAddress::hostText);
        return loadBalancerPair(ambiguous.nodeIds().get(0))
                .filter(p -> ambiguous.nodeIds().contains(p.leadNodeId()) && ambiguous.nodeIds().contains(p.otherNodeId())
                        && host.filter(p.sharedAddresses()::contains).isPresent())
                .<NextHop>map(p -> new NextHop.ToNode(p.leadNodeId(), ambiguous.segmentId()))
                .orElse(hop);
    }

    /** The unit on another segment that a path reaches from this one because only a passive unit kept them apart. */
    public Set<SegmentNode> pathNeighbours(String segmentId, String nodeId) {
        return pathNeighbours.getOrDefault(new SegmentNode(segmentId, nodeId), Set.of());
    }

    /** A fabric stayed apart only because of passive units when the others alone hold every address once. */
    private static Map<SegmentNode, Set<SegmentNode>> neighbours(List<HeldApart> apart, List<Attachment> attachments,
            Set<String> passive) {
        Map<SegmentNode, Set<SegmentNode>> out = new LinkedHashMap<>();
        for (HeldApart held : apart) {
            Map<String, String> main = held.deviceSegments().entrySet().stream()
                    .filter(e -> !passive.contains(e.getKey()))
                    .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
            Set<String> together = new TreeSet<>(main.values());
            together.add(held.fabricSegmentId());
            Map<String, String> holder = new LinkedHashMap<>();
            boolean once = attachments.stream()
                    .filter(a -> together.contains(a.segmentId()) && !passive.contains(a.nodeId()))
                    .allMatch(a -> a.address().flatMap(Ipv4Prefix::parseHost)
                            .map(h -> a.nodeId().equals(holder.computeIfAbsent(h.hostText(), k -> a.nodeId())))
                            .orElse(true));
            if (!once) {
                continue;
            }
            SegmentNode fabric = new SegmentNode(held.fabricSegmentId(), held.fabricNodeId());
            main.forEach((nodeId, segmentId) -> {
                SegmentNode device = new SegmentNode(segmentId, nodeId);
                out.computeIfAbsent(fabric, k -> new LinkedHashSet<>()).add(device);
                out.computeIfAbsent(device, k -> new LinkedHashSet<>()).add(fabric);
            });
        }
        return out;
    }

    public boolean passiveSite(String nodeId) {
        return passiveNodes.contains(nodeId);
    }

    /** An address is disputed only because of a passive unit when the others alone name exactly one active holder. */
    private static Map<SegmentAddress, String> settled(Map<SegmentAddress, List<Claim>> claims, Set<String> passive) {
        Map<SegmentAddress, String> settled = new LinkedHashMap<>();
        claims.forEach((address, claimants) -> {
            Set<String> active = claimants.stream().filter(c -> c.active() && !passive.contains(c.nodeId()))
                    .map(Claim::nodeId).collect(Collectors.toSet());
            if (active.size() == 1 && claimants.stream().anyMatch(c -> passive.contains(c.nodeId()))) {
                settled.put(address, active.iterator().next());
            }
        });
        return Map.copyOf(settled);
    }

    public List<MemberAddress> memberAddresses(String nodeId) {
        return memberAddresses.getOrDefault(nodeId, List.of());
    }

    public String snapshotId() { return snapshotId; }
    public Instant builtAt() { return builtAt; }
    public List<Node> nodes() { return nodes; }
    public List<Segment> segments() { return segments; }
    public List<Attachment> attachments() { return attachments; }
    public List<Conflict> conflicts() { return conflicts; }
    public List<OverrideResult> overrides() { return overrides; }
    public List<NextHopEdge> nextHops() { return nextHops; }
    public Counts counts() { return counts; }
    public Fingerprints fingerprints() { return fingerprints; }
    public Set<SegmentNode> standbyGateways() { return standbyGateways; }
    /** The contracts and service graphs of a {@code FABRIC_VRF} node; empty for every other node. */
    public Optional<FabricModel.VrfPolicy> fabricPolicy(String nodeId) {
        return Optional.ofNullable(fabricPolicies.get(nodeId));
    }

    public Optional<Node> node(String nodeId) {
        return nodes.stream().filter(n -> n.nodeId().equals(nodeId)).findFirst();
    }

    public Optional<Segment> segment(String segmentId) {
        return segments.stream().filter(s -> s.segmentId().equals(segmentId)).findFirst();
    }

    public List<Attachment> attachmentsOf(String nodeId) {
        return attachments.stream().filter(a -> a.nodeId().equals(nodeId)).toList();
    }

    public List<Attachment> attachmentsOn(String segmentId) {
        return attachments.stream().filter(a -> a.segmentId().equals(segmentId)).toList();
    }

    public Optional<OverrideResult> override(String overrideId) {
        return overrides.stream().filter(o -> o.overrideId().equals(overrideId)).findFirst();
    }

    /** Direct edges: point-to-point segments with exactly two units (design §4). */
    public List<List<String>> directEdges() {
        return segments.stream().filter(s -> s.kind() == SegmentKind.POINT_TO_POINT)
                .map(s -> attachmentsOn(s.segmentId()).stream().map(Attachment::nodeId).distinct().sorted().toList())
                .filter(ends -> ends.size() == 2).toList();
    }

    /** Outcome of resolving one route's next hop against this snapshot; never a guess. */
    public sealed interface NextHop {
        record ToNode(String nodeId, String segmentId) implements NextHop {
        }

        /** No enrolled unit holds the address: the route exits into a cloud (stage A4: EXITS_KNOWN_TOPOLOGY). */
        record ToCloud(String cloudNodeId, String segmentId) implements NextHop {
        }

        /** No enrolled unit holds the address and this snapshot drew no cloud on that segment. */
        record Unheld(String segmentId) implements NextHop {
        }

        record Ambiguous(String segmentId, List<String> nodeIds) implements NextHop {
        }

        /** The next hop lies on none of the node's segments, or is not an IPv4 host address. */
        record Unreachable() implements NextHop {
        }
    }

    /**
     * Resolves a next-hop address leaving {@code nodeId} (stage A4's entry point). The egress interface's segment is
     * preferred; otherwise the longest attached prefix containing the address. Holders are units attached to that
     * segment at exactly that address (equality after canonical IPv4 parsing).
     */
    public NextHop resolveNextHop(String nodeId, Optional<String> egressInterface, String nextHopAddress) {
        return resolver.resolve(nodeId, egressInterface, nextHopAddress);
    }

    /**
     * A next hop as the path walk takes it, and whether a unit of the passive site was left out to get there.
     * {@code from} is the leaving unit's own segment when the next unit stands on another one (see
     * {@link #pathNeighbours}).
     */
    public record PathNextHop(NextHop hop, boolean passiveLeftOut, Optional<String> from) {
    }

    /**
     * {@link #resolveNextHop} for a path on the main site (PO record 2026-12-28): where the address is held by several
     * units and at least one is not of the passive site, the passive ones are left out before today's rules. A load
     * balancer pair is then answered together.
     */
    public PathNextHop resolvePathNextHop(String nodeId, Optional<String> egressInterface, String nextHopAddress) {
        PathNextHop next = resolver.resolve(nodeId, egressInterface, nextHopAddress, passiveNodes, settledWithoutPassive,
                pathNeighbours);
        NextHop together = answeredTogether(next.hop(), nextHopAddress);
        return together == next.hop() ? next : new PathNextHop(together, next.passiveLeftOut(), next.from());
    }
}
