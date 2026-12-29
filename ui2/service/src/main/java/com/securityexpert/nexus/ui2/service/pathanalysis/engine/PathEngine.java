package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.Branch;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.Endpoint;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.ExecutiveSummary;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.Hop;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.HopRef;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.Ingress;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.IngressCandidate;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.NatApplied;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.ReturnBranch;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.ReturnHop;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.ReturnPath;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.RouteUsed;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.Security;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.SetAside;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Attachment;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Node;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeFlag;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Segment;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.SegmentKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.policy.HopNatEvaluator;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;
import com.securityexpert.nexus.ui2.service.report.Freshness;

/**
 * Stage A4 path engine (PATH_ANALYSIS_DESIGN.md §5 and §7 A4, FROZEN; F§4.1/4.2/4.7 adopted; PO record 2026-11-03
 * D-2, D-4). A pure, bounded walk over one in-memory {@link TopologyGraph} (A3) that calls the A2 hop rule engine
 * ({@link HopPolicyEvaluator}) at every unit in the vendor order of §5. It reads nothing, persists nothing and contacts
 * no device; the same graph, policies, query and {@code computedAt} give an equal result.
 *
 * <p><b>Per hop.</b> Route lookup is longest prefix over the unit's routes ({@link RouteLookup}: active routes only,
 * {@code is_active} NULL taints the hop, ECMP branches). Check Point: NAT first match and access (dual pre/post-NAT,
 * A2), then the route lookup on the translated destination; when it differs from the lookup on the original destination
 * the hop is UNKNOWN ({@code CP_ROUTE_AFTER_NAT_UNKNOWN}: routing relative to NAT is not collected). Palo Alto: ingress
 * zone of the ingress interface; route lookup on the original destination gives the provisional egress zone; NAT first
 * match; after a destination translation a second route lookup (the A2 callback) gives the post-NAT zone and forwards;
 * security on the pre-NAT addresses with the post-NAT zone. Cisco ASA: route lookup on the destination gives the egress
 * interface; access on the real addresses with the ingress and egress nameifs (A0-ASA-6); a NAT rule that may touch the
 * tuple makes the hop UNKNOWN (translation not evaluated, A0-ASA-18). The translated tuple is handed to the next unit.</p>
 *
 * <p><b>Verdict lattice (§5).</b> An UNKNOWN hop taints its branch; tracing continues and downstream hops are
 * {@code CONDITIONAL}. A branch is DENIED only when the blocking hop and every hop before it are decided; DELIVERED with
 * every hop ALLOWED is ALLOWED (caveats carried: a caveated allow is never plain); an exit into a cloud is UNKNOWN
 * ({@code EXITS_KNOWN_TOPOLOGY}) or {@code ALLOWED_TO_EDGE} in edge mode (D-4). Branches (ingress candidates, ECMP: 8 per
 * hop, 16 in total, {@code ecmpTruncated}) combine to the overall verdict; allowed and denied branches make PARTIAL; an
 * unexplored (truncated) branch counts as UNKNOWN. Candidates on equally specific unjoined source segments (design §4
 * amendment 2026-11-05) are all traced: their verdict stands only when every candidate gives the same decided one
 * ({@code INGRESS_CANDIDATES_AGREE}), else UNKNOWN ({@code AMBIGUOUS_INGRESS}).</p>
 *
 * <p><b>Return path.</b> A delivered branch is walked back by routing only, undoing the forward NAT at the units that
 * applied it. If the return crosses a stateful unit (every Phase A unit is one) the forward path did not, or skips one
 * it did, the branch is {@code ASYMMETRIC}: never ALLOWED -- UNKNOWN with {@code OUT_OF_STATE_DROP_LIKELY}. A return walk
 * that ends without proving either way leaves the allow caveated ({@code RETURN_PATH_UNPROVEN}).</p>
 *
 * <p><b>Switches</b> ({@code ROUTER} nodes) forward by their routes only: no policy, no deny, no state for the return
 * path check, and a branch crossing no firewall is never allowed.</p>
 *
 * <p><b>Load balancers</b> ({@code LOAD_BALANCER} nodes, load balancer path hop contract) forward like switches when
 * {@link LoadBalancerForwarding} passes the packet on and are UNKNOWN otherwise; they never allow or deny, and a
 * destination that is one of their virtual addresses ends the walk. A pair is answered only when both give the same
 * result. Unlike a switch they are a unit of the return path check, and their return hop is accepted only when their own
 * route leads to the device the forward packet came from.</p>
 *
 * <p><b>ACI fabric VRFs</b> ({@code FABRIC_VRF} nodes) are routing only in the same way. Before their routes, the
 * contracts and service graphs may redirect a packet to a firewall ({@link FabricRedirect}); a branch is redirected once
 * per VRF, and the return walk takes the same detour. With contract evaluation on, every routed entry into a fabric VRF
 * also carries what its contracts let through ({@link FabricContractStep}) on that hop only: it changes no route, no
 * hop verdict and no path verdict.</p>
 *
 * <p><b>A fabric without a route is not a start next to a firewall</b> (PO 2026-12-26, design §4 amendment). When the
 * source network is on a firewall and in an ACI fabric, and the fabric's own first hop ends {@code NO_ROUTE} for the
 * destination on evidence that is complete and fresh, the fabric is set aside and the answer carries the assumption. Any
 * other stop of the fabric keeps it: unknown is not absence. The return walk starts by the same rule.</p>
 *
 * <p><b>The passive site carries no traffic</b> (PO 2026-12-28). Where one address, or the source segment, is held by
 * units of both sites, those of the passive site are left out before the rules above run, and the hop or answer carries
 * {@code PASSIVE_SITE_HOLDER_LEFT_OUT}. A walk that is or has been on a passive unit is not changed.</p>
 *
 * <p><b>Bounds.</b> Hop limit, loop detection on (unit, packet), a work budget counting unit visits forward and back.
 * Bad data never throws: an unexpected failure is {@code UNKNOWN (ENGINE_DATA_ERROR)} with no detail, so no value can
 * leak through an exception message.</p>
 */
public final class PathEngine {
    private PathEngine() {
    }

    public static PathResult analyze(TopologyGraph graph, HopPolicySource policies, PathQuery query, Instant computedAt) {
        Objects.requireNonNull(query, "query");
        Objects.requireNonNull(computedAt, "computedAt");
        String snapshotId = graph == null ? "" : graph.snapshotId();
        try {
            return new Run(Objects.requireNonNull(graph, "graph"), policies == null ? HopPolicySource.NONE : policies,
                    query, computedAt).run();
        } catch (RuntimeException failure) {
            Ingress ingress = new Ingress(query.ingress().isPresent() ? GIVEN : INFERRED, ENGINE_DATA_ERROR, List.of());
            return new PathResult(query, snapshotId, computedAt, UNKNOWN, ENGINE_DATA_ERROR, false, List.of(), List.of(),
                    ingress, List.of(), false, false, Optional.empty(),
                    new ExecutiveSummary(headline(UNKNOWN, ENGINE_DATA_ERROR, List.of(), Optional.empty(), false), List.of(),
                            List.of(), false, 0, false, "CURRENT"),
                    PathResult.LIMITATIONS);
        }
    }

    // ---- steps: what one route does with a packet at one unit --------------------------------------------------------

    private sealed interface Step {
        /** A holder of the next hop was left out because it stands at the passive site. */
        default boolean passiveLeftOut() {
            return false;
        }
    }

    private record Deliver(Attachment on) implements Step {
    }

    private record Exit(Optional<Attachment> via) implements Step {
    }

    private record Forward(Node next, Optional<Attachment> egress, Optional<Attachment> ingress, boolean passiveLeftOut)
            implements Step {
        Forward(Node next, Optional<Attachment> egress, Optional<Attachment> ingress) {
            this(next, egress, ingress, false);
        }
    }

    private record Drop() implements Step {
    }

    private record Stop(String reason, Optional<Attachment> egress, boolean passiveLeftOut) implements Step {
        Stop(String reason, Optional<Attachment> egress) {
            this(reason, egress, false);
        }
    }

    /** One hop record with the step its route takes; {@code redirected} when a fabric redirect chose the step. */
    private record Choice(Hop hop, Step step, boolean redirected) {
        Choice(Hop hop, Step step) {
            this(hop, step, false);
        }
    }

    /** A redirect taken forward, for the way back: where the fabric sends it and on which attachments. */
    private record Detour(Node target, Optional<Attachment> egress, Optional<Attachment> ingress) {
    }

    private record Start(Node node, Optional<Attachment> ingress) {
    }

    /** A finished forward branch before its verdict. */
    private record Finished(List<Hop> hops, String termination, Optional<Attachment> deliveredOn) {
    }

    private record Prefix(List<Hop> hops, Set<String> visited, boolean tainted, Set<String> redirected) {
        Prefix with(Hop hop, String visitKey, boolean redirect) {
            List<Hop> h = new ArrayList<>(hops);
            h.add(hop);
            Set<String> v = new HashSet<>(visited);
            v.add(visitKey);
            Set<String> r = new HashSet<>(redirected);
            if (redirect) {
                r.add(hop.nodeId());
            }
            return new Prefix(h, v, tainted || UNKNOWN.equals(hop.ownVerdict()), r);
        }
    }

    private static final class Run {
        private final TopologyGraph graph;
        private final HopPolicySource policies;
        private final PathQuery query;
        private final PathQuery.Limits limits;
        private final Instant computedAt;
        private final Map<String, Node> nodes = new LinkedHashMap<>();
        private final Map<String, Segment> segments = new HashMap<>();
        private final Map<String, List<Attachment>> byNode = new HashMap<>();
        private final Map<String, List<Attachment>> bySegment = new HashMap<>();
        private final Map<String, HopPolicySource.HopPolicy> policyCache = new HashMap<>();
        private int work;
        private int branchesStarted;
        private boolean truncated;
        /** Equally specific unjoined source segments: every candidate is traced, a verdict only when they all agree. */
        private boolean candidatesMustAgree;
        /** A candidate for the start was left out because it stands at the passive site. */
        private boolean ingressPassiveLeftOut;
        /** The same for the return walk of the branch being judged. */
        private boolean replyPassiveLeftOut;
        /** The forward hops of the branch being judged, and the leads of the load balancer pairs it was answered by. */
        private List<Hop> forwardPath = List.of();
        private Set<String> forwardPairs = Set.of();
        /** Forward hops that a redirect left, by hop instance. */
        private final Map<Hop, Detour> detours = new java.util.IdentityHashMap<>();

        Run(TopologyGraph graph, HopPolicySource policies, PathQuery query, Instant computedAt) {
            this.graph = graph;
            this.policies = policies;
            this.query = query;
            this.limits = query.limits();
            this.computedAt = computedAt;
            graph.nodes().forEach(n -> nodes.put(n.nodeId(), n));
            graph.segments().forEach(s -> segments.put(s.segmentId(), s));
            List<Attachment> sorted = graph.attachments().stream().sorted(Comparator.comparing(Attachment::attachmentId)).toList();
            for (Attachment a : sorted) {
                byNode.computeIfAbsent(a.nodeId(), k -> new ArrayList<>()).add(a);
                bySegment.computeIfAbsent(a.segmentId(), k -> new ArrayList<>()).add(a);
            }
        }

        PathResult run() {
            List<Start> starts = new ArrayList<>();
            Ingress ingress = ingress(starts);
            Tuple tuple = new Tuple(query.source(), query.destination(), query.protocol(), query.destinationPort());
            List<Finished> finished = new ArrayList<>();
            List<Integer> origin = new ArrayList<>();
            for (int s = 0; s < starts.size(); s++) {
                if (branchesStarted >= limits.maxBranches()) {
                    truncated = true;
                    break;
                }
                branchesStarted++;
                Start start = starts.get(s);
                List<Finished> fromStart = explore(new Prefix(List.of(), Set.of(), false, Set.of()), start.node(), start.ingress(), tuple);
                finished.addAll(fromStart);
                for (int i = 0; i < fromStart.size(); i++) {
                    origin.add(s);
                }
            }
            List<Branch> branches = new ArrayList<>();
            Map<String, Integer> startOf = new HashMap<>();
            for (int i = 0; i < finished.size(); i++) {
                Branch b = branch("b" + (branches.size() + 1), finished.get(i));
                branches.add(b);
                startOf.put(b.branchId(), origin.get(i));
            }
            return result(ingress, branches, startOf, starts.size());
        }

        // ---- ingress (F§4.2) ---------------------------------------------------------------------------------------

        private Ingress ingress(List<Start> starts) {
            long source = host(query.source());
            if (query.ingress().isPresent()) {
                var hint = query.ingress().get();
                Node node = nodes.get(hint.nodeId());
                if (node == null || node.kind() == NodeKind.CLOUD) {
                    return new Ingress(GIVEN, INGRESS_HINT_NOT_FOUND, List.of());
                }
                Optional<Attachment> on;
                if (hint.interfaceName().isPresent()) {
                    List<Attachment> named = attachmentsOf(node.nodeId()).stream()
                            .filter(a -> a.interfaceName().equals(hint.interfaceName())).toList();
                    if (named.isEmpty()) {
                        return new Ingress(GIVEN, INGRESS_INTERFACE_NOT_FOUND, List.of());
                    }
                    on = named.stream().filter(a -> network(a).filter(p -> p.contains(source)).isPresent()).findFirst()
                            .or(() -> Optional.of(named.get(0)));
                } else {
                    on = longestContaining(node, source, Optional.empty());
                }
                starts.add(new Start(node, on));
                return new Ingress(GIVEN, "RESOLVED", List.of(candidate(node, on)));
            }
            List<Segment> containing = graph.segments().stream()
                    .filter(s -> s.network().filter(p -> p.contains(source)).isPresent())
                    .filter(s -> attachmentsOn(s.segmentId()).stream().anyMatch(a -> !cloud(a.nodeId()))).toList();
            if (!containing.isEmpty()) {
                int best = containing.stream().mapToInt(s -> s.network().get().length()).max().orElseThrow();
                List<Segment> longest = containing.stream().filter(s -> s.network().get().length() == best)
                        .sorted(Comparator.comparing(Segment::segmentId)).toList();
                List<Start> found = new ArrayList<>();
                for (Segment s : longest) {
                    Set<String> seen = new HashSet<>();
                    for (Attachment a : attachmentsOn(s.segmentId())) {
                        if (!cloud(a.nodeId()) && seen.add(a.nodeId())) {
                            found.add(new Start(nodes.get(a.nodeId()), Optional.of(a)));
                        }
                    }
                }
                // A switch that only stands by for a virtual address another switch holds here is not the gateway.
                List<Start> gateways = found.stream().filter(st -> !standby(st.ingress().orElseThrow().segmentId(),
                        st.node().nodeId())).toList();
                if (!gateways.isEmpty()) {
                    found = new ArrayList<>(gateways);
                }
                found.sort(Comparator.comparing((Start st) -> st.node().nodeId()));
                List<Start> aside = fabricsWithoutRoute(found);
                found.removeAll(aside);
                ingressPassiveLeftOut = leaveOutPassive(found, st -> st.node().nodeId());
                oneStartPerPair(found, st -> st.node().nodeId(), st -> st.ingress().map(Attachment::segmentId));
                List<SetAside> setAside = aside.stream().map(st -> setAside(st.node(), st.ingress())).toList();
                List<IngressCandidate> candidates = found.stream().map(st -> candidate(st.node(), st.ingress())).toList();
                // With a fabric set aside, only the segments of what remains can still be in doubt.
                boolean unjoined = aside.isEmpty() && !ingressPassiveLeftOut ? longest.size() > 1
                        : found.stream().map(st -> st.ingress().orElseThrow().segmentId()).distinct().count() > 1;
                if (unjoined) {
                    // Equally specific segments that were never joined (duplicate private prefix, design §4): which one
                    // the source sits on is not known. Nothing is joined and nothing is guessed -- every candidate is
                    // traced, and result() keeps the verdict only when every candidate gives the same decided one.
                    starts.addAll(found);
                    candidatesMustAgree = true;
                    return new Ingress(INFERRED, AMBIGUOUS_INGRESS, candidates, setAside);
                }
                starts.addAll(found);
                return new Ingress(INFERRED, aside.isEmpty() ? "RESOLVED" : RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE,
                        candidates, setAside);
            }
            // Behind a cloud: the units holding the most specific non-default route toward the source into a cloud.
            int best = 0;
            List<Start> found = new ArrayList<>();
            for (Node node : nodes.values()) {
                if (node.kind() == NodeKind.CLOUD) {
                    continue;
                }
                RouteLookup.Result lookup = RouteLookup.lookup(node, source);
                int length = lookup.prefix().map(Ipv4Prefix::length).orElse(0);
                if (length == 0 || length < best) {
                    continue;
                }
                Optional<Attachment> via = Optional.empty();
                boolean exits = false;
                for (InventoryRoute route : lookup.routes()) {
                    if (step(node, route, source, false) instanceof Exit exit) {
                        exits = true;
                        via = exit.via();
                        break;
                    }
                }
                if (!exits) {
                    continue;
                }
                if (length > best) {
                    best = length;
                    found.clear();
                }
                found.add(new Start(node, via));
            }
            found.sort(Comparator.comparing((Start st) -> st.node().nodeId()));
            ingressPassiveLeftOut = leaveOutPassive(found, st -> st.node().nodeId());
            oneStartPerPair(found, st -> st.node().nodeId(), st -> st.ingress().map(Attachment::segmentId));
            List<IngressCandidate> candidates = found.stream().map(st -> candidate(st.node(), st.ingress())).toList();
            if (found.isEmpty()) {
                return new Ingress(INFERRED, INGRESS_NOT_FOUND, List.of());
            }
            if (found.size() > 1) {
                return new Ingress(INFERRED, AMBIGUOUS_INGRESS, candidates);
            }
            starts.addAll(found);
            return new Ingress(INFERRED, "RESOLVED", candidates);
        }

        /** Candidates of both sites: the passive ones are removed; candidates of one site only stay as they are. */
        private <T> boolean leaveOutPassive(List<T> found, Function<T, String> nodeId) {
            if (found.stream().allMatch(c -> graph.passiveSite(nodeId.apply(c)))) {
                return false;
            }
            return found.removeIf(c -> graph.passiveSite(nodeId.apply(c)));
        }

        /** The two units of a load balancer pair on one network are one start: the hop there answers for both. */
        private <T> void oneStartPerPair(List<T> found, Function<T, String> nodeId,
                Function<T, Optional<String>> segmentId) {
            Set<String> starts = new HashSet<>();
            found.forEach(c -> starts.add(nodeId.apply(c) + "|" + segmentId.apply(c).orElse("")));
            found.removeIf(c -> graph.loadBalancerPair(nodeId.apply(c))
                    .filter(p -> p.otherNodeId().equals(nodeId.apply(c))
                            && starts.contains(p.leadNodeId() + "|" + segmentId.apply(c).orElse("")))
                    .isPresent());
        }

        private static IngressCandidate candidate(Node node, Optional<Attachment> on) {
            return new IngressCandidate(node.nodeId(), on.map(Attachment::attachmentId), on.map(Attachment::segmentId));
        }

        private static SetAside setAside(Node node, Optional<Attachment> on) {
            return new SetAside(node.nodeId(), on.map(Attachment::attachmentId), on.map(Attachment::segmentId),
                    node.routingTable(), routingUnit(node).orElseThrow());
        }

        private static boolean firewall(Node node) {
            return node.kind() == NodeKind.ROUTING_CONTEXT || node.kind() == NodeKind.CLUSTER_UNIT;
        }

        /**
         * The fabric starts to leave out: only beside a firewall, and only when the fabric's own first hop (contracts and
         * service graphs included) ends {@code NO_ROUTE} for the destination.
         */
        private List<Start> fabricsWithoutRoute(List<Start> found) {
            if (found.stream().noneMatch(st -> firewall(st.node()))) {
                return List.of();
            }
            Tuple tuple = new Tuple(query.source(), query.destination(), query.protocol(), query.destinationPort());
            return found.stream().filter(st -> provenNoRoute(st.node(), host(tuple.destination()))
                    && evaluate(st.node(), st.ingress(), tuple, 1, false, false, false).stream()
                            .allMatch(c -> c.step() instanceof Stop stop && NO_ROUTE.equals(stop.reason()))).toList();
        }

        /**
         * A fabric VRF whose routes hold nothing for the address, on a route table that can be trusted to say so: routes
         * collected, every routing class read and placed, not stale, no unparseable row. Anything less is UNKNOWN.
         */
        private boolean provenNoRoute(Node node, long address) {
            if (node.kind() != NodeKind.FABRIC_VRF || node.routes().isEmpty()
                    || node.flags().contains(NodeFlag.FABRIC_EVIDENCE_INCOMPLETE)
                    || routingUnit(node).orElseThrow().evidenceAt().plus(Freshness.STALE_AFTER).isBefore(computedAt)) {
                return false;
            }
            RouteLookup.Result lookup = RouteLookup.lookup(node, address);
            return lookup.routes().isEmpty() && lookup.taints().isEmpty();
        }

        // ---- forward walk ------------------------------------------------------------------------------------------

        private List<Finished> explore(Prefix prefix, Node node, Optional<Attachment> ingress, Tuple tuple) {
            if (++work > limits.workBudget()) {
                return List.of(new Finished(prefix.hops(), ANALYSIS_BUDGET, Optional.empty()));
            }
            if (prefix.hops().size() >= limits.maxHops()) {
                return List.of(new Finished(prefix.hops(), HOP_LIMIT, Optional.empty()));
            }
            boolean redirected = prefix.redirected().contains(node.nodeId());
            // A packet back from its service device is not the same visit as the one that was redirected.
            String visit = node.nodeId() + "|" + tuple.source() + "|" + tuple.destination() + "|" + tuple.destinationPort()
                    + (redirected ? "|r" : "");
            if (prefix.visited().contains(visit)) {
                return List.of(new Finished(prefix.hops(), ROUTING_LOOP, Optional.empty()));
            }
            boolean passivePath = graph.passiveSite(node.nodeId())
                    || prefix.hops().stream().anyMatch(h -> graph.passiveSite(h.nodeId()));
            List<Choice> choices = evaluate(node, ingress, tuple, prefix.hops().size() + 1, prefix.tainted(), redirected,
                    passivePath);
            if (choices.size() > limits.ecmpPerHop()) {
                truncated = true;
                choices = choices.subList(0, limits.ecmpPerHop());
            }
            List<Finished> out = new ArrayList<>();
            for (int i = 0; i < choices.size(); i++) {
                if (i > 0) {
                    if (branchesStarted >= limits.maxBranches()) {
                        truncated = true;
                        break;
                    }
                    branchesStarted++;
                }
                Choice choice = choices.get(i);
                Prefix next = prefix.with(choice.hop(), visit, choice.redirected());
                if (DENIED.equals(choice.hop().ownVerdict())) {
                    out.add(new Finished(next.hops(), BLOCKED, Optional.empty()));
                    continue;
                }
                switch (choice.step()) {
                    case Deliver d -> out.add(new Finished(next.hops(), DELIVERED, Optional.of(d.on())));
                    case Exit e -> out.add(new Finished(next.hops(), EXITS_KNOWN_TOPOLOGY, Optional.empty()));
                    case Forward f -> out.addAll(explore(next, f.next(), f.ingress(), choice.hop().packetOut()));
                    case Drop d -> out.add(new Finished(next.hops(), BLOCKED, Optional.empty()));
                    case Stop s -> out.add(new Finished(next.hops(), s.reason(), Optional.empty()));
                }
            }
            return out;
        }

        /** The hop evaluation of one unit, one choice per forwarding route (at least one choice). */
        private List<Choice> evaluate(Node node, Optional<Attachment> ingress, Tuple tuple, int index, boolean tainted,
                boolean redirected, boolean passivePath) {
            List<String> nodeReasons = new ArrayList<>(), caveats = new ArrayList<>(), notes = new ArrayList<>();
            if (node.flags().contains(NodeFlag.ACTIVE_MEMBER_UNPROVEN)) {
                nodeReasons.add(ACTIVE_MEMBER_UNPROVEN);
            }
            if (node.flags().contains(NodeFlag.CLUSTER_MEMBERS_DISAGREE)) {
                nodeReasons.add(RELATIONSHIP_INCONSISTENT);
            }
            if (node.flags().contains(NodeFlag.CLUSTER_UNCORROBORATED)) {
                caveats.add(CLUSTER_UNCORROBORATED);
            }
            if (node.flags().contains(NodeFlag.CONFIG_DERIVED_INTERFACES)) {
                caveats.add(CONFIG_DERIVED_INTERFACES);
            }
            if (node.flags().contains(NodeFlag.MANAGEMENT_DERIVED_PREFIX)) {
                caveats.add(MANAGEMENT_DERIVED_PREFIX);
            }
            if (node.flags().contains(NodeFlag.PBR_PRESENT)) {
                caveats.add(PBR_PRESENT);
            }
            if (node.flags().contains(NodeFlag.HA_ROUTE_DRIFT)) {
                notes.add(HA_ROUTE_DRIFT); // informational only (design §4 amendment 2026-11-04)
            }
            if (node.kind() == NodeKind.LOAD_BALANCER) {
                return loadBalancer(new Context(node, ingress, tuple, index, tainted, nodeReasons, caveats, notes,
                        Optional.empty(), null, passivePath));
            }
            if (node.kind().routingOnly()) {
                Context routing = new Context(node, ingress, tuple, index, tainted, nodeReasons, caveats, notes,
                        Optional.empty(), null, passivePath);
                return node.kind() == NodeKind.FABRIC_VRF ? fabric(routing, redirected) : routed(routing);
            }
            boolean checkPoint = TopologyInput.VENDOR_CHECK_POINT.equals(node.vendor());
            boolean paloAlto = TopologyInput.VENDOR_PALO_ALTO.equals(node.vendor());
            boolean asa = TopologyInput.VENDOR_CISCO_ASA.equals(node.vendor());
            boolean fortigate = TopologyInput.VENDOR_FORTINET.equals(node.vendor());
            HopPolicySource.HopPolicy policy = policy(node);
            Optional<HopPolicySource.Bound> bound = policy instanceof HopPolicySource.Bound b ? Optional.of(b) : Optional.empty();
            String unboundReason = policy instanceof HopPolicySource.Unbound u ? u.reason() : null;
            if (!checkPoint && !paloAlto && !asa && !fortigate) {
                unboundReason = UNSUPPORTED_NODE_VENDOR;
                bound = Optional.empty();
            }
            Optional<String> ingressZone = ingress.flatMap(Attachment::zone);
            bound.flatMap(HopPolicySource.Bound::tie).ifPresent(notes::add);
            if (bound.flatMap(HopPolicySource.Bound::installedOfSeveral).isPresent()) notes.add(PathReasons.POLICY_INSTALLED_ONE_OF_SEVERAL);
            if (bound.map(HopPolicySource.Bound::notDelivered).orElse(false)) caveats.add(PathReasons.POLICY_NOT_DELIVERED_BY_MANAGER);
            Context ctx = new Context(node, ingress, tuple, index, tainted, nodeReasons, caveats, notes, bound, unboundReason,
                    passivePath);

            if (bound.isPresent() && paloAlto) {
                return paloAlto(ctx, ingressZone.orElse(null));
            }
            if (bound.isPresent() && asa) {
                return asa(ctx, ingressZone.orElse(null));
            }
            if (bound.isPresent() && fortigate) {
                return fortiGate(ctx, ingressZone.orElse(null));
            }
            HopPolicyEvaluator.Hop hop = null;
            String failure = unboundReason;
            if (bound.isPresent()) {
                try {
                    hop = bound.get().prepared().checkPoint(tuple);
                } catch (RuntimeException e) {
                    failure = POLICY_EVALUATION_FAILED;
                }
            }
            Tuple out = translated(hop, tuple);
            RouteLookup.Result lookup = RouteLookup.lookup(node, host(out.destination()));
            List<String> taints = new ArrayList<>(lookup.taints());
            if (!out.destination().equals(tuple.destination())) {
                RouteLookup.Result original = RouteLookup.lookup(node, host(tuple.destination()));
                if (!forwarding(original).equals(forwarding(lookup))) {
                    taints.add(CP_ROUTE_AFTER_NAT_UNKNOWN);
                }
            }
            return choices(ctx, hop, failure, out, lookup.routes(), taints, null, lookup.ecmp());
        }

        /** Palo Alto (§5): one evaluation per distinct provisional (egress zone, egress interface). */
        private List<Choice> paloAlto(Context ctx, String ingressZone) {
            Node node = ctx.node();
            Tuple tuple = ctx.tuple();
            RouteLookup.Result first = RouteLookup.lookup(node, host(tuple.destination()));
            Map<List<String>, List<InventoryRoute>> groups = new LinkedHashMap<>();
            for (InventoryRoute route : first.routes()) {
                String zone = egressZone(node, route, host(tuple.destination())).orElse(null);
                groups.computeIfAbsent(java.util.Arrays.asList(zone, route.interfaceName().orElse(null)), k -> new ArrayList<>())
                        .add(route);
            }
            if (groups.isEmpty()) {
                groups.put(java.util.Arrays.asList(null, null), List.of());
            }
            Function<String, String> secondLookup = address -> uniqueZone(node, address);
            List<Choice> out = new ArrayList<>();
            for (var group : groups.entrySet()) {
                String zone = group.getKey().get(0), egressInterface = group.getKey().get(1);
                HopPolicyEvaluator.Hop hop = null;
                String failure = null;
                try {
                    hop = ctx.bound().orElseThrow().prepared().paloAlto(tuple, ingressZone, zone, egressInterface, secondLookup);
                } catch (RuntimeException e) {
                    failure = POLICY_EVALUATION_FAILED;
                }
                Tuple translated = translated(hop, tuple);
                List<InventoryRoute> forward = group.getValue();
                List<String> taints = new ArrayList<>(first.taints());
                boolean ecmp = first.ecmp();
                if (!translated.destination().equals(tuple.destination())) {
                    RouteLookup.Result second = RouteLookup.lookup(node, host(translated.destination()));
                    forward = second.routes();
                    taints.addAll(second.taints());
                    ecmp = second.ecmp();
                }
                out.addAll(choices(ctx, hop, failure, translated, forward, taints, zone, ecmp));
            }
            return out;
        }

        /**
         * Cisco ASA (ASA policy step 8): one evaluation per distinct egress (nameif zone, interface) of the route lookup on
         * the destination; the ingress and egress nameifs are the lookup's zones. The NAT evaluator only proves that no
         * NAT rule touches the tuple (else the hop is UNKNOWN), so the tuple is never translated here.
         */
        private List<Choice> asa(Context ctx, String ingressZone) {
            Node node = ctx.node();
            Tuple tuple = ctx.tuple();
            RouteLookup.Result first = RouteLookup.lookup(node, host(tuple.destination()));
            Map<List<String>, List<InventoryRoute>> groups = new LinkedHashMap<>();
            for (InventoryRoute route : first.routes()) {
                String zone = egressZone(node, route, host(tuple.destination())).orElse(null);
                groups.computeIfAbsent(java.util.Arrays.asList(zone, route.interfaceName().orElse(null)), k -> new ArrayList<>())
                        .add(route);
            }
            if (groups.isEmpty()) {
                groups.put(java.util.Arrays.asList(null, null), List.of());
            }
            List<Choice> out = new ArrayList<>();
            for (var group : groups.entrySet()) {
                String zone = group.getKey().get(0);
                HopPolicyEvaluator.Hop hop = null;
                String failure = null;
                try {
                    hop = ctx.bound().orElseThrow().prepared().asa(tuple, ingressZone, zone);
                } catch (RuntimeException e) {
                    failure = POLICY_EVALUATION_FAILED;
                }
                out.addAll(choices(ctx, hop, failure, tuple, group.getValue(), new ArrayList<>(first.taints()), zone,
                        first.ecmp()));
            }
            return out;
        }

        /**
         * FortiGate (FortiGate policy step 8): one evaluation per distinct egress FortiOS interface of the VDOM's route
         * lookup on the destination; the ingress and egress interface names are the lookup's {@code from}/{@code to}
         * placements. The NAT evaluator proves that no VIP, central SNAT or reachable policy SNAT rule touches the tuple
         * (else the hop is UNKNOWN), so the tuple is never translated here.
         */
        private List<Choice> fortiGate(Context ctx, String ingressZone) {
            Node node = ctx.node();
            Tuple tuple = ctx.tuple();
            RouteLookup.Result first = RouteLookup.lookup(node, host(tuple.destination()));
            Map<List<String>, List<InventoryRoute>> groups = new LinkedHashMap<>();
            for (InventoryRoute route : first.routes()) {
                String zone = egressZone(node, route, host(tuple.destination())).orElse(null);
                groups.computeIfAbsent(java.util.Arrays.asList(zone, route.interfaceName().orElse(null)), k -> new ArrayList<>())
                        .add(route);
            }
            if (groups.isEmpty()) {
                groups.put(java.util.Arrays.asList(null, null), List.of());
            }
            List<Choice> out = new ArrayList<>();
            for (var group : groups.entrySet()) {
                String zone = group.getKey().get(0);
                HopPolicyEvaluator.Hop hop = null;
                String failure = null;
                try {
                    hop = ctx.bound().orElseThrow().prepared().fortiGate(tuple, ingressZone, zone);
                } catch (RuntimeException e) {
                    failure = POLICY_EVALUATION_FAILED;
                }
                out.addAll(choices(ctx, hop, failure, tuple, group.getValue(), new ArrayList<>(first.taints()), zone,
                        first.ecmp()));
            }
            return out;
        }

        /**
         * A fabric VRF (ACI-nodes amendment 2026-12-24): what the contracts and service graphs redirect goes to the
         * firewall the redirect addresses name; everything else follows the VRF's routes, like a switch.
         */
        private List<Choice> fabric(Context ctx, boolean redirected) {
            FabricModel.VrfPolicy vrf = graph.fabricPolicy(ctx.node().nodeId()).orElse(null);
            if (vrf == null || redirected) {
                return routed(ctx); // back from its service device: the service graph carries the contract
            }
            if ("unenforced".equals(vrf.enforcement())) {
                ctx.caveats().add(FABRIC_VRF_UNENFORCED); // contracts are not applied, so nothing is redirected
                return asked(ctx, vrf, routed(ctx), FabricRedirect.Outcome.NONE);
            }
            FabricRedirect.Outcome outcome = FabricRedirect.evaluate(vrf, ctx.tuple());
            if (outcome.redirect() && !"enforced".equals(vrf.enforcement())) {
                outcome = FabricRedirect.Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
            }
            List<Choice> choices = outcome.unknown() != null ? stopped(ctx, outcome.unknown())
                    : outcome.redirect() ? redirect(ctx, outcome.bindings()) : routed(ctx);
            return asked(ctx, vrf, choices, outcome);
        }

        /**
         * The contract question of one entry into a fabric VRF, put on the hops the walk already chose. With the setting
         * off there is nothing to ask and the choices are returned as they are.
         */
        private List<Choice> asked(Context ctx, FabricModel.VrfPolicy vrf, List<Choice> choices,
                FabricRedirect.Outcome redirect) {
            if (vrf.policy().proof() == null) {
                return choices;
            }
            // A permit of a service graph contract holds only with the next hop its redirect rule gives (§5.12).
            String unresolved = redirect.unknown() != null ? redirect.unknown()
                    : !redirect.redirect() ? FABRIC_POLICY_NOT_MODELLED
                    : choices.get(0).step() instanceof Stop stop ? stop.reason() : null;
            Optional<Attachment> in = ctx.ingress();
            FabricContractStep.Answered answered = FabricContractStep.ask(vrf, ctx.tuple(),
                    in.flatMap(Attachment::interfaceName), RouteLookup.lookup(ctx.node(),
                            host(ctx.tuple().destination())).routes(), unresolved, computedAt);
            List<Choice> out = new ArrayList<>(choices.size());
            for (Choice choice : choices) {
                Hop hop = choice.hop();
                Hop with = hop.withFabricContracts(answered.answer(), answered.caveats(hop.caveats()));
                Detour detour = detours.remove(hop);
                if (detour != null) {
                    detours.put(with, detour);
                }
                out.add(new Choice(with, choice.step(), choice.redirected()));
            }
            return out;
        }

        private List<Choice> stopped(Context ctx, String reason) {
            return stopped(ctx, reason, false);
        }

        private List<Choice> stopped(Context ctx, String reason, boolean passiveLeftOut) {
            Step stop = new Stop(reason, Optional.empty(), passiveLeftOut);
            return List.of(new Choice(routingHop(ctx, Optional.empty(), stop, List.of(), false), stop));
        }

        /** Every redirect address must name the same firewall and, towards it, the same interface. */
        private List<Choice> redirect(Context ctx, List<FabricRedirect.Binding> bindings) {
            Set<String> targets = new TreeSet<>();
            Set<Attachment> consumerSide = new LinkedHashSet<>();
            Set<Attachment> providerSide = new LinkedHashSet<>();
            Set<String> taints = new TreeSet<>();
            boolean leftOut = false;
            for (FabricRedirect.Binding binding : bindings) {
                taints.addAll(binding.taints());
                for (boolean consumer : new boolean[] {true, false}) {
                    for (String address : consumer ? binding.consumer() : binding.provider()) {
                        List<Attachment> holders = firewallsHolding(address);
                        if (holders.isEmpty()) {
                            return stopped(ctx, FABRIC_REDIRECT_BINDING_MISSING, leftOut);
                        }
                        List<Attachment> beside = holders.stream().filter(a -> !graph.passiveSite(a.nodeId())).toList();
                        if (!ctx.passivePath() && !beside.isEmpty() && beside.size() < holders.size()) {
                            holders = beside;
                            leftOut = true;
                        }
                        holders.forEach(a -> targets.add(a.nodeId()));
                        (consumer ? consumerSide : providerSide).add(holders.get(0));
                    }
                }
            }
            if (targets.size() != 1 || consumerSide.size() != 1) {
                return stopped(ctx, FABRIC_REDIRECT_BINDING_AMBIGUOUS, leftOut);
            }
            Node target = nodes.get(targets.iterator().next());
            Attachment in = consumerSide.iterator().next();
            Optional<Attachment> egress = toward(ctx, in);
            Step step = new Forward(target, egress, Optional.of(in), leftOut);
            Hop hop = routingHop(ctx, Optional.empty(), step, List.copyOf(taints), false);
            Optional<Attachment> back = providerSide.size() == 1 ? Optional.of(providerSide.iterator().next())
                    : Optional.empty();
            detours.put(hop, new Detour(target,
                    back.flatMap(a -> toward(ctx, a)),
                    back));
            return List.of(new Choice(hop, step, true));
        }

        /** The fabric's own attachment toward a firewall's: on the same segment, or on the one only a passive unit split. */
        private Optional<Attachment> toward(Context ctx, Attachment device) {
            String fabric = ctx.node().nodeId();
            Optional<Attachment> same = attachmentOn(fabric, device.segmentId(), Optional.empty(), Optional.empty());
            if (same.isPresent() || ctx.passivePath()) {
                return same;
            }
            return graph.pathNeighbours(device.segmentId(), device.nodeId()).stream()
                    .filter(n -> n.nodeId().equals(fabric)).findFirst()
                    .flatMap(n -> attachmentOn(fabric, n.segmentId(), Optional.empty(), Optional.empty()));
        }

        private List<Attachment> firewallsHolding(String address) {
            return graph.attachments().stream().sorted(Comparator.comparing(Attachment::attachmentId))
                    .filter(a -> {
                        Node n = nodes.get(a.nodeId());
                        return n != null && (n.kind() == NodeKind.ROUTING_CONTEXT || n.kind() == NodeKind.CLUSTER_UNIT);
                    })
                    .filter(a -> a.address().flatMap(Ipv4Prefix::parseHost).map(Ipv4Prefix.HostAddress::hostText)
                            .filter(address::equals).isPresent())
                    .toList();
        }

        /**
         * A switch (switch-nodes amendment 2026-12-24) or a fabric VRF's routes: no policy is asked and the packet is
         * unchanged; the hop neither allows nor denies, and anything that stops the walk here makes it UNKNOWN.
         */
        private List<Choice> routed(Context ctx) {
            Node node = ctx.node();
            long destination = host(ctx.tuple().destination());
            RouteLookup.Result lookup = RouteLookup.lookup(node, destination);
            List<Choice> out = new ArrayList<>();
            if (lookup.routes().isEmpty()) {
                Step stop = new Stop(NO_ROUTE, Optional.empty());
                out.add(new Choice(routingHop(ctx, Optional.empty(), stop, lookup.taints(), false), stop));
                return out;
            }
            for (InventoryRoute route : lookup.routes()) {
                Step step = step(node, route, destination, ctx.passivePath());
                out.add(new Choice(routingHop(ctx, Optional.of(route), step, lookup.taints(), lookup.ecmp()), step));
            }
            return out;
        }

        private Hop routingHop(Context ctx, Optional<InventoryRoute> route, Step step, List<String> taints, boolean ecmp) {
            Node node = ctx.node();
            List<String> reasons = new ArrayList<>(taints);
            if (step instanceof Stop stop) {
                reasons.add(stop.reason());
            }
            List<String> notes = new ArrayList<>(ctx.notes());
            if (step instanceof Exit
                    && route.flatMap(r -> Ipv4Prefix.parse(r.destination().strip())).filter(p -> p.length() == 0).isPresent()) {
                notes.add(EXIT_VIA_DEFAULT_ROUTE);
            }
            List<String> caveats = new ArrayList<>(ctx.caveats());
            if (step.passiveLeftOut()) {
                caveats.add(PASSIVE_SITE_HOLDER_LEFT_OUT);
            }
            boolean fabric = node.kind() == NodeKind.FABRIC_VRF;
            Optional<PathResult.RoutingUnit> unit = routingUnit(node);
            boolean old = unit.filter(u -> u.evidenceAt().plus(Freshness.STALE_AFTER).isBefore(computedAt)).isPresent();
            if (fabric) {
                caveats.add(FABRIC_CONFIG_DERIVED_ROUTING);
                caveats.add(FABRIC_CONTRACTS_NOT_EVALUATED);
                caveats.add(FABRIC_ESG_MULTISITE_NOT_READ);
                if (old) {
                    caveats.add(FABRIC_EVIDENCE_STALE);
                }
                if (node.flags().contains(NodeFlag.FABRIC_EVIDENCE_INCOMPLETE)) {
                    caveats.add(FABRIC_EVIDENCE_INCOMPLETE);
                }
                if (step instanceof Forward && route.isEmpty()) {
                    caveats.add(FABRIC_REDIRECT_FROM_APIC_INTENT);
                }
            } else {
                caveats.add(SWITCH_ACL_NOT_READ);
                if (old) {
                    caveats.add(SWITCH_EVIDENCE_STALE);
                }
                if (node.flags().contains(NodeFlag.SWITCH_EVIDENCE_INCOMPLETE)) {
                    caveats.add(SWITCH_EVIDENCE_INCOMPLETE);
                }
                if (node.flags().contains(NodeFlag.SWITCH_HSRP_NOT_READ)) {
                    caveats.add(SWITCH_HSRP_NOT_READ);
                }
                if (node.flags().contains(NodeFlag.SWITCH_NAT_PRESENT)) {
                    caveats.add(SWITCH_NAT_PRESENT);
                }
            }
            String own = reasons.isEmpty() ? ROUTING_ONLY : UNKNOWN;
            if (reasons.isEmpty()) {
                reasons.add(ROUTING_ONLY);
            }
            String verdict = ctx.tainted() && !UNKNOWN.equals(own) ? CONDITIONAL : own;
            Set<String> flags = new TreeSet<>();
            node.flags().forEach(f -> flags.add(f.name()));
            Optional<RouteUsed> used = route.map(r -> new RouteUsed(r.routeId(), r.destination(), r.nextHop(),
                    r.interfaceName(), r.protocol(), r.nextHopKind(), ecmp));
            return new Hop(ctx.index(), node.nodeId(), node.kind().name(), node.vendor(), node.context(), node.routingTable(),
                    node.activeMemberDeviceId(), endpoint(ctx.ingress(), Optional.empty(), node),
                    endpoint(egressOf(step), route.flatMap(InventoryRoute::interfaceName), node), ctx.tuple(), ctx.tuple(),
                    used, Optional.empty(), Optional.empty(), Optional.empty(), false, Optional.empty(), own, verdict,
                    reasons.get(0), dedupe(reasons), dedupe(caveats), dedupe(notes), flags, Optional.empty(), unit);
        }

        /**
         * A load balancer (load balancer path hop contract section 2): {@link LoadBalancerForwarding} says whether the
         * packet is passed on, unchanged, or why that is unknown; it is never allowed or denied, and an unknown hop walks
         * on by the routes. Where a pair is answered together both units are calculated; where they would route
         * differently the walk ends, as neither route is the answer.
         */
        private List<Choice> loadBalancer(Context ctx) {
            Node node = ctx.node();
            long destination = host(ctx.tuple().destination());
            RouteLookup.Result lookup = RouteLookup.lookup(node, destination);
            Optional<Node> partner = answeringPartner(ctx);
            boolean routesDiffer = partner.filter(p -> !sameRoutes(lookup, RouteLookup.lookup(p, destination))).isPresent();
            List<Choice> out = new ArrayList<>();
            if (routesDiffer || lookup.routes().isEmpty()) {
                out.add(loadBalancerChoice(ctx, partner, routesDiffer, lookup, Optional.empty()));
                return out;
            }
            for (InventoryRoute route : lookup.routes()) {
                Choice choice = loadBalancerChoice(ctx, partner, false, lookup, Optional.of(route));
                out.add(choice);
                if (choice.hop().route().isEmpty()) {
                    break; // the walk ends at this unit whatever the routes say
                }
            }
            return out;
        }

        private Choice loadBalancerChoice(Context ctx, Optional<Node> partner, boolean routesDiffer,
                RouteLookup.Result lookup, Optional<InventoryRoute> route) {
            Node node = ctx.node();
            long destination = host(ctx.tuple().destination());
            Step step = route.<Step>map(r -> step(node, r, destination, ctx.passivePath()))
                    .orElseGet(() -> new Stop(routesDiffer ? PathReasons.LB_PAIR_DIFFERS : NO_ROUTE, Optional.empty()));
            LoadBalancerForwarding.Next next = step instanceof Deliver ? LoadBalancerForwarding.Next.OWN_NETWORK
                    : step instanceof Forward || step instanceof Exit ? LoadBalancerForwarding.Next.ANOTHER_DEVICE
                    : LoadBalancerForwarding.Next.NOWHERE;
            LoadBalancerForwarding.Outcome outcome = forwardingAt(node, ctx, next);
            Optional<LoadBalancerForwarding.Outcome> theirs = partner.map(p -> forwardingAt(p, ctx, next));
            boolean virtual = outcome.virtualAddress() || theirs.map(LoadBalancerForwarding.Outcome::virtualAddress)
                    .orElse(false);
            boolean differ = routesDiffer || theirs.filter(t -> !t.equals(outcome)).isPresent();
            if (virtual) {
                step = new Stop(PathReasons.LB_VIRTUAL_SERVER_NOT_EVALUATED, Optional.empty());
                route = Optional.empty();
            }

            PathResult.RoutingUnit own = routingUnit(node).orElseThrow();
            Optional<PathResult.RoutingUnit> other = partner.flatMap(Run::routingUnit);
            List<String> reasons = new ArrayList<>();
            if (stale(own) || other.filter(this::stale).isPresent()) {
                reasons.add(PathReasons.TOPOLOGY_SOURCE_STALE);
            }
            reasons.addAll(differ ? List.of(PathReasons.LB_PAIR_DIFFERS) : outcome.reasons());
            if (step instanceof Stop stop) {
                reasons.add(stop.reason());
            }
            reasons.addAll(lookup.taints());

            List<String> caveats = new ArrayList<>(ctx.caveats());
            if (step.passiveLeftOut()) {
                caveats.add(PASSIVE_SITE_HOLDER_LEFT_OUT);
            }
            caveats.add(PathReasons.LB_PAIR_SYNC_NOT_READ);
            if (Stream.concat(Stream.of(node), partner.stream())
                    .anyMatch(n -> n.flags().contains(NodeFlag.LB_CONFIG_DERIVED_ROUTES))) {
                caveats.add(PathReasons.CONFIG_DERIVED);
            }
            // What was passed on by one unit only is not passed on: only the standing caveat of the vendor stays.
            caveats.addAll(!differ ? outcome.caveats()
                    : outcome.caveats().stream().filter(PathReasons.LB_FILTERS_NOT_READ::equals).toList());

            List<String> notes = new ArrayList<>(ctx.notes());
            if (step instanceof Exit
                    && route.flatMap(r -> Ipv4Prefix.parse(r.destination().strip())).filter(p -> p.length() == 0).isPresent()) {
                notes.add(EXIT_VIA_DEFAULT_ROUTE);
            }
            String verdictOfHop = reasons.isEmpty() ? ROUTING_ONLY : UNKNOWN;
            if (reasons.isEmpty()) {
                reasons.add(ROUTING_ONLY);
            }
            String verdict = ctx.tainted() && !UNKNOWN.equals(verdictOfHop) ? CONDITIONAL : verdictOfHop;
            Set<String> flags = new TreeSet<>();
            node.flags().forEach(f -> flags.add(f.name()));
            Optional<RouteUsed> used = route.map(r -> new RouteUsed(r.routeId(), r.destination(), r.nextHop(),
                    r.interfaceName(), r.protocol(), r.nextHopKind(), lookup.ecmp()));
            Optional<PathResult.RoutingUnit> named = Optional.of(
                    new PathResult.RoutingUnit(own.deviceId(), own.name(), own.evidenceAt(), other));
            Hop hop = new Hop(ctx.index(), node.nodeId(), node.kind().name(), node.vendor(), node.context(),
                    node.routingTable(), node.activeMemberDeviceId(), endpoint(ctx.ingress(), Optional.empty(), node),
                    endpoint(egressOf(step), route.flatMap(InventoryRoute::interfaceName), node), ctx.tuple(),
                    ctx.tuple(), used, Optional.empty(), Optional.empty(), Optional.empty(), false, Optional.empty(),
                    verdictOfHop, verdict, reasons.get(0), dedupe(reasons), dedupe(caveats), dedupe(notes), flags,
                    Optional.empty(), named);
            return new Choice(hop, step);
        }

        /** What one unit's rules say; the partner of a pair is asked with its own rows and its own arrival VLAN. */
        private LoadBalancerForwarding.Outcome forwardingAt(Node node, Context ctx, LoadBalancerForwarding.Next next) {
            var rows = graph.loadBalancerRows(node.nodeId()).orElseThrow();
            Optional<String> arrivedAt = ctx.ingress().flatMap(Attachment::address);
            return LoadBalancerForwarding.evaluate(rows, ctx.tuple(),
                    LoadBalancerForwarding.arrivalVlan(rows, arrivedAt), next);
        }

        private static boolean sameRoutes(RouteLookup.Result mine, RouteLookup.Result theirs) {
            return forwarding(mine).equals(forwarding(theirs)) && mine.taints().equals(theirs.taints());
        }

        /**
         * The partner that answers with this unit: the packet came to an address both hold, or it starts on a network
         * both are on. A unit reached at an address of its own answers alone, and so does one whose partner stands at
         * the other site.
         */
        private Optional<Node> answeringPartner(Context ctx) {
            Node node = ctx.node();
            var pair = graph.loadBalancerPair(node.nodeId());
            if (pair.isEmpty() || ctx.ingress().isEmpty()) {
                return Optional.empty();
            }
            Attachment in = ctx.ingress().get();
            String other = pair.get().leadNodeId().equals(node.nodeId()) ? pair.get().otherNodeId()
                    : pair.get().leadNodeId();
            boolean atShared = in.address().flatMap(Ipv4Prefix::parseHost)
                    .filter(h -> pair.get().sharedAddresses().contains(h.hostText())).isPresent();
            boolean starting = ctx.index() == 1 && attachmentsOn(in.segmentId()).stream()
                    .anyMatch(a -> a.nodeId().equals(other));
            return (atShared || starting) && graph.passiveSite(other) == graph.passiveSite(node.nodeId())
                    ? Optional.ofNullable(nodes.get(other)) : Optional.empty();
        }

        private boolean stale(PathResult.RoutingUnit unit) {
            return unit.evidenceAt().plus(Freshness.STALE_AFTER).isBefore(computedAt);
        }

        /** Switches, fabrics and load balancers; the member's collection time is the read time of the oldest class used. */
        private static Optional<PathResult.RoutingUnit> routingUnit(Node node) {
            if (!node.kind().routingOnly()) {
                return Optional.empty();
            }
            TopologyGraph.Member member = node.members().get(0);
            return Optional.of(new PathResult.RoutingUnit(member.deviceId(), member.hostname(),
                    member.collectedAt().orElseThrow()));
        }

        private boolean standby(String segmentId, String nodeId) {
            return graph.standbyGateways().contains(new TopologyGraph.SegmentNode(segmentId, nodeId));
        }

        private boolean routingOnly(String nodeId) {
            Node n = nodes.get(nodeId);
            return n != null && n.kind().routingOnly();
        }

        private record Context(Node node, Optional<Attachment> ingress, Tuple tuple, int index, boolean tainted,
                List<String> nodeReasons, List<String> caveats, List<String> notes,
                Optional<HopPolicySource.Bound> bound, String unboundReason, boolean passivePath) {
        }

        private List<Choice> choices(Context ctx, HopPolicyEvaluator.Hop hop, String failure, Tuple out,
                List<InventoryRoute> routes, List<String> taints, String provisionalZone, boolean ecmp) {
            Node node = ctx.node();
            List<Choice> choices = new ArrayList<>();
            if (routes.isEmpty()) {
                Step stop = new Stop(NO_ROUTE, Optional.empty());
                choices.add(new Choice(hop(ctx, hop, failure, out, Optional.empty(), stop, taints, false), stop));
                return choices;
            }
            for (InventoryRoute route : routes) {
                Step step = step(node, route, host(out.destination()), ctx.passivePath());
                choices.add(new Choice(hop(ctx, hop, failure, out, Optional.of(route), step, taints, ecmp), step));
            }
            return choices;
        }

        private Hop hop(Context ctx, HopPolicyEvaluator.Hop hop, String failure, Tuple out, Optional<InventoryRoute> route,
                Step step, List<String> taints, boolean ecmp) {
            Node node = ctx.node();
            boolean checkPoint = TopologyInput.VENDOR_CHECK_POINT.equals(node.vendor());
            boolean stale = ctx.bound().map(HopPolicySource.Bound::stale).orElse(false);
            List<String> reasons = new ArrayList<>();
            List<String> caveats = new ArrayList<>(ctx.caveats());
            if (step.passiveLeftOut()) {
                caveats.add(PASSIVE_SITE_HOLDER_LEFT_OUT);
            }
            List<String> notes = new ArrayList<>(ctx.notes());
            String policyVerdict = UNKNOWN;
            String policyReason = failure != null ? failure : POLICY_BINDING_UNPROVEN;
            if (hop != null) {
                policyVerdict = hop.verdict();
                policyReason = hop.reason();
                caveats.addAll(hop.caveats());
                notes.addAll(hop.notes());
                if (hop.nat() != null && HopNatEvaluator.UNKNOWN.equals(hop.nat().status())) {
                    notes.add(NAT_UNKNOWN_TUPLE_UNCHANGED);
                }
            }
            if (stale) {
                reasons.add(STALE_OR_OUT_OF_SYNC_POLICY);
            }
            if (step instanceof Exit exit) {
                // Why the branch leaves the known topology (informational: the exit itself stays UNKNOWN / edge).
                if (route.flatMap(r -> Ipv4Prefix.parse(r.destination().strip())).filter(p -> p.length() == 0).isPresent()) {
                    notes.add(EXIT_VIA_DEFAULT_ROUTE);
                }
                if (exit.via().map(a -> segments.get(a.segmentId())).filter(s -> s.kind() == SegmentKind.VSX_WARP).isPresent()) {
                    notes.add(EXIT_VIA_VSX_WARP);
                }
            }
            reasons.addAll(ctx.nodeReasons());
            // UNKNOWN causes in order: stale policy, unit facts, policy, routing.
            String own;
            String reason;
            if (step instanceof Drop && taints.isEmpty() && ctx.nodeReasons().isEmpty()) {
                // A proven discard route drops the packet whatever the policy says.
                own = DENIED;
                reason = DENIED.equals(policyVerdict) && !stale ? policyReason : ROUTE_DISCARD;
                if (!reason.equals(ROUTE_DISCARD)) {
                    notes.add(ROUTE_DISCARD);
                }
                reasons = new ArrayList<>(List.of(reason));
            } else if (DENIED.equals(policyVerdict) && !stale && ctx.nodeReasons().isEmpty()
                    && (checkPoint || taints.isEmpty())) {
                // A Check Point access decision does not depend on routing, so a route taint does not undo a deny; a
                // Palo Alto one does (the egress zone came from the route).
                own = DENIED;
                reason = policyReason;
                notes.addAll(taints);
                reasons = new ArrayList<>(List.of(reason));
            } else {
                if (UNKNOWN.equals(policyVerdict)) {
                    reasons.add(policyReason);
                }
                reasons.addAll(taints);
                if (reasons.isEmpty()) {
                    own = ALLOWED;
                    reason = policyReason;
                    reasons.add(reason);
                } else {
                    own = UNKNOWN;
                    reason = reasons.get(0);
                }
            }
            String verdict = ctx.tainted() && !UNKNOWN.equals(own) ? CONDITIONAL : own;
            Set<String> flags = new TreeSet<>();
            node.flags().forEach(f -> flags.add(f.name()));
            Endpoint ingressEnd = endpoint(ctx.ingress(), Optional.empty(), node);
            Endpoint egressEnd = endpoint(egressOf(step), route.flatMap(InventoryRoute::interfaceName), node);
            Optional<RouteUsed> used = route.map(r -> new RouteUsed(r.routeId(), r.destination(), r.nextHop(), r.interfaceName(),
                    r.protocol(), r.nextHopKind(), ecmp));
            Optional<NatApplied> nat = Optional.ofNullable(hop).map(HopPolicyEvaluator.Hop::nat)
                    .map(n -> new NatApplied(n.status(), n.reason(), HopNatEvaluator.TRANSLATED.equals(n.status()), n.rules(),
                            n.undecidableRules()));
            Optional<Security> pre = Optional.ofNullable(hop).map(HopPolicyEvaluator.Hop::preNatAccess).map(Run::security);
            Optional<Security> post = Optional.ofNullable(hop).map(HopPolicyEvaluator.Hop::postNatAccess).map(Run::security);
            return new Hop(ctx.index(), node.nodeId(), node.kind().name(), node.vendor(), node.context(), node.routingTable(),
                    node.activeMemberDeviceId(), ingressEnd, egressEnd, ctx.tuple(), out, used, nat, pre, post, stale,
                    ctx.bound().flatMap(HopPolicySource.Bound::collectedAt), own, verdict, reason, dedupe(reasons),
                    dedupe(caveats), dedupe(notes), flags, Optional.ofNullable(hop).map(HopPolicyEvaluator.Hop::skippedExpired),
                    Optional.empty(), Optional.empty(), ctx.bound().flatMap(HopPolicySource.Bound::installedOfSeveral)
                            .flatMap(HopPolicySource.InstalledOfSeveral::listCollectedAt));
        }

        private static Security security(HopPolicyEvaluator.Verdict v) {
            return new Security(v.verdict(), v.reason(), Optional.ofNullable(v.decidingRule()), v.undecidableRules());
        }

        private static Tuple translated(HopPolicyEvaluator.Hop hop, Tuple tuple) {
            if (hop == null || hop.nat() == null || hop.nat().translated() == null) {
                return tuple;
            }
            return hop.nat().translated();
        }

        private HopPolicySource.HopPolicy policy(Node node) {
            return policyCache.computeIfAbsent(node.nodeId(), id -> {
                try {
                    HopPolicySource.HopPolicy p = policies.policyFor(node);
                    return p == null ? new HopPolicySource.Unbound(POLICY_BINDING_UNPROVEN) : p;
                } catch (RuntimeException e) {
                    return new HopPolicySource.Unbound(POLICY_SOURCE_FAILED);
                }
            });
        }

        // ---- routing helpers -----------------------------------------------------------------------------------------

        /** What forwarding on {@code route} does with a packet to {@code destination} at {@code node}. Pure. */
        private Step step(Node node, InventoryRoute route, long destination, boolean passivePath) {
            Optional<String> kind = route.nextHopKind();
            if (node.kind() == NodeKind.FABRIC_VRF) {
                // What the fabric knows of and cannot forward: each ends the walk, never at a default route by guess.
                switch (route.protocol()) {
                    case TopologyBuilder.FABRIC_ROUTE_LEARNED_NOT_READ:
                        return new Stop(FABRIC_DYNAMIC_ROUTE_NOT_READ, Optional.empty());
                    case TopologyBuilder.FABRIC_ROUTE_NOT_READ:
                        return new Stop(FABRIC_ROUTES_NOT_READ, Optional.empty());
                    case TopologyBuilder.FABRIC_ROUTE_OTHER_VRF:
                        return new Stop(NEXT_HOP_OTHER_VRF, Optional.empty());
                    default:
                }
            }
            if (node.kind().routingOnly()) {
                // A switch never denies; a next hop in another VRF and a path of unread shape are never followed.
                if (kind.filter(InventoryRoute.NEXT_HOP_DISCARD::equals).isPresent()) {
                    return new Stop(ROUTE_DISCARD, Optional.empty());
                }
                if (kind.filter(InventoryRoute.NEXT_HOP_NEXT_VR::equals).isPresent()) {
                    return new Stop(NEXT_HOP_OTHER_VRF, Optional.empty());
                }
                if (kind.isEmpty() && !InventoryRoute.PROTOCOL_CONNECTED.equals(route.protocol())) {
                    return new Stop(NEXT_HOP_KIND_UNKNOWN, Optional.empty());
                }
            }
            if (kind.filter(InventoryRoute.NEXT_HOP_DISCARD::equals).isPresent()) {
                return new Drop();
            }
            if (kind.filter(InventoryRoute.NEXT_HOP_NEXT_VR::equals).isPresent()) {
                return nextVirtualRouter(node, route);
            }
            Optional<String> nextHop = route.nextHop().map(String::strip).filter(s -> !s.isEmpty());
            boolean connected = kind.filter(InventoryRoute.NEXT_HOP_CONNECTED::equals).isPresent()
                    || kind.isEmpty() && (InventoryRoute.PROTOCOL_CONNECTED.equals(route.protocol()) || nextHop.isEmpty());
            if (connected) {
                Optional<Attachment> on = longestContaining(node, destination, route.interfaceName());
                return on.<Step>map(Deliver::new).orElseGet(() -> new Stop(CONNECTED_SEGMENT_UNKNOWN, Optional.empty()));
            }
            if (kind.isPresent() && !InventoryRoute.NEXT_HOP_IP.equals(kind.get()) || nextHop.isEmpty()) {
                return new Stop(NEXT_HOP_KIND_UNKNOWN, Optional.empty());
            }
            Optional<Ipv4Prefix.HostAddress> address = Ipv4Prefix.parseHost(nextHop.get())
                    .filter(h -> h.length().isEmpty() || h.length().get() == 32).filter(h -> h.host() != 0);
            if (address.isEmpty()) {
                return new Stop(NEXT_HOP_KIND_UNKNOWN, Optional.empty());
            }
            String hopText = address.get().hostText();
            // A walk that is on the passive site keeps every holder; otherwise the passive ones give way (PO 2026-12-28).
            TopologyGraph.PathNextHop resolved = passivePath
                    ? new TopologyGraph.PathNextHop(graph.answeredTogether(
                            graph.resolveNextHop(node.nodeId(), route.interfaceName(), hopText), hopText), false,
                            Optional.empty())
                    : graph.resolvePathNextHop(node.nodeId(), route.interfaceName(), hopText);
            boolean leftOut = resolved.passiveLeftOut();
            return switch (resolved.hop()) {
                case TopologyGraph.NextHop.ToNode to -> {
                    Node next = nodes.get(to.nodeId());
                    Optional<Attachment> egress = attachmentOn(node.nodeId(), resolved.from().orElse(to.segmentId()),
                            route.interfaceName(), Optional.empty());
                    if (next == null || next.kind() == NodeKind.CLOUD) {
                        yield new Exit(egress);
                    }
                    yield new Forward(next, egress, attachmentOn(next.nodeId(), to.segmentId(), Optional.empty(), Optional.of(hopText)),
                            leftOut);
                }
                case TopologyGraph.NextHop.ToCloud to ->
                    new Exit(attachmentOn(node.nodeId(), to.segmentId(), route.interfaceName(), Optional.empty()));
                case TopologyGraph.NextHop.Unheld unheld ->
                    new Exit(attachmentOn(node.nodeId(), unheld.segmentId(), route.interfaceName(), Optional.empty()));
                case TopologyGraph.NextHop.Ambiguous amb ->
                    new Stop(NEXT_HOP_AMBIGUOUS, attachmentOn(node.nodeId(), amb.segmentId(), route.interfaceName(), Optional.empty()),
                            leftOut);
                case TopologyGraph.NextHop.Unreachable u -> new Stop(NEXT_HOP_UNREACHABLE, Optional.empty());
            };
        }

        /** A Palo Alto next-vr route: the same unit and context, the virtual router the route names (exact equality). */
        private Step nextVirtualRouter(Node node, InventoryRoute route) {
            Optional<String> table = route.nextHop().map(String::strip).filter(s -> !s.isEmpty());
            if (table.isEmpty()) {
                return new Stop(NEXT_VR_UNRESOLVED, Optional.empty());
            }
            List<Node> found = nodes.values().stream().filter(n -> n.kind() != NodeKind.CLOUD
                    && stateKey(n).equals(stateKey(node)) && n.routingTable().equals(table)
                    && !n.nodeId().equals(node.nodeId())).toList();
            return found.size() == 1 ? new Forward(found.get(0), Optional.empty(), Optional.empty())
                    : new Stop(NEXT_VR_UNRESOLVED, Optional.empty());
        }

        private static Set<String> forwarding(RouteLookup.Result result) {
            Set<String> keys = new TreeSet<>();
            for (InventoryRoute r : result.routes()) {
                keys.add(r.nextHop().map(String::strip).orElse("") + "|" + r.interfaceName().orElse("") + "|"
                        + r.nextHopKind().orElse(""));
            }
            return keys;
        }

        private Optional<String> egressZone(Node node, InventoryRoute route, long destination) {
            Optional<Attachment> via = egressOf(step(node, route, destination, false));
            Optional<String> zone = via.flatMap(Attachment::zone);
            return zone.isPresent() ? zone : route.interfaceName().flatMap(i -> zoneOf(node, i));
        }

        /** The A2 second-lookup callback: the single post-NAT egress zone, else {@code null} (UNKNOWN). */
        private String uniqueZone(Node node, String address) {
            Optional<Ipv4Prefix.HostAddress> parsed = Ipv4Prefix.parseHost(address);
            if (parsed.isEmpty()) {
                return null;
            }
            RouteLookup.Result lookup = RouteLookup.lookup(node, parsed.get().host());
            Set<String> zones = new TreeSet<>();
            for (InventoryRoute route : lookup.routes()) {
                Optional<String> zone = egressZone(node, route, parsed.get().host());
                if (zone.isEmpty()) {
                    return null;
                }
                zones.add(zone.get());
            }
            return zones.size() == 1 ? zones.iterator().next() : null;
        }

        private Optional<String> zoneOf(Node node, String interfaceName) {
            Set<String> zones = new TreeSet<>();
            attachmentsOf(node.nodeId()).stream().filter(a -> a.interfaceName().filter(interfaceName::equals).isPresent())
                    .forEach(a -> a.zone().filter(z -> !z.isBlank()).ifPresent(zones::add));
            return zones.size() == 1 ? Optional.of(zones.iterator().next()) : Optional.empty();
        }

        private static Optional<Attachment> egressOf(Step step) {
            return switch (step) {
                case Deliver d -> Optional.of(d.on());
                case Exit e -> e.via();
                case Forward f -> f.egress();
                case Stop s -> s.egress();
                case Drop d -> Optional.empty();
            };
        }

        private Endpoint endpoint(Optional<Attachment> attachment, Optional<String> fallbackInterface, Node node) {
            if (attachment.isPresent()) {
                Attachment a = attachment.get();
                return new Endpoint(Optional.of(a.attachmentId()), Optional.of(a.segmentId()), a.interfaceName(), a.zone());
            }
            if (fallbackInterface.isPresent()) {
                return new Endpoint(Optional.empty(), Optional.empty(), fallbackInterface, zoneOf(node, fallbackInterface.get()));
            }
            return Endpoint.NONE;
        }

        /** The node's attachment on the segment; preferring the named interface, then the exact address. */
        private Optional<Attachment> attachmentOn(String nodeId, String segmentId, Optional<String> interfaceName,
                Optional<String> address) {
            List<Attachment> on = attachmentsOn(segmentId).stream().filter(a -> a.nodeId().equals(nodeId)).toList();
            if (on.isEmpty()) {
                return Optional.empty();
            }
            if (interfaceName.isPresent()) {
                Optional<Attachment> named = on.stream().filter(a -> a.interfaceName().equals(interfaceName)).findFirst();
                if (named.isPresent()) {
                    return named;
                }
                Node node = nodes.get(nodeId);
                if (node != null && TopologyInput.VENDOR_CISCO_ASA.equals(node.vendor())) {
                    return Optional.empty();
                }
            }
            if (address.isPresent()) {
                Optional<Attachment> exact = on.stream().filter(a -> a.address().flatMap(Ipv4Prefix::parseHost)
                        .map(Ipv4Prefix.HostAddress::hostText).equals(address)).findFirst();
                if (exact.isPresent()) {
                    return exact;
                }
            }
            return Optional.of(on.get(0));
        }

        /** The node's attachment whose segment is the longest prefix containing the address (on that interface, if named). */
        private Optional<Attachment> longestContaining(Node node, long address, Optional<String> interfaceName) {
            return attachmentsOf(node.nodeId()).stream()
                    .filter(a -> interfaceName.isEmpty() || a.interfaceName().equals(interfaceName))
                    .filter(a -> network(a).filter(p -> p.contains(address)).isPresent())
                    .max(Comparator.comparingInt((Attachment a) -> network(a).get().length())
                            .thenComparing(Attachment::attachmentId, Comparator.reverseOrder()));
        }

        private Optional<Ipv4Prefix> network(Attachment a) {
            Segment s = segments.get(a.segmentId());
            return s == null ? Optional.empty() : s.network();
        }

        private List<Attachment> attachmentsOf(String nodeId) {
            return byNode.getOrDefault(nodeId, List.of());
        }

        private List<Attachment> attachmentsOn(String segmentId) {
            return bySegment.getOrDefault(segmentId, List.of());
        }

        /** True when a segment an enrolled (non-cloud) unit is attached to contains the address. */
        private boolean onKnownSegment(long address) {
            return graph.segments().stream().filter(s -> s.network().filter(p -> p.contains(address)).isPresent())
                    .anyMatch(s -> attachmentsOn(s.segmentId()).stream().anyMatch(a -> !cloud(a.nodeId())));
        }

        /** True when an enrolled (non-cloud) unit holds exactly this address on one of its attachments. */
        private boolean unitAddress(String address) {
            Optional<String> wanted = Ipv4Prefix.parseHost(address).map(Ipv4Prefix.HostAddress::hostText);
            return wanted.isPresent() && graph.attachments().stream().filter(a -> !cloud(a.nodeId()))
                    .anyMatch(a -> a.address().flatMap(Ipv4Prefix::parseHost).map(Ipv4Prefix.HostAddress::hostText).equals(wanted));
        }

        private boolean cloud(String nodeId) {
            Node n = nodes.get(nodeId);
            return n == null || n.kind() == NodeKind.CLOUD;
        }

        /** The stateful unit a node belongs to: cluster or device, and context (opaque, internal only). */
        private static String stateKey(Node node) {
            String unit = node.clusterMemberRef().map(r -> "c:" + r).orElseGet(() -> "d:" + node.members().stream()
                    .map(TopologyGraph.Member::deviceId).sorted().findFirst().orElse(node.nodeId()));
            return unit + "|" + node.context();
        }

        // ---- branch verdict and return path ------------------------------------------------------------------------

        private Branch branch(String id, Finished f) {
            List<Hop> hops = f.hops();
            boolean anyUnknown = hops.stream().anyMatch(h -> UNKNOWN.equals(h.ownVerdict()));
            boolean routingOnly = !hops.isEmpty() && hops.stream().allMatch(h -> h.routingUnit().isPresent());
            List<String> caveats = new ArrayList<>(), warnings = new ArrayList<>();
            hops.forEach(h -> caveats.addAll(h.caveats()));
            String verdict;
            String reason;
            Optional<Integer> blocking = Optional.empty();
            ReturnPath returnPath;
            switch (f.termination()) {
                case BLOCKED -> {
                    blocking = Optional.of(hops.get(hops.size() - 1).index());
                    boolean unknownBefore = hops.subList(0, hops.size() - 1).stream().anyMatch(h -> UNKNOWN.equals(h.ownVerdict()));
                    verdict = unknownBefore ? UNKNOWN : DENIED;
                    reason = unknownBefore ? DENIED_AFTER_UNKNOWN_HOP : DENIED_AT_HOP;
                    returnPath = ReturnPath.notComputed(BLOCKED);
                }
                case DELIVERED -> {
                    verdict = anyUnknown || routingOnly ? UNKNOWN : ALLOWED;
                    reason = anyUnknown ? UNKNOWN_HOP : routingOnly ? NO_FIREWALL_ON_PATH : ALL_HOPS_ALLOWED;
                    replyPassiveLeftOut = false;
                    returnPath = returnPath(f);
                    if (replyPassiveLeftOut) {
                        caveats.add(PASSIVE_SITE_HOLDER_LEFT_OUT);
                    }
                    if (!returnPath.setAside().isEmpty()) {
                        caveats.add(RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE);
                    }
                    if (ASYMMETRIC.equals(returnPath.status())) {
                        warnings.add(OUT_OF_STATE_DROP_LIKELY);
                        if (ALLOWED.equals(verdict)) {
                            verdict = UNKNOWN;
                            reason = ASYMMETRIC_RETURN;
                        }
                    } else if (!SYMMETRIC.equals(returnPath.status())) {
                        caveats.add(RETURN_PATH_UNPROVEN);
                    }
                }
                case EXITS_KNOWN_TOPOLOGY -> {
                    if (query.edgeMode()) {
                        verdict = anyUnknown || routingOnly ? UNKNOWN : ALLOWED_TO_EDGE;
                        reason = anyUnknown ? UNKNOWN_HOP : routingOnly ? NO_FIREWALL_ON_PATH : EXITS_KNOWN_TOPOLOGY;
                    } else {
                        verdict = UNKNOWN;
                        reason = EXITS_KNOWN_TOPOLOGY;
                    }
                    returnPath = ReturnPath.notComputed(RETURN_NOT_COMPUTED_AT_EDGE);
                    if (onKnownSegment(host(hops.get(hops.size() - 1).packetOut().destination()))) {
                        warnings.add(DESTINATION_IN_KNOWN_TOPOLOGY);
                    }
                }
                default -> {
                    verdict = UNKNOWN;
                    reason = f.termination();
                    if (NO_ROUTE.equals(reason) && !hops.isEmpty()) {
                        // Say why the table had nothing: withheld on an unproven active member, or nothing collected.
                        Node last = nodes.get(hops.get(hops.size() - 1).nodeId());
                        if (last.flags().contains(NodeFlag.ACTIVE_MEMBER_UNPROVEN)) {
                            reason = ACTIVE_MEMBER_UNPROVEN;
                        } else if (last.routes().isEmpty()) {
                            reason = ROUTE_TABLE_EMPTY;
                        }
                    }
                    returnPath = ReturnPath.notComputed(f.termination());
                }
            }
            return new Branch(id, verdict, reason, f.termination(), hops, returnPath, dedupe(caveats), dedupe(warnings), blocking);
        }

        private ReturnPath returnPath(Finished f) {
            Attachment delivered = f.deliveredOn().orElseThrow();
            Tuple last = f.hops().get(f.hops().size() - 1).packetOut();
            Set<String> forwardUnits = new TreeSet<>();
            Map<String, Hop> forwardAt = new HashMap<>();
            Map<String, Detour> back = new HashMap<>();
            forwardPath = f.hops();
            forwardPairs = f.hops().stream().filter(h -> h.routingUnit().flatMap(PathResult.RoutingUnit::paired).isPresent())
                    .flatMap(h -> graph.loadBalancerPair(h.nodeId()).stream()).map(TopologyGraph.LoadBalancerPair::leadNodeId)
                    .collect(java.util.stream.Collectors.toSet());
            for (Hop h : f.hops()) {
                if (keepsState(h.nodeId())) {
                    forwardUnits.add(unitKey(h.nodeId()));
                }
                forwardAt.putIfAbsent(h.nodeId(), h);
                if (detours.containsKey(h)) {
                    back.put(h.nodeId(), detours.get(h));
                }
            }
            List<ReturnBranch> branches = new ArrayList<>();
            int[] started = {0};
            Set<String> seen = new HashSet<>();
            List<Attachment> from = attachmentsOn(delivered.segmentId()).stream()
                    .filter(a -> !cloud(a.nodeId()) && !standby(a.segmentId(), a.nodeId()) && seen.add(a.nodeId())).toList();
            // The same rules as for the start: a fabric with no route back is not where the reply starts beside a firewall.
            // One that redirected on the way there sends the reply to its service device, so it has somewhere to send it.
            boolean besideFirewall = from.stream().anyMatch(a -> firewall(nodes.get(a.nodeId())));
            List<Attachment> starts = new ArrayList<>(from);
            List<SetAside> setAside = new ArrayList<>();
            for (Attachment a : from) {
                Node node = nodes.get(a.nodeId());
                if (besideFirewall && !back.containsKey(a.nodeId()) && provenNoRoute(node, host(last.source()))) {
                    setAside.add(setAside(node, Optional.of(a)));
                    starts.remove(a);
                }
            }
            if (forwardAt.keySet().stream().noneMatch(graph::passiveSite)) {
                replyPassiveLeftOut |= leaveOutPassive(starts, Attachment::nodeId);
            }
            oneStartPerPair(starts, Attachment::nodeId, a -> Optional.of(a.segmentId()));
            for (Attachment a : starts) {
                if (started[0]++ >= limits.maxBranches()) {
                    break;
                }
                walkBack(nodes.get(a.nodeId()), last.destination(), last.source(), List.of(), Set.of(), forwardAt,
                        back, Set.of(), forwardUnits, branches, started);
            }
            if (branches.isEmpty()) {
                return new ReturnPath(INCOMPLETE, INGRESS_NOT_FOUND, List.of(), setAside);
            }
            String status = branches.stream().anyMatch(b -> ASYMMETRIC.equals(b.status())) ? ASYMMETRIC
                    : branches.stream().allMatch(b -> SYMMETRIC.equals(b.status())) ? SYMMETRIC : INCOMPLETE;
            String reason = branches.stream().filter(b -> b.status().equals(status)).map(ReturnBranch::termination)
                    .findFirst().orElse(status);
            return new ReturnPath(status, reason, branches, setAside);
        }

        private void walkBack(Node node, String source, String destination, List<ReturnHop> hops, Set<String> visited,
                Map<String, Hop> forwardAt, Map<String, Detour> back, Set<String> redirected, Set<String> forwardUnits,
                List<ReturnBranch> out, int[] started) {
            if (++work > limits.workBudget()) {
                out.add(returnBranch(ANALYSIS_BUDGET, hops, forwardUnits));
                return;
            }
            if (hops.size() >= limits.maxHops()) {
                out.add(returnBranch(HOP_LIMIT, hops, forwardUnits));
                return;
            }
            String src = source, dst = destination;
            Hop forward = forwardAt.get(node.nodeId());
            if (forward != null) {
                Tuple in = forward.packetIn(), fwdOut = forward.packetOut();
                if (!in.source().equals(fwdOut.source()) && dst.equals(fwdOut.source())) {
                    dst = in.source();
                }
                if (!in.destination().equals(fwdOut.destination()) && src.equals(fwdOut.destination())) {
                    src = in.destination();
                }
            }
            boolean reversed = !src.equals(source) || !dst.equals(destination);
            String visit = node.nodeId() + "|" + src + "|" + dst + (redirected.contains(node.nodeId()) ? "|r" : "");
            if (visited.contains(visit)) {
                out.add(returnBranch(ROUTING_LOOP, hops, forwardUnits));
                return;
            }
            Set<String> nextVisited = new HashSet<>(visited);
            nextVisited.add(visit);
            long target = host(dst);
            Detour detour = back.get(node.nodeId());
            // The reply takes the service device too, unless it has just come through it.
            if (detour != null && !redirected.contains(node.nodeId())
                    && hops.stream().noneMatch(h -> h.nodeId().equals(detour.target().nodeId()))) {
                List<ReturnHop> h = new ArrayList<>(hops);
                h.add(new ReturnHop(hops.size() + 1, node.nodeId(), src, dst, reversed, Optional.empty(),
                        endpoint(detour.egress(), Optional.empty(), node), List.of(), routingUnit(node)));
                Set<String> nextRedirected = new HashSet<>(redirected);
                nextRedirected.add(node.nodeId());
                walkBack(detour.target(), src, dst, h, nextVisited, forwardAt, back, nextRedirected, forwardUnits, out,
                        started);
                return;
            }
            RouteLookup.Result lookup = RouteLookup.lookup(node, target);
            List<String> reasons = new ArrayList<>();
            if (node.flags().contains(NodeFlag.ACTIVE_MEMBER_UNPROVEN)) {
                reasons.add(ACTIVE_MEMBER_UNPROVEN);
            }
            reasons.addAll(lookup.taints());
            boolean balancer = node.kind() == NodeKind.LOAD_BALANCER;
            if (balancer && stale(routingUnit(node).orElseThrow())) {
                reasons.add(PathReasons.TOPOLOGY_SOURCE_STALE);
            }
            if (lookup.routes().isEmpty()) {
                List<ReturnHop> h = new ArrayList<>(hops);
                h.add(new ReturnHop(hops.size() + 1, node.nodeId(), src, dst, reversed, Optional.empty(), Endpoint.NONE, reasons,
                        routingUnit(node)));
                out.add(returnBranch(NO_ROUTE, h, forwardUnits));
                return;
            }
            List<InventoryRoute> routes = lookup.routes();
            if (routes.size() > limits.ecmpPerHop()) {
                truncated = true;
                routes = routes.subList(0, limits.ecmpPerHop());
            }
            for (int i = 0; i < routes.size(); i++) {
                if (i > 0 && started[0]++ >= limits.maxBranches()) {
                    truncated = true;
                    break;
                }
                InventoryRoute route = routes.get(i);
                boolean passivePath = graph.passiveSite(node.nodeId())
                        || hops.stream().anyMatch(x -> graph.passiveSite(x.nodeId()))
                        || forwardAt.keySet().stream().anyMatch(graph::passiveSite);
                Step step = step(node, route, target, passivePath);
                replyPassiveLeftOut |= step.passiveLeftOut();
                // Whether a reply follows a load balancer's routes or goes back where the packet came from is not known.
                boolean unproven = balancer && forward != null && !(step instanceof Stop)
                        && !(leadsBack(step, forward) && partnerRoutesAlike(forward, lookup, target));
                List<String> hopReasons = new ArrayList<>(reasons);
                if (unproven) {
                    hopReasons.add(RETURN_PATH_UNPROVEN);
                }
                List<ReturnHop> h = new ArrayList<>(hops);
                h.add(new ReturnHop(hops.size() + 1, node.nodeId(), src, dst, reversed,
                        Optional.of(new RouteUsed(route.routeId(), route.destination(), route.nextHop(), route.interfaceName(),
                                route.protocol(), route.nextHopKind(), lookup.ecmp())),
                        endpoint(egressOf(step), route.interfaceName(), node), hopReasons, routingUnit(node)));
                if (unproven) {
                    out.add(returnBranch(RETURN_PATH_UNPROVEN, h, forwardUnits));
                    continue;
                }
                switch (step) {
                    case Deliver d -> out.add(returnBranch(DELIVERED, h, forwardUnits));
                    case Exit e -> out.add(returnBranch(EXITS_KNOWN_TOPOLOGY, h, forwardUnits));
                    case Forward fw -> walkBack(fw.next(), src, dst, h, nextVisited, forwardAt, back, redirected,
                            forwardUnits, out, started);
                    case Drop d -> out.add(returnBranch(ROUTE_DISCARD, h, forwardUnits));
                    case Stop s -> out.add(returnBranch(s.reason(), h, forwardUnits));
                }
            }
        }

        /**
         * The device the forward packet came from: the hop before this one, or for the first hop the network it arrived
         * on.
         */
        private boolean leadsBack(Step step, Hop forward) {
            if (forward.index() == 1) {
                Optional<String> segment = forward.ingress().segmentId();
                return (step instanceof Deliver || step instanceof Exit) && segment.isPresent()
                        && egressOf(step).map(Attachment::segmentId).equals(segment);
            }
            String previous = forwardPath.get(forward.index() - 2).nodeId();
            return step instanceof Forward f && (f.next().nodeId().equals(previous) || graph.loadBalancerPair(previous)
                    .filter(p -> p.leadNodeId().equals(f.next().nodeId()) || p.otherNodeId().equals(f.next().nodeId()))
                    .isPresent());
        }

        /** Where the forward hop was answered by a pair, the reply is too: both must route it alike. */
        private boolean partnerRoutesAlike(Hop forward, RouteLookup.Result lookup, long target) {
            if (forward.routingUnit().flatMap(PathResult.RoutingUnit::paired).isEmpty()) {
                return true;
            }
            var pair = graph.loadBalancerPair(forward.nodeId()).orElseThrow();
            String other = pair.leadNodeId().equals(forward.nodeId()) ? pair.otherNodeId() : pair.leadNodeId();
            return sameRoutes(lookup, RouteLookup.lookup(nodes.get(other), target));
        }

        /** A switch and a fabric keep no connection state; a load balancer does. */
        private boolean keepsState(String nodeId) {
            return !routingOnly(nodeId) || nodes.get(nodeId).kind() == NodeKind.LOAD_BALANCER;
        }

        /** The two units of a pair that answered the forward packet together are one unit for the reply. */
        private String unitKey(String nodeId) {
            return graph.loadBalancerPair(nodeId).map(TopologyGraph.LoadBalancerPair::leadNodeId)
                    .filter(forwardPairs::contains).map(lead -> "lb:" + lead)
                    .orElseGet(() -> stateKey(nodes.get(nodeId)));
        }

        private ReturnBranch returnBranch(String termination, List<ReturnHop> hops, Set<String> forwardUnits) {
            Set<String> units = new TreeSet<>();
            // A switch keeps no connection state: it is not a unit of the return path check.
            hops.stream().filter(h -> keepsState(h.nodeId())).forEach(h -> units.add(unitKey(h.nodeId())));
            boolean extra = units.stream().anyMatch(u -> !forwardUnits.contains(u));
            boolean tainted = hops.stream().anyMatch(h -> !h.reasons().isEmpty());
            String status;
            if (extra) {
                status = ASYMMETRIC;
            } else if (DELIVERED.equals(termination) || EXITS_KNOWN_TOPOLOGY.equals(termination)) {
                status = !units.equals(forwardUnits) ? ASYMMETRIC : tainted ? INCOMPLETE : SYMMETRIC;
            } else {
                status = INCOMPLETE;
            }
            return new ReturnBranch(termination, status, hops);
        }

        // ---- overall -------------------------------------------------------------------------------------------------

        /** The overall verdict and reason of a set of branches (§5 lattice); {@code [verdict, reason]}. */
        private static String[] combine(List<Branch> branches, boolean truncated) {
            Set<String> verdicts = new LinkedHashSet<>();
            branches.forEach(b -> verdicts.add(b.verdict()));
            if (truncated) {
                verdicts.add(UNKNOWN);
            }
            boolean allowed = verdicts.contains(ALLOWED) || verdicts.contains(ALLOWED_TO_EDGE);
            if (verdicts.size() == 1) {
                return new String[] {verdicts.iterator().next(), branches.get(0).reason()};
            }
            if (allowed && verdicts.contains(DENIED)) {
                return new String[] {PARTIAL, MIXED_BRANCH_VERDICTS};
            }
            if (verdicts.contains(UNKNOWN)) {
                return new String[] {UNKNOWN, branches.stream().filter(b -> UNKNOWN.equals(b.verdict())).map(Branch::reason)
                        .findFirst().orElse(ECMP_TRUNCATED)};
            }
            return new String[] {ALLOWED_TO_EDGE, MIXED_BRANCH_VERDICTS};
        }

        private PathResult result(Ingress ingress, List<Branch> branches, Map<String, Integer> startOf, int startCount) {
            String verdict;
            String reason;
            boolean candidatesAgree = false;
            if (branches.isEmpty()) {
                verdict = UNKNOWN;
                boolean resolved = "RESOLVED".equals(ingress.status())
                        || RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE.equals(ingress.status());
                reason = resolved ? (truncated ? ECMP_TRUNCATED : ANALYSIS_BUDGET) : ingress.status();
            } else if (candidatesMustAgree) {
                // Each candidate first hop answers on its own; the verdict stands only when every candidate was traced in
                // full and all of them give the same decided verdict. Anything else stays UNKNOWN (AMBIGUOUS_INGRESS).
                Set<String> perCandidate = new LinkedHashSet<>();
                for (int s = 0; s < startCount; s++) {
                    final int start = s;
                    List<Branch> own = branches.stream().filter(b -> startOf.get(b.branchId()) == start).toList();
                    perCandidate.add(own.isEmpty() ? UNKNOWN : combine(own, false)[0]);
                }
                if (!truncated && perCandidate.size() == 1 && !perCandidate.contains(UNKNOWN)) {
                    String[] all = combine(branches, false);
                    verdict = all[0];
                    reason = all[1];
                    candidatesAgree = true;
                } else {
                    verdict = UNKNOWN;
                    reason = AMBIGUOUS_INGRESS;
                }
            } else {
                String[] all = combine(branches, truncated);
                verdict = all[0];
                reason = all[1];
            }
            List<String> caveats = new ArrayList<>(), warnings = new ArrayList<>();
            branches.forEach(b -> {
                caveats.addAll(b.caveats());
                warnings.addAll(b.warnings());
            });
            if (candidatesAgree) {
                caveats.add(INGRESS_CANDIDATES_AGREE);
            }
            if (!ingress.setAside().isEmpty()) {
                caveats.add(INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE);
            }
            if (ingressPassiveLeftOut) {
                caveats.add(PASSIVE_SITE_HOLDER_LEFT_OUT);
            }
            if (unitAddress(query.source())) {
                caveats.add(SOURCE_IS_UNIT_ADDRESS);
            }
            if (unitAddress(query.destination())) {
                caveats.add(DESTINATION_IS_UNIT_ADDRESS);
            }
            if (truncated) {
                warnings.add(ECMP_TRUNCATED);
            }
            boolean plain = ALLOWED.equals(verdict) && caveats.isEmpty();
            boolean asymmetric = branches.stream().anyMatch(b -> ASYMMETRIC.equals(b.returnPath().status()));
            List<HopRef> blocking = new ArrayList<>(), unknown = new ArrayList<>();
            for (Branch b : branches) {
                b.blockingHopIndex().ifPresent(i -> blocking.add(new HopRef(b.branchId(), i)));
                b.hops().stream().filter(h -> UNKNOWN.equals(h.ownVerdict()))
                        .forEach(h -> unknown.add(new HopRef(b.branchId(), h.index())));
            }
            Optional<HopRef> firstBlock = blocking.stream().findFirst();
            boolean stale = branches.stream().flatMap(b -> b.hops().stream()).anyMatch(Hop::policyStale);
            Optional<Hop> blockingHop = firstBlock.flatMap(ref -> branches.stream()
                    .filter(b -> b.branchId().equals(ref.branchId())).findFirst()
                    .map(b -> b.hops().get(ref.hopIndex() - 1)));
            String headline = assumption(verdict, caveats) + headline(verdict, reason, branches, blockingHop, plain);
            var summary = new ExecutiveSummary(headline, blocking, unknown, asymmetric, branches.size(), truncated,
                    stale ? "STALE" : "CURRENT");
            return new PathResult(query, graph.snapshotId(), computedAt, verdict, reason, plain, dedupe(caveats),
                    dedupe(warnings), ingress, branches, truncated, asymmetric, firstBlock, summary, PathResult.LIMITATIONS);
        }
    }

    // ---- shared helpers -------------------------------------------------------------------------------------------------

    /** Template text only: verdict, counts, hop index, reason code, rule number. Never a name or an address. */
    static String headline(String verdict, String reason, List<Branch> branches, Optional<Hop> blockingHop, boolean plain) {
        int count = branches.size();
        String hops = count == 1 ? " across " + branches.get(0).hops().size() + " hop(s)" : " on all " + count + " branches";
        return switch (verdict) {
            case ALLOWED -> "Traffic is ALLOWED" + hops + (plain ? "" : " with caveats");
            case ALLOWED_TO_EDGE -> "Traffic is ALLOWED up to the edge of known topology" + hops;
            case DENIED -> "Traffic is DENIED at hop " + blockingHop.map(Hop::index).map(String::valueOf).orElse("?")
                    + blockingHop.map(PathEngine::blockedBy).orElse("");
            case PARTIAL -> "Traffic is PARTIAL: " + branches.stream().filter(b -> ALLOWED.equals(b.verdict())
                    || ALLOWED_TO_EDGE.equals(b.verdict())).count() + " of " + count + " branches allowed";
            default -> "Verdict is UNKNOWN (" + reason + ")";
        };
    }

    /** The words before a decided headline that rests on an assumption; template text, no name or address. */
    private static String assumption(String verdict, List<String> caveats) {
        if (UNKNOWN.equals(verdict)) {
            return "";
        }
        String passive = caveats.contains(PASSIVE_SITE_HOLDER_LEFT_OUT) ? "Assuming the passive site carries no traffic: " : "";
        return passive + fabricAssumption(caveats);
    }

    private static String fabricAssumption(List<String> caveats) {
        if (caveats.contains(INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE)) {
            return "Assuming the path starts at the firewall, not at an ACI fabric without a route: ";
        }
        return caveats.contains(RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE)
                ? "Assuming the reply starts at the firewall, not at an ACI fabric without a route: " : "";
    }

    private static String blockedBy(Hop hop) {
        if (ROUTE_DISCARD.equals(hop.reason())) {
            return " by a discard route";
        }
        Optional<Object> number = hop.postNatSecurity().or(hop::security).flatMap(PathResult.Security::decidingRule)
                .map(r -> r.get("number")).filter(Objects::nonNull);
        return number.map(n -> " by rule " + n).orElse("");
    }

    private static long host(String address) {
        return Ipv4Prefix.parseHost(address).orElseThrow().host();
    }

    private static List<String> dedupe(List<String> values) {
        return List.copyOf(new LinkedHashSet<>(values));
    }
}
