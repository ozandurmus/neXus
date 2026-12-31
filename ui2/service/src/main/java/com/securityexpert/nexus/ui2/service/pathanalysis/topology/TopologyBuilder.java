package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryHaFact;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.RouteNetworks;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Attachment;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Conflict;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.ConflictKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Member;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NoMatchReason;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Node;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeFlag;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.OverrideResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.OverrideStatus;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Resolution;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.Segment;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.SegmentKind;

/**
 * Stage A3 topology construction (PATH_ANALYSIS_DESIGN.md §4, FROZEN; F§3 steps with the A§3 additions). A pure,
 * deterministic function of {@link TopologyInput}: the same input (salt included) gives an equal graph. It reads parsed
 * inventory rows only and contacts no device.
 *
 * <ol>
 *   <li><b>Units.</b> Devices sharing an enrolled {@code cluster_member_ref} form one cluster unit; its HA facts pick
 *       the active member whose tables route for the unit. VIP equality across members corroborates the unit, it never
 *       identifies one. A unit with one collected member is {@code CLUSTER_UNCORROBORATED}; no single active member
 *       is {@code ACTIVE_MEMBER_UNPROVEN} (routes then stay empty: nothing is routed on an unproven table).</li>
 *   <li><b>Nodes</b> are {@code (unit, context, routing table)}: Check Point evaluates the {@code main} table (other
 *       Gaia tables -> {@code PBR_PRESENT}); a Palo Alto node per virtual router.</li>
 *   <li><b>Attachments.</b> A Check Point cluster unit attaches through its {@code cluster_virtual} addresses (member
 *       addresses are evidence only); a Palo Alto HA pair through its {@code member} addresses (PAN has no VIP role);
 *       a standalone unit through its own addresses. An address without a prefix takes the one its routes prove
 *       ({@link RouteNetworks}: connected route, else a route without a next hop), else, for a VIP, the management mask,
 *       else {@code ADDRESS_PREFIX_UNKNOWN}.</li>
 *   <li><b>Segments.</b> Equal canonical prefixes join. A prefix that is not globally reachable (IANA special-purpose
 *       registry: private, shared, documentation, ...) joins only units a route corroborates (a next hop on one equals
 *       the other's address on that prefix) or an override joins; anything else stays apart as
 *       {@code DUPLICATE_PRIVATE_PREFIX} -- never auto-joined. {@code /30}-{@code /31} with two units is a direct
 *       edge. Overlapping unequal prefixes on different units are {@code OVERLAPPING_PREFIX}, no link. VSX
 *       {@code wrp*} links stay their own cloud segment.</li>
 *   <li><b>Overrides</b> apply last; one that no longer matches is reported, never dropped.</li>
 *   <li><b>Next hops.</b> A route whose next hop no enrolled unit holds exits into a cloud on that segment.</li>
 *   <li><b>Switches and routers</b> (only when {@link TopologyInput#switches} is filled): one routing-only
 *       {@code ROUTER} node per VRF; a virtual address belongs to the HSRP member that reports itself active (two, or
 *       none: ambiguous).</li>
 *   <li><b>ACI fabrics</b> (only when {@link TopologyInput#fabrics} is filled): one routing-only {@code FABRIC_VRF} node
 *       per VRF. Two VRFs are never joined by a shared or equal network.</li>
 *   <li><b>Load balancers</b> (only when {@link TopologyInput#loadBalancers} is present): one {@code LOAD_BALANCER} node
 *       per unit and routing context, joined by the rules above and by no other. Two units with the same non-empty set
 *       of shared addresses and the same connected networks are answered together by the path calculation; nothing is
 *       merged.</li>
 * </ol>
 */
public final class TopologyBuilder {

    private static final System.Logger LOG = System.getLogger(TopologyBuilder.class.getName());

    /** Where the prefix of a firewall unit's address came from; counted once per address and build. */
    private enum PrefixSource { ADDRESS, CONNECTED_ROUTE, ROUTE_WITHOUT_NEXT_HOP, MANAGEMENT, UNKNOWN }

    static final String MAIN_TABLE = "main";
    /** iproute2's kernel-reserved local table holds local/broadcast rows only; it is not policy routing. */
    private static final Set<String> NOT_PBR_TABLES = Set.of(MAIN_TABLE, "local");
    private static final String WARP_PREFIX = "wrp";
    /**
     * The names of a Palo Alto firewall's dedicated HA ports: HA1, HA1-A, HA1-B, HA2, HSCI (HSCI-A, HSCI-B) and the
     * HA1 / HA2 backup links ("HA Ports on Palo Alto Networks Firewalls", docs.paloaltonetworks.com/ngfw/administration/
     * high-availability/ha-ports-on-palo-alto-networks-firewalls).
     */
    private static final java.util.regex.Pattern PAN_HA_INTERFACE =
            java.util.regex.Pattern.compile("(?i)(ha[1-3](-(a|b|backup))?|hsci(-(a|b))?)");
    /** NX-OS built-in VRF of the {@code mgmt0} interface; exact name. */
    static final String SWITCH_MANAGEMENT_VRF = "management";
    /** IOS XE built-in management VRFs of a router's out-of-band port; exact names. */
    private static final Set<String> ROUTER_MANAGEMENT_VRFS = Set.of("Mgmt-vrf", "Mgmt-intf");
    /** The context the switch read stores when a VRF name could not be read. */
    static final String SWITCH_UNKNOWN_VRF = "(unknown)";
    private static final String SWITCH_MANAGEMENT_INTERFACE = "mgmt";
    static final String FABRIC_VENDOR = "cisco_apic";
    /** Route {@code protocol} words of a fabric VRF that never forward: each ends the walk with its own reason. */
    public static final String FABRIC_ROUTE_LEARNED_NOT_READ = "learned-not-read";
    public static final String FABRIC_ROUTE_NOT_READ = "routes-not-read";
    public static final String FABRIC_ROUTE_OTHER_VRF = "shared-from-other-vrf";

    private TopologyBuilder() {
    }

    public static TopologyGraph build(TopologyInput input) {
        return new Run(input).build();
    }

    /** True for the HA roles that make a member the routing member ({@code ACTIVE} or {@code PRIMARY}, any case). */
    static boolean isActiveRole(String role) {
        if (role == null) {
            return false;
        }
        String upper = role.strip().toUpperCase(Locale.ROOT);
        return "ACTIVE".equals(upper) || "PRIMARY".equals(upper);
    }

    private static final class Run {
        private final TopologyInput input;
        private final Mac mac;
        private final Map<String, Node> nodesByKey = new TreeMap<>();
        private final Map<String, Set<String>> interfacesByNode = new LinkedHashMap<>();
        private final Map<String, Map<String, Optional<String>>> interfaceZonesByNode = new LinkedHashMap<>();
        private final List<Candidate> candidates = new ArrayList<>();
        private final List<Conflict> conflicts = new ArrayList<>();
        private final Set<String> conflictIds = new LinkedHashSet<>();
        private final Map<String, Node> nodesById = new LinkedHashMap<>();
        /** Node id -> canonical key: orders pairs independently of the salted ids, so only the ids vary with the salt. */
        private final Map<String, String> nodeKeyOf = new LinkedHashMap<>();
        private final Comparator<String> byNodeKey = Comparator.comparing((String id) -> nodeKeyOf.getOrDefault(id, id));

        private final Set<TopologyGraph.SegmentAddress> disputedAddresses = new LinkedHashSet<>();
        private final Set<TopologyGraph.SegmentNode> standbyGateways = new LinkedHashSet<>();
        private final Map<TopologyGraph.SegmentAddress, List<TopologyGraph.Claim>> disputedClaims = new LinkedHashMap<>();
        private final List<TopologyGraph.HeldApart> heldApart = new ArrayList<>();
        private final Map<String, List<TopologyGraph.MemberAddress>> memberAddresses = new TreeMap<>();
        private final Map<String, RouteGaps.Evidence> routeEvidence = new LinkedHashMap<>();
        private final Map<String, PrefixSource> prefixSources = new TreeMap<>();
        /** Address -> whether the management mask equals the device's own prefix, for addresses that have both. */
        private final Map<String, Boolean> managementAgrees = new TreeMap<>();
        private final Map<String, FabricModel.VrfPolicy> fabricPolicies = new LinkedHashMap<>();
        /** Node id -> what a load balancer unit would share with a partner. */
        private final Map<String, PairKey> pairKeys = new LinkedHashMap<>();
        private List<TopologyGraph.LoadBalancerPair> pairs = List.of();
        private final Map<String, LoadBalancerRows> loadBalancerRows = new LinkedHashMap<>();
        /** "network|next hop" that exactly two load balancers hold -> whether the two are answered together. */
        private final Map<String, Boolean> heldByTwo = new TreeMap<>();

        /** Two load balancer contexts that are equal in this are a pair's two units. */
        private record PairKey(String vendor, String context, Set<String> shared, Set<String> connected) {
        }

        /** A switch's own claim on a virtual address: the group and the state it reports. */
        private record Claim(int group, String state) {
        }

        /** One attachable address of a node, before segments exist. */
        private record Candidate(String nodeId, String interfaceName, Ipv4Prefix.HostAddress host, Ipv4Prefix prefix,
                String role, Optional<String> zone, boolean corroborated, boolean warp, Optional<String> grade,
                Optional<Claim> claim) {
            Candidate(String nodeId, String interfaceName, Ipv4Prefix.HostAddress host, Ipv4Prefix prefix,
                    String role, Optional<String> zone, boolean corroborated, boolean warp, Optional<String> grade) {
                this(nodeId, interfaceName, host, prefix, role, zone, corroborated, warp, grade, Optional.empty());
            }

            String key() {
                return nodeId + "|" + interfaceName + "|" + host.hostText() + "/" + prefix.length();
            }

            boolean active() {
                return claim.filter(c -> TopologyInput.HSRP_ACTIVE.equals(c.state())).isPresent();
            }
        }

        Run(TopologyInput input) {
            this.input = input;
            try {
                mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(input.idSalt(), "HmacSHA256"));
            } catch (NoSuchAlgorithmException | InvalidKeyException e) {
                throw new IllegalStateException("HmacSHA256 unavailable", e);
            }
        }

        private String id(String prefix, String canonicalKey) {
            byte[] digest = mac.doFinal(canonicalKey.getBytes(StandardCharsets.UTF_8));
            return prefix + HexFormat.of().formatHex(digest, 0, 10);
        }

        TopologyGraph build() {
            List<TopologyInput.DeviceFacts> devices = input.devices().stream()
                    .filter(d -> TopologyInput.supportedVendor(d.vendor()))
                    .map(this::withNameifs)
                    .sorted(Comparator.comparing(TopologyInput.DeviceFacts::deviceId)).toList();
            int withoutInventory = (int) devices.stream().filter(d -> d.latestRun().isEmpty()).count();

            Map<String, List<TopologyInput.DeviceFacts>> units = new TreeMap<>();
            for (TopologyInput.DeviceFacts device : devices) {
                String unitKey = device.clusterMemberRef().map(r -> "c:" + r).orElse("d:" + device.deviceId());
                units.computeIfAbsent(unitKey, k -> new ArrayList<>()).add(device);
            }
            units.forEach(this::buildUnit);
            input.switches().stream().sorted(Comparator.comparing(TopologyInput.SwitchFacts::deviceId))
                    .forEach(this::buildSwitch);
            input.fabrics().stream().sorted(Comparator.comparing(FabricModel.Facts::deviceId))
                    .forEach(this::buildFabric);
            input.loadBalancers().ifPresent(balancers -> balancers.stream()
                    .sorted(Comparator.comparing(TopologyInput.LoadBalancerFacts::deviceId)).forEach(this::buildLoadBalancer));
            pairs = pairs();

            List<Segment> segments = new ArrayList<>();
            List<Attachment> attachments = new ArrayList<>();
            List<OverrideResult> overrideResults = new ArrayList<>();
            buildSegments(segments, attachments, overrideResults);
            detectOverlaps(segments, attachments);

            List<TopologyGraph.NextHopEdge> edges = new ArrayList<>();
            resolveNextHops(segments, attachments, edges);

            List<Node> nodes = new ArrayList<>(nodesById.values());
            nodes.sort(Comparator.comparing(Node::nodeId));
            segments.sort(Comparator.comparing(Segment::segmentId));
            attachments.sort(Comparator.comparing(Attachment::attachmentId));
            conflicts.sort(Comparator.comparing(Conflict::conflictId));
            overrideResults.sort(Comparator.comparing(OverrideResult::overrideId));
            edges.sort(Comparator.comparing(TopologyGraph.NextHopEdge::fromNodeId)
                    .thenComparing(TopologyGraph.NextHopEdge::segmentId).thenComparing(TopologyGraph.NextHopEdge::toNodeId));

            logPrefixSources();

            int applied = (int) overrideResults.stream().filter(r -> r.status() != OverrideStatus.NO_MATCH).count();
            var counts = new TopologyGraph.Counts(devices.size(), withoutInventory, nodes.size(),
                    (int) nodes.stream().filter(n -> n.kind() == NodeKind.CLUSTER_UNIT).count(),
                    (int) nodes.stream().filter(n -> n.kind() == NodeKind.CLOUD).count(), segments.size(),
                    attachments.size(), conflicts.size(), applied, overrideResults.size() - applied);
            TopologyGraph graph = new TopologyGraph(input.snapshotId(), input.builtAt(), nodes, segments, attachments,
                    conflicts, overrideResults, edges, counts, fingerprints(devices), disputedAddresses, standbyGateways,
                    fabricPolicies).withMemberAddresses(memberAddresses).withDisputedClaims(disputedClaims)
                    .withHeldApart(heldApart);
            TopologyGraph whole = input.loadBalancers().isEmpty() ? graph
                    : graph.withLoadBalancers(new TopologyGraph.LoadBalancers(pairs,
                            loadBalancerCounts(input.loadBalancers().get()), loadBalancerRows));
            return whole.withRouteEvidence(routeEvidence);
        }

        /** Counts only: no address, name or network is written. */
        private void logPrefixSources() {
            Map<PrefixSource, Integer> counts = new java.util.EnumMap<>(PrefixSource.class);
            prefixSources.values().forEach(s -> counts.merge(s, 1, Integer::sum));
            StringBuilder line = new StringBuilder("[TOPOLOGY_PREFIX_SOURCES]");
            for (PrefixSource source : PrefixSource.values()) {
                line.append(' ').append(source.name().toLowerCase(Locale.ROOT)).append('=')
                        .append(counts.getOrDefault(source, 0).intValue());
            }
            long agree = managementAgrees.values().stream().filter(a -> a).count();
            line.append(" management_agrees=").append(agree).append(" management_differs=")
                    .append(managementAgrees.size() - agree);
            LOG.log(System.Logger.Level.INFO, line.toString());
        }

        // ---- switches and routers: routing-only units, one node per VRF (switch-nodes amendment 2026-12-24) --------

        /**
         * A switch or router enters only when its routes were read. The management VRF, a VRF whose name was not read and every
         * management interface are left out, so none of them ever joins a data segment. An interface that is down
         * holds no address. A {@code direct} route is a connected one; a {@code local} or {@code hsrp} host route names
         * the switch's own address and carries no transit traffic.
         */
        private void buildSwitch(TopologyInput.SwitchFacts facts) {
            List<InventoryContext> vrfs = facts.contexts().stream()
                    .filter(c -> !SWITCH_MANAGEMENT_VRF.equals(c.context()) && !SWITCH_UNKNOWN_VRF.equals(c.context())
                            && !(TopologyInput.routerVendor(facts.vendor()) && ROUTER_MANAGEMENT_VRFS.contains(c.context())))
                    .sorted(Comparator.comparing(InventoryContext::context)).toList();
            if (vrfs.stream().allMatch(c -> c.routes().isEmpty())) {
                return;
            }
            Map<String, String> nodeOfInterface = new LinkedHashMap<>();
            Map<String, List<Candidate>> addressesOfInterface = new LinkedHashMap<>();
            for (InventoryContext vrf : vrfs) {
                String nodeKey = "d:" + facts.deviceId() + "|" + vrf.context();
                String nodeId = id("tn-", "node|" + nodeKey);
                List<InventoryRoute> routes = switchRoutes(vrf, facts.routeSources());
                InventoryContext context = new InventoryContext(vrf.context(), vrf.interfaces(), routes);
                Set<String> interfaceNames = new TreeSet<>();
                Map<String, Candidate> nodeCandidates = new TreeMap<>();
                for (InventoryInterface iface : vrf.interfaces()) {
                    if (managementInterface(iface.name()) || InventoryInterface.STATE_DOWN.equals(iface.state())) {
                        continue;
                    }
                    interfaceNames.add(iface.name());
                    nodeOfInterface.put(iface.name(), nodeId);
                    for (InventoryAddress address : iface.addresses()) {
                        if (!InventoryAddress.FAMILY_IPV4.equals(address.family())) {
                            continue;
                        }
                        Optional<Ipv4Prefix.HostAddress> host = Ipv4Prefix.parseHost(address.address());
                        if (host.isEmpty()) {
                            continue;
                        }
                        Optional<Ipv4Prefix> prefix = host.get().prefix()
                                .or(() -> connectedPrefix(context, iface.name(), host.get().host()));
                        if (prefix.isEmpty()) {
                            conflict(ConflictKind.ADDRESS_PREFIX_UNKNOWN, Optional.of(facts.deviceId()), Optional.empty(),
                                    Optional.of(vrf.context()), Optional.empty(), Optional.empty(), List.of(nodeId));
                            continue;
                        }
                        boolean corroborated = routes.stream().anyMatch(r -> isConnected(r)
                                && r.interfaceName().filter(iface.name()::equals).isPresent()
                                && Ipv4Prefix.parse(r.destination()).filter(prefix.get()::equals).isPresent());
                        Candidate c = new Candidate(nodeId, iface.name(), new Ipv4Prefix.HostAddress(host.get().host(),
                                Optional.of(prefix.get().length())), prefix.get(), InventoryAddress.ROLE_MEMBER,
                                Optional.empty(), corroborated, false, iface.evidenceGrade());
                        nodeCandidates.merge(c.key(), c, (a, b) -> a.corroborated() ? a : b);
                        addressesOfInterface.computeIfAbsent(iface.name(), k -> new ArrayList<>()).add(c);
                    }
                }
                candidates.addAll(nodeCandidates.values());
                interfacesByNode.put(nodeId, interfaceNames);
                Node node = new Node(nodeId, NodeKind.ROUTER, facts.vendor(), Optional.empty(),
                        InventoryContext.PHYSICAL, Optional.of(vrf.context()),
                        List.of(new Member(facts.deviceId(), facts.name(), Optional.empty(), Optional.of(facts.stamp()),
                                Optional.of(facts.evidenceAt()))),
                        Optional.of(facts.deviceId()), facts.flags(), routes);
                nodesByKey.put(nodeKey, node);
                nodesById.put(nodeId, node);
                nodeKeyOf.put(nodeId, nodeKey);
            }
            virtualAddresses(facts, nodeOfInterface, addressesOfInterface);
        }

        /**
         * The virtual address of an HSRP group takes the prefix of the switch's own address on the same interface
         * (exact interface name, never a normalised one). Every speaker is a claimant; who holds it is decided per
         * segment, once the segments exist.
         */
        private void virtualAddresses(TopologyInput.SwitchFacts facts, Map<String, String> nodeOfInterface,
                Map<String, List<Candidate>> addressesOfInterface) {
            Map<String, Candidate> claims = new TreeMap<>();
            for (TopologyInput.HsrpGroup group : facts.hsrp()) {
                Optional<Ipv4Prefix.HostAddress> vip = Ipv4Prefix.parseHost(group.virtualAddress())
                        .filter(h -> h.length().isEmpty());
                String nodeId = nodeOfInterface.get(group.interfaceName());
                if (vip.isEmpty() || nodeId == null) {
                    continue;
                }
                Optional<Candidate> own = addressesOfInterface.getOrDefault(group.interfaceName(), List.of()).stream()
                        .filter(c -> c.prefix().contains(vip.get().host()))
                        .max(Comparator.comparingInt((Candidate c) -> c.prefix().length()));
                if (own.isEmpty()) {
                    conflict(ConflictKind.ADDRESS_PREFIX_UNKNOWN, Optional.of(facts.deviceId()), Optional.empty(),
                            Optional.of(InventoryContext.PHYSICAL), Optional.empty(), Optional.empty(), List.of(nodeId));
                    continue;
                }
                Ipv4Prefix prefix = own.get().prefix();
                Candidate c = new Candidate(nodeId, group.interfaceName(), new Ipv4Prefix.HostAddress(vip.get().host(),
                        Optional.of(prefix.length())), prefix, InventoryAddress.ROLE_CLUSTER_VIRTUAL, Optional.empty(),
                        false, false, own.get().grade(), Optional.of(new Claim(group.group(), group.state())));
                claims.merge(c.key(), c, (a, b) -> a.active() ? a : b);
            }
            candidates.addAll(claims.values());
        }

        private static boolean managementInterface(String name) {
            return name.toLowerCase(Locale.ROOT).startsWith(SWITCH_MANAGEMENT_INTERFACE);
        }

        private static List<InventoryRoute> switchRoutes(InventoryContext vrf, Map<String, String> sources) {
            List<InventoryRoute> out = new ArrayList<>();
            for (InventoryRoute r : vrf.routes()) {
                String source = sources.getOrDefault(r.routeId(), "");
                if ("local".equals(source) || "hsrp".equals(source)
                        || r.interfaceName().filter(Run::managementInterface).isPresent()) {
                    continue;
                }
                out.add("direct".equals(source) ? new InventoryRoute(r.routeId(), r.destination(), Optional.empty(),
                        r.interfaceName(), InventoryRoute.PROTOCOL_CONNECTED, r.routeTable(), r.active(), r.ecmp(),
                        r.metric(), Optional.of(InventoryRoute.NEXT_HOP_CONNECTED)) : r);
            }
            return out;
        }

        // ---- load balancers: one node per unit and routing context (load balancer path hop contract section 1) ---------

        /**
         * A unit enters only when its source said so. Its addresses join networks by the same rules as every other
         * unit's. A NetScaler address without a prefix is stored bare and proves no network.
         */
        private void buildLoadBalancer(TopologyInput.LoadBalancerFacts facts) {
            if (facts.notEntered().isPresent()) {
                return;
            }
            for (TopologyInput.LoadBalancerContext unit : facts.contexts()) {
                InventoryContext context = unit.context();
                String nodeKey = "d:" + facts.deviceId() + "|lb|" + context.context();
                String nodeId = id("tn-", "node|" + nodeKey);
                Set<String> interfaceNames = new TreeSet<>();
                Map<String, Candidate> nodeCandidates = new TreeMap<>();
                Set<String> connected = new TreeSet<>();
                for (InventoryInterface iface : context.interfaces()) {
                    interfaceNames.add(iface.name());
                    for (InventoryAddress address : iface.addresses()) {
                        Optional<Ipv4Prefix.HostAddress> host = Ipv4Prefix.parseHost(address.address());
                        Optional<Ipv4Prefix> prefix = host.flatMap(Ipv4Prefix.HostAddress::prefix).filter(
                                p -> p.length() < 32 || !TopologyInput.VENDOR_CITRIX_ADC.equals(facts.vendor()));
                        if (prefix.isEmpty()) {
                            conflict(ConflictKind.ADDRESS_PREFIX_UNKNOWN, Optional.of(facts.deviceId()), Optional.empty(),
                                    Optional.of(context.context()), Optional.empty(), Optional.empty(), List.of(nodeId));
                            continue;
                        }
                        connected.add(prefix.get().toString());
                        Candidate c = new Candidate(nodeId, iface.name(), host.get(), prefix.get(),
                                InventoryAddress.ROLE_MEMBER, Optional.empty(), false, false, Optional.empty());
                        nodeCandidates.put(c.key(), c);
                    }
                }
                candidates.addAll(nodeCandidates.values());
                interfacesByNode.put(nodeId, interfaceNames);
                Set<NodeFlag> flags = unit.configDerivedRoutes() ? EnumSet.of(NodeFlag.LB_CONFIG_DERIVED_ROUTES)
                        : EnumSet.noneOf(NodeFlag.class);
                Node node = new Node(nodeId, NodeKind.LOAD_BALANCER, facts.vendor(), Optional.empty(),
                        InventoryContext.PHYSICAL, Optional.of(context.context()),
                        List.of(new Member(facts.deviceId(), facts.name(), Optional.empty(), Optional.of(facts.stamp()),
                                facts.evidenceAt())),
                        Optional.of(facts.deviceId()), flags, context.routes());
                nodesByKey.put(nodeKey, node);
                nodesById.put(nodeId, node);
                nodeKeyOf.put(nodeId, nodeKey);
                loadBalancerRows.put(nodeId, unit.rules());
                if (!unit.sharedAddresses().isEmpty()) {
                    pairKeys.put(nodeId, new PairKey(facts.vendor(), context.context(), unit.sharedAddresses(), connected));
                }
            }
        }

        /** Exactly two units with one key; three or more, or unequal sets, are no pair. */
        private List<TopologyGraph.LoadBalancerPair> pairs() {
            Map<PairKey, List<String>> alike = new LinkedHashMap<>();
            pairKeys.forEach((nodeId, key) -> alike.computeIfAbsent(key, k -> new ArrayList<>()).add(nodeId));
            List<TopologyGraph.LoadBalancerPair> out = new ArrayList<>();
            alike.forEach((key, nodeIds) -> {
                if (nodeIds.size() == 2) {
                    List<String> ordered = nodeIds.stream().sorted(byNodeKey).toList();
                    out.add(new TopologyGraph.LoadBalancerPair(ordered.get(0), ordered.get(1), key.shared()));
                }
            });
            return out;
        }

        private TopologyGraph.LoadBalancerCounts loadBalancerCounts(List<TopologyInput.LoadBalancerFacts> units) {
            Map<String, Integer> notEntered = new TreeMap<>();
            Map<String, Integer> missing = new TreeMap<>();
            for (TopologyInput.LoadBalancerFacts unit : units) {
                unit.notEntered().ifPresent(why -> notEntered.merge(why.name(), 1, Integer::sum));
                unit.missingClasses().forEach(row -> missing.merge(row, 1, Integer::sum));
            }
            int entered = (int) units.stream().filter(u -> u.notEntered().isEmpty()).count();
            return new TopologyGraph.LoadBalancerCounts(entered, notEntered, missing, heldByTwo.size(),
                    (int) heldByTwo.values().stream().filter(t -> t).count());
        }

        private static boolean followable(InventoryRoute route) {
            return route.active().filter(a -> !a).isEmpty() && route.nextHop().isPresent()
                    && route.nextHopKind().filter(k -> !InventoryRoute.NEXT_HOP_IP.equals(k)).isEmpty();
        }

        /**
         * Two switches that report one group and one virtual address, one as active and the other as standby, share
         * that network: the pair's own complementary states are the corroboration. Any other combination (a third
         * claimant of either state, as with a second site using the same addresses) joins nothing here.
         */
        private static void joinHsrpPairs(List<Candidate> members, Components comps) {
            Map<String, List<Candidate>> byGroup = new TreeMap<>();
            for (Candidate c : members) {
                c.claim().ifPresent(claim -> byGroup.computeIfAbsent(c.host().hostText() + "|" + claim.group(),
                        k -> new ArrayList<>()).add(c));
            }
            for (List<Candidate> claimants : byGroup.values()) {
                List<Candidate> active = claimants.stream().filter(Candidate::active).toList();
                List<Candidate> standby = claimants.stream()
                        .filter(c -> TopologyInput.HSRP_STANDBY.equals(c.claim().orElseThrow().state())).toList();
                if (active.size() == 1 && standby.size() == 1) {
                    comps.union(active.get(0).nodeId(), standby.get(0).nodeId());
                }
            }
        }

        /**
         * Within one segment the virtual address belongs to the switch that says it is active. The others' claims are
         * not attached. Two active claimants, or none, keep every claim and mark the address disputed.
         */
        private List<Candidate> holders(List<Candidate> onSegment, String segmentId) {
            Map<String, List<Candidate>> claims = new TreeMap<>();
            onSegment.stream().filter(c -> c.claim().isPresent())
                    .forEach(c -> claims.computeIfAbsent(c.host().hostText(), k -> new ArrayList<>()).add(c));
            Set<Candidate> dropped = new java.util.HashSet<>();
            claims.forEach((host, claimants) -> {
                Set<String> active = new TreeSet<>();
                claimants.stream().filter(Candidate::active).forEach(c -> active.add(c.nodeId()));
                if (active.size() != 1) {
                    TopologyGraph.SegmentAddress address = new TopologyGraph.SegmentAddress(segmentId, host);
                    disputedAddresses.add(address);
                    disputedClaims.put(address, claimants.stream()
                            .map(c -> new TopologyGraph.Claim(c.nodeId(), c.active())).toList());
                    return;
                }
                for (Candidate c : claimants) {
                    if (!c.active()) {
                        dropped.add(c);
                        if (!active.contains(c.nodeId())) {
                            standbyGateways.add(new TopologyGraph.SegmentNode(segmentId, c.nodeId()));
                        }
                    }
                }
            });
            return dropped.isEmpty() ? onSegment : onSegment.stream().filter(c -> !dropped.contains(c)).toList();
        }

        /**
         * Cisco ASA: the inventory names interfaces by their configured name ({@code show ip address}), while routes,
         * access groups and the policy name them by {@code nameif}. An interface the device's stored configuration
         * table maps is renamed to its nameif, and the nameif is its zone (the ASA policy lookup's interface key). An
         * interface the table does not name, or a device without a table, keeps its inventory name and no zone: its
         * routes then name no interface of the node and the hop stays UNKNOWN, never a guessed match.
         */
        private TopologyInput.DeviceFacts withNameifs(TopologyInput.DeviceFacts device) {
            Map<String, String> nameifs = input.interfaceNames().get(device.deviceId());
            if (!TopologyInput.VENDOR_CISCO_ASA.equals(device.vendor()) || nameifs == null || nameifs.isEmpty()
                    || device.latestRun().isEmpty()) {
                return device;
            }
            InventoryRun run = device.latestRun().get();
            List<InventoryContext> contexts = new ArrayList<>();
            for (InventoryContext context : run.contexts()) {
                List<InventoryInterface> interfaces = new ArrayList<>();
                for (InventoryInterface i : context.interfaces()) {
                    String nameif = nameifs.get(i.name());
                    Optional<String> parent = i.parent().map(p -> nameifs.getOrDefault(p, p));
                    interfaces.add(nameif == null ? i : new InventoryInterface(i.interfaceId(), nameif, parent, i.kind(),
                            i.state(), i.addresses(), i.vlanId(), i.macAddress(), Optional.of(nameif), i.routingContext(),
                            i.evidenceGrade()));
                }
                contexts.add(new InventoryContext(context.context(), interfaces, context.routes()));
            }
            InventoryRun renamed = new InventoryRun(run.runId(), run.deviceId(), run.jobId(), run.collectedAt(),
                    run.contextCount(), contexts, run.haFacts(), run.virtualSystems(), run.gridMembers(), run.gridSummary(),
                    run.notCollected());
            return new TopologyInput.DeviceFacts(device.deviceId(), device.vendor(), device.hostname(),
                    device.clusterMemberRef(), Optional.of(renamed));
        }

        // ---- ACI fabrics: routing-only units, one node per VRF (ACI-nodes amendment 2026-12-24) --------------------

        /**
         * A VRF enters when something in it routes. Bridge domain gateways and L3Out interface addresses hold next
         * hops; their networks, the L3Out static routes and, as routes that never forward, the external networks and
         * other VRFs' shared networks feed the route lookup. A bridge domain with unicast routing off has no gateway.
         */
        private void buildFabric(FabricModel.Facts facts) {
            for (FabricModel.Vrf vrf : facts.vrfs().stream().sorted(Comparator.comparing(FabricModel.Vrf::key)).toList()) {
                if (vrf.gateways().isEmpty() && vrf.l3OutAddresses().isEmpty() && vrf.staticRoutes().isEmpty()) {
                    continue;
                }
                String nodeKey = "d:" + facts.deviceId() + "|" + vrf.key();
                String nodeId = id("tn-", "node|" + nodeKey);
                EnumSet<NodeFlag> flags = EnumSet.noneOf(NodeFlag.class);
                flags.addAll(facts.flags());
                Set<String> interfaceNames = new TreeSet<>();
                Map<String, Candidate> nodeCandidates = new TreeMap<>();
                Map<String, InventoryRoute> routes = new TreeMap<>();
                for (FabricModel.Gateway g : vrf.gateways()) {
                    if ("no".equals(g.routed())) {
                        continue;
                    }
                    Optional<Ipv4Prefix> network = Ipv4Prefix.parse(g.network());
                    if (network.isEmpty()) {
                        continue; // IPv6 is not used
                    }
                    Optional<Ipv4Prefix.HostAddress> host = Ipv4Prefix.parseHost(g.address())
                            .filter(h -> network.get().contains(h.host()));
                    if (!"yes".equals(g.routed()) || host.isEmpty()) {
                        fabricRoute(routes, nodeKey, network.get().toString(), Optional.empty(), Optional.empty(),
                                FABRIC_ROUTE_NOT_READ, Optional.empty());
                        flags.add(NodeFlag.FABRIC_EVIDENCE_INCOMPLETE);
                        continue;
                    }
                    interfaceNames.add(g.bridgeDomain());
                    fabricAttachment(nodeCandidates, nodeId, g.bridgeDomain(), host.get().host(), network.get());
                    fabricRoute(routes, nodeKey, network.get().toString(), Optional.empty(),
                            Optional.of(g.bridgeDomain()), InventoryRoute.PROTOCOL_CONNECTED,
                            Optional.of(InventoryRoute.NEXT_HOP_CONNECTED));
                }
                for (FabricModel.L3OutAddress a : vrf.l3OutAddresses()) {
                    if (a.address().contains(":")) {
                        continue;
                    }
                    Optional<Ipv4Prefix.HostAddress> host = Ipv4Prefix.parseHost(a.address());
                    Optional<Ipv4Prefix> network = host.flatMap(Ipv4Prefix.HostAddress::prefix);
                    if (network.isEmpty()) {
                        conflict(ConflictKind.ADDRESS_PREFIX_UNKNOWN, Optional.of(facts.deviceId()), Optional.empty(),
                                Optional.of(InventoryContext.PHYSICAL), Optional.empty(), Optional.empty(), List.of(nodeId));
                        flags.add(NodeFlag.FABRIC_EVIDENCE_INCOMPLETE);
                        continue;
                    }
                    interfaceNames.add(a.l3Out());
                    fabricAttachment(nodeCandidates, nodeId, a.l3Out(), host.get().host(), network.get());
                    fabricRoute(routes, nodeKey, network.get().toString(), Optional.empty(), Optional.of(a.l3Out()),
                            InventoryRoute.PROTOCOL_CONNECTED, Optional.of(InventoryRoute.NEXT_HOP_CONNECTED));
                }
                for (FabricModel.StaticRoute r : vrf.staticRoutes()) {
                    Optional<Ipv4Prefix> destination = Ipv4Prefix.parse(r.destination());
                    // Without every routing class a default route would take what an unread class may explain.
                    if (destination.isEmpty() || !vrf.routesRead() && destination.get().length() == 0) {
                        continue;
                    }
                    boolean toAddress = "IP".equals(r.kind()) && r.nextHop() != null && !r.nextHop().contains(":");
                    fabricRoute(routes, nodeKey, destination.get().toString(),
                            toAddress ? Optional.of(r.nextHop()) : Optional.empty(), Optional.of(r.l3Out()),
                            InventoryRoute.PROTOCOL_STATIC, toAddress ? Optional.of(InventoryRoute.NEXT_HOP_IP)
                                    : "DISCARD".equals(r.kind()) ? Optional.of(InventoryRoute.NEXT_HOP_DISCARD)
                                            : Optional.empty());
                }
                if (!vrf.routesRead()) {
                    flags.add(NodeFlag.FABRIC_EVIDENCE_INCOMPLETE);
                    fabricRoute(routes, nodeKey, "0.0.0.0/0", Optional.empty(), Optional.empty(), FABRIC_ROUTE_NOT_READ,
                            Optional.empty());
                }
                List<Ipv4Prefix> configured = routes.values().stream()
                        .map(r -> Ipv4Prefix.parse(r.destination()).orElseThrow()).toList();
                neverForwarding(routes, nodeKey, vrf.sharedElsewhere(), FABRIC_ROUTE_OTHER_VRF, configured);
                neverForwarding(routes, nodeKey, vrf.externalNetworks(), FABRIC_ROUTE_LEARNED_NOT_READ, configured);
                candidates.addAll(nodeCandidates.values());
                interfacesByNode.put(nodeId, interfaceNames);
                Node node = new Node(nodeId, NodeKind.FABRIC_VRF, FABRIC_VENDOR, Optional.empty(),
                        InventoryContext.PHYSICAL, Optional.of(vrf.label()),
                        List.of(new Member(facts.deviceId(), facts.name(), Optional.empty(), Optional.of(facts.stamp()),
                                Optional.of(facts.evidenceAt()))),
                        Optional.of(facts.deviceId()), flags, List.copyOf(routes.values()));
                nodesByKey.put(nodeKey, node);
                nodesById.put(nodeId, node);
                nodeKeyOf.put(nodeId, nodeKey);
                String enforcement = facts.vrfEnforcement(vrf.key());
                Set<String> l3Outs = new HashSet<>();
                vrf.l3OutAddresses().forEach(a -> l3Outs.add(a.l3Out()));
                vrf.staticRoutes().forEach(r -> l3Outs.add(r.l3Out()));
                Set<String> domains = new HashSet<>();
                vrf.gateways().forEach(g -> domains.add(g.bridgeDomain()));
                l3Outs.remove(null);
                domains.remove(null);
                fabricPolicies.put(nodeId,
                        new FabricModel.VrfPolicy(vrf.key(), enforcement, facts.policy(), domains, l3Outs));
            }
        }

        private void fabricAttachment(Map<String, Candidate> into, String nodeId, String interfaceName, long host,
                Ipv4Prefix network) {
            Candidate c = new Candidate(nodeId, interfaceName,
                    new Ipv4Prefix.HostAddress(host, Optional.of(network.length())), network,
                    InventoryAddress.ROLE_MEMBER, Optional.empty(), true, false,
                    Optional.of(InventoryInterface.GRADE_CONFIG_DERIVED));
            into.put(c.key(), c);
        }

        private void fabricRoute(Map<String, InventoryRoute> routes, String nodeKey, String destination,
                Optional<String> nextHop, Optional<String> interfaceName, String protocol, Optional<String> kind) {
            String key = destination + "|" + nextHop.orElse("") + "|" + interfaceName.orElse("") + "|" + protocol + "|"
                    + kind.orElse("");
            routes.put(key, new InventoryRoute(id("tr-", "route|" + nodeKey + "|" + key), destination, nextHop,
                    interfaceName, protocol, Optional.empty(), Optional.of(true), Optional.of(false), Optional.empty(),
                    kind));
        }

        /**
         * A network the fabric knows of and cannot forward: it wins the lookup over a shorter prefix, so that a default
         * route never takes it by guess. A configured route of the VRF (not a default) that covers it forwards it.
         */
        private void neverForwarding(Map<String, InventoryRoute> routes, String nodeKey, List<String> networks,
                String why, List<Ipv4Prefix> configured) {
            for (String text : networks) {
                Optional<Ipv4Prefix> network = Ipv4Prefix.parse(text);
                if (network.isEmpty()) {
                    continue;
                }
                Ipv4Prefix p = network.get();
                boolean covered = configured.stream().anyMatch(c -> p.length() == 0 ? c.length() == 0
                        : c.length() > 0 && c.contains(p));
                if (!covered) {
                    fabricRoute(routes, nodeKey, p.toString(), Optional.empty(), Optional.empty(), why, Optional.empty());
                }
            }
        }

        // ---- step 1/2: units, nodes, candidate attachments -------------------------------------------------------

        private void buildUnit(String unitKey, List<TopologyInput.DeviceFacts> group) {
            List<TopologyInput.DeviceFacts> collected = group.stream().filter(d -> d.latestRun().isPresent()).toList();
            if (collected.isEmpty()) {
                return;
            }
            boolean cluster = unitKey.startsWith("c:");
            String vendor = collected.get(0).vendor();
            boolean checkPoint = TopologyInput.VENDOR_CHECK_POINT.equals(vendor);
            Optional<String> clusterRef = cluster ? group.get(0).clusterMemberRef() : Optional.empty();

            Set<String> contexts = new TreeSet<>();
            collected.forEach(d -> d.latestRun().get().contexts().forEach(c -> contexts.add(c.context())));

            if (cluster) {
                clusterDisagreement(collected, contexts, checkPoint);
            }
            for (String context : contexts) {
                Optional<TopologyInput.DeviceFacts> routingMember = routingMember(cluster, collected, context);
                Set<String> tables = new TreeSet<>();
                if (checkPoint) {
                    tables.add(MAIN_TABLE);
                } else {
                    for (TopologyInput.DeviceFacts d : collected) {
                        contextOf(d, context).ifPresent(c -> {
                            c.routes().forEach(r -> r.routeTable().filter(t -> !t.isBlank()).ifPresent(tables::add));
                            c.interfaces().forEach(i -> i.routingContext().ifPresent(tables::add));
                        });
                    }
                }
                List<Optional<String>> nodeTables = tables.isEmpty() ? List.of(Optional.empty())
                        : tables.stream().map(Optional::of).toList();
                for (Optional<String> table : nodeTables) {
                    buildNode(unitKey, cluster, clusterRef, vendor, context, table, group, collected, routingMember,
                            tables.size());
                }
            }
        }

        private void buildNode(String unitKey, boolean cluster, Optional<String> clusterRef, String vendor, String context,
                Optional<String> table, List<TopologyInput.DeviceFacts> group, List<TopologyInput.DeviceFacts> collected,
                Optional<TopologyInput.DeviceFacts> routingMember, int tableCount) {
            boolean checkPoint = TopologyInput.VENDOR_CHECK_POINT.equals(vendor);
            String nodeKey = unitKey + "|" + context + "|" + table.orElse("");
            String nodeId = id("tn-", "node|" + nodeKey);
            EnumSet<NodeFlag> flags = EnumSet.noneOf(NodeFlag.class);
            if (cluster && (collected.size() < 2 || group.size() < 2)) {
                flags.add(NodeFlag.CLUSTER_UNCORROBORATED);
            }
            if (routingMember.isEmpty()) {
                flags.add(NodeFlag.ACTIVE_MEMBER_UNPROVEN);
            }
            if (cluster && disagreeingClusters.contains(unitKey)) {
                flags.add(NodeFlag.CLUSTER_MEMBERS_DISAGREE);
            }

            List<InventoryRoute> routes = routingMember.flatMap(m -> contextOf(m, context))
                    .map(c -> routesOf(c, table, checkPoint)).orElse(List.of());
            if (checkPoint) {
                boolean pbr = (routingMember.isPresent() ? List.of(routingMember.get()) : collected).stream()
                        .flatMap(d -> contextOf(d, context).stream()).flatMap(c -> c.routes().stream())
                        .anyMatch(r -> r.routeTable().filter(t -> !t.isBlank() && !NOT_PBR_TABLES.contains(t)).isPresent());
                if (pbr) {
                    flags.add(NodeFlag.PBR_PRESENT);
                }
            }
            if (cluster && routingMember.isPresent()) {
                Set<String> activeRoutes = canonicalRoutes(routes);
                for (TopologyInput.DeviceFacts peer : collected) {
                    if (peer.deviceId().equals(routingMember.get().deviceId())) {
                        continue;
                    }
                    Set<String> peerRoutes = contextOf(peer, context).map(c -> canonicalRoutes(routesOf(c, table, checkPoint)))
                            .orElse(Set.of());
                    if (!peerRoutes.equals(activeRoutes)) {
                        flags.add(NodeFlag.HA_ROUTE_DRIFT);
                        conflict(ConflictKind.HA_ROUTE_DRIFT, Optional.of(routingMember.get().deviceId()),
                                Optional.of(peer.deviceId()), Optional.of(context), Optional.empty(), Optional.empty(),
                                List.of(nodeId));
                    }
                }
            }

            List<Member> members = new ArrayList<>();
            for (TopologyInput.DeviceFacts d : group) {
                members.add(new Member(d.deviceId(), d.hostname(), d.latestRun().flatMap(r -> haRole(r, context)),
                        d.latestRun().map(InventoryRun::runId), d.latestRun().map(InventoryRun::collectedAt)));
            }

            Set<String> interfaceNames = new TreeSet<>();
            Map<String, Optional<String>> interfaceZones = new LinkedHashMap<>();
            Map<String, Candidate> nodeCandidates = new TreeMap<>();
            Map<String, Integer> managementMasks = checkPoint ? managementMasks(collected, context) : Map.of();
            Set<String> interfacesWithAddress = new TreeSet<>();
            Set<String> interfacesPrefixUnknown = new TreeSet<>();
            for (TopologyInput.DeviceFacts d : collected) {
                Optional<InventoryContext> ctx = contextOf(d, context);
                if (ctx.isEmpty()) {
                    continue;
                }
                for (InventoryInterface iface : ctx.get().interfaces()) {
                    if (!checkPoint && !belongsToTable(iface, table, tableCount)) {
                        if (iface.routingContext().isEmpty() && tableCount > 1) {
                            // Raised once per device and context (conflict ids are deduplicated).
                            conflict(ConflictKind.INTERFACE_WITHOUT_CONTEXT, Optional.of(d.deviceId()), Optional.empty(),
                                    Optional.of(context), Optional.empty(), Optional.empty(), List.of());
                        }
                        continue;
                    }
                    interfaceNames.add(iface.name());
                    interfaceZones.merge(iface.name(), iface.zone(), (a, b) -> a.equals(b) ? a : Optional.empty());
                    if (iface.evidenceGrade().filter(InventoryInterface.GRADE_CONFIG_DERIVED::equals).isPresent()) {
                        flags.add(NodeFlag.CONFIG_DERIVED_INTERFACES);
                    }
                    for (InventoryAddress address : iface.addresses()) {
                        if (cluster && InventoryAddress.FAMILY_IPV4.equals(address.family())
                                && InventoryAddress.ROLE_MEMBER.equals(address.role())) {
                            boolean active = routingMember.filter(m -> m.deviceId().equals(d.deviceId())).isPresent();
                            Ipv4Prefix.parseHost(address.address()).ifPresent(h -> memberAddresses
                                    .computeIfAbsent(nodeId, k -> new ArrayList<>())
                                    .add(new TopologyGraph.MemberAddress(iface.name(), h.hostText(), active)));
                        }
                        if (InventoryAddress.FAMILY_IPV4.equals(address.family())) {
                            interfacesWithAddress.add(iface.name());
                        }
                        if (!InventoryAddress.FAMILY_IPV4.equals(address.family()) || !attaches(cluster, checkPoint, address)) {
                            continue;
                        }
                        Optional<Ipv4Prefix.HostAddress> host = Ipv4Prefix.parseHost(address.address());
                        if (host.isEmpty()) {
                            continue;
                        }
                        String addressKey = nodeId + "|" + iface.name() + "|" + host.get().hostText();
                        Optional<Ipv4Prefix> prefix = host.get().prefix();
                        PrefixSource source = PrefixSource.ADDRESS;
                        if (prefix.isEmpty()) {
                            Optional<RouteNetworks.Found> routed = RouteNetworks.find(ctx.get(), iface.name(),
                                    host.get().hostText());
                            prefix = routed.flatMap(f -> Ipv4Prefix.parse(f.cidr()));
                            source = routed.filter(RouteNetworks.Found::withoutNextHop).isPresent()
                                    ? PrefixSource.ROUTE_WITHOUT_NEXT_HOP : PrefixSource.CONNECTED_ROUTE;
                        }
                        Integer managementLength = InventoryAddress.ROLE_CLUSTER_VIRTUAL.equals(address.role())
                                ? managementMasks.get(host.get().hostText()) : null;
                        if (prefix.isEmpty() && managementLength != null) {
                            prefix = Optional.of(new Ipv4Prefix(host.get().host(), managementLength));
                            source = PrefixSource.MANAGEMENT;
                        } else if (prefix.isPresent() && managementLength != null) {
                            managementAgrees.put(addressKey, prefix.get().length() == managementLength);
                        }
                        if (prefix.isEmpty()) {
                            prefixSources.put(addressKey, PrefixSource.UNKNOWN);
                            interfacesPrefixUnknown.add(iface.name());
                            conflict(ConflictKind.ADDRESS_PREFIX_UNKNOWN, Optional.of(d.deviceId()), Optional.empty(),
                                    Optional.of(context), Optional.empty(), Optional.empty(), List.of(nodeId));
                            continue;
                        }
                        prefixSources.put(addressKey, source);
                        boolean managementDerived = source == PrefixSource.MANAGEMENT;
                        boolean fromRouteWithoutNextHop = source == PrefixSource.ROUTE_WITHOUT_NEXT_HOP;
                        Ipv4Prefix.HostAddress withLength = new Ipv4Prefix.HostAddress(host.get().host(),
                                Optional.of(prefix.get().length()));
                        final Optional<Ipv4Prefix> bound = prefix;
                        boolean corroborated = !managementDerived && !fromRouteWithoutNextHop && ctx.get().routes().stream().anyMatch(r -> isConnected(r)
                                && r.interfaceName().filter(iface.name()::equals).isPresent()
                                && Ipv4Prefix.parse(r.destination()).filter(bound.get()::equals).isPresent());
                        boolean warp = checkPoint && iface.name().toLowerCase(Locale.ROOT).startsWith(WARP_PREFIX);
                        Optional<String> zone = TopologyInput.VENDOR_FORTINET.equals(vendor)
                                ? iface.zone().filter(z -> !z.isBlank()).or(() -> Optional.of(iface.name()))
                                : iface.zone();
                        Candidate c = new Candidate(nodeId, iface.name(), withLength, prefix.get(), address.role(),
                                zone, corroborated, warp,
                                managementDerived ? Optional.of(InventoryInterface.GRADE_MANAGEMENT_DERIVED) : iface.evidenceGrade());
                        if (managementDerived) {
                            flags.add(NodeFlag.MANAGEMENT_DERIVED_PREFIX);
                        }
                        nodeCandidates.merge(c.key(), c, (a, b) -> a.corroborated() ? a : b);
                    }
                }
            }
            candidates.addAll(nodeCandidates.values());
            interfacesByNode.put(nodeId, interfaceNames);
            interfaceZonesByNode.put(nodeId, interfaceZones);
            Node node = new Node(nodeId, cluster ? NodeKind.CLUSTER_UNIT : NodeKind.ROUTING_CONTEXT, vendor, clusterRef,
                    context, table, members, routingMember.map(TopologyInput.DeviceFacts::deviceId), flags, routes);
            nodesByKey.put(nodeKey, node);
            nodesById.put(nodeId, node);
            nodeKeyOf.put(nodeId, nodeKey);
            routeEvidence.put(nodeId, routeEvidence(cluster, checkPoint, context, table, tableCount, collected,
                    routingMember, routes, interfacesWithAddress, interfacesPrefixUnknown,
                    quietContext(vendor, context, group, collected)));
        }

        /**
         * What the unit's reads hold that does not reach its node: routes of another member, context or table, and
         * networks of addresses that are not attached. It only explains the map's counts; nothing is routed by it.
         */
        private static RouteGaps.Evidence routeEvidence(boolean cluster, boolean checkPoint, String context,
                Optional<String> table, int tableCount, List<TopologyInput.DeviceFacts> collected,
                Optional<TopologyInput.DeviceFacts> routingMember, List<InventoryRoute> routes,
                Set<String> interfacesWithAddress, Set<String> interfacesPrefixUnknown,
                Optional<RouteGaps.UnitReason> quiet) {
            Set<Ipv4Prefix> memberOnly = new TreeSet<>();
            Set<Ipv4Prefix> otherContext = new TreeSet<>();
            Set<Ipv4Prefix> noRouter = new TreeSet<>();
            Set<String> listed = new TreeSet<>();
            Set<String> tunnels = new TreeSet<>();
            Set<String> addressed = new TreeSet<>();
            for (TopologyInput.DeviceFacts d : collected) {
                contextOf(d, context).ifPresent(c -> c.interfaces().forEach(i -> {
                    listed.add(i.name());
                    if (InventoryInterface.KIND_TUNNEL.equals(i.kind())) {
                        tunnels.add(i.name());
                    }
                    if (i.addresses().stream().anyMatch(a -> InventoryAddress.FAMILY_IPV4.equals(a.family()))) {
                        addressed.add(i.name());
                    }
                }));
                for (InventoryContext ctx : d.latestRun().get().contexts()) {
                    for (InventoryInterface iface : ctx.interfaces()) {
                        boolean here = ctx.context().equals(context)
                                && (checkPoint || belongsToTable(iface, table, tableCount));
                        for (InventoryAddress address : iface.addresses()) {
                            if (!InventoryAddress.FAMILY_IPV4.equals(address.family())
                                    || here && attaches(cluster, checkPoint, address)) {
                                continue;
                            }
                            Optional<Ipv4Prefix> network = Ipv4Prefix.parseHost(address.address()).flatMap(h -> h.prefix()
                                    .or(() -> RouteNetworks.find(ctx, iface.name(), h.hostText())
                                            .flatMap(f -> Ipv4Prefix.parse(f.cidr()))));
                            if (network.isEmpty()) {
                                continue;
                            }
                            if (here) {
                                if (InventoryAddress.ROLE_MEMBER.equals(address.role())) {
                                    memberOnly.add(network.get());
                                }
                            } else if (ctx.context().equals(context) && iface.routingContext().isEmpty()) {
                                noRouter.add(network.get());
                            } else {
                                otherContext.add(network.get());
                            }
                        }
                    }
                }
            }
            return new RouteGaps.Evidence(
                    routes.isEmpty() ? Optional.of(whyNoRoutes(checkPoint, context, table, collected, routingMember,
                            !addressed.isEmpty(), quiet)) : Optional.empty(),
                    List.copyOf(memberOnly), List.copyOf(otherContext), List.copyOf(noRouter), interfacesWithAddress,
                    interfacesPrefixUnknown, listed,
                    tunnels.stream().filter(t -> !addressed.contains(t)).collect(java.util.stream.Collectors.toSet()),
                    connectedNetworks(routes));
        }

        private static RouteGaps.UnitReason whyNoRoutes(boolean checkPoint, String context, Optional<String> table,
                List<TopologyInput.DeviceFacts> collected, Optional<TopologyInput.DeviceFacts> routingMember,
                boolean contextHasAddress, Optional<RouteGaps.UnitReason> quiet) {
            boolean aMemberHoldsThem = collected.stream().anyMatch(d -> contextOf(d, context)
                    .filter(c -> !routesOf(c, table, checkPoint).isEmpty()).isPresent());
            if (aMemberHoldsThem) {
                return routingMember.isEmpty() ? RouteGaps.UnitReason.ACTIVE_MEMBER_NOT_PROVEN
                        : RouteGaps.UnitReason.ROUTES_ON_OTHER_MEMBER;
            }
            if (collected.stream().anyMatch(d -> contextOf(d, context).filter(c -> !c.routes().isEmpty()).isPresent())) {
                return RouteGaps.UnitReason.ROUTES_IN_OTHER_TABLE;
            }
            if (collected.stream().flatMap(d -> d.latestRun().get().contexts().stream()).allMatch(c -> c.routes().isEmpty())) {
                return RouteGaps.UnitReason.NO_ROUTE_READ;
            }
            return contextHasAddress ? quiet.orElse(RouteGaps.UnitReason.NO_ROUTE_FOR_CONTEXT)
                    : RouteGaps.UnitReason.NO_ADDRESS_IN_CONTEXT;
        }

        /**
         * Why a context with addresses has nothing to route, when the reads of every member say so. A member without a
         * read, or without an interface in the context, proves nothing.
         */
        private static Optional<RouteGaps.UnitReason> quietContext(String vendor, String context,
                List<TopologyInput.DeviceFacts> group, List<TopologyInput.DeviceFacts> collected) {
            if (collected.size() != group.size()) {
                return Optional.empty();
            }
            List<List<InventoryInterface>> reads = collected.stream()
                    .map(d -> contextOf(d, context).map(InventoryContext::interfaces).orElse(List.of())).toList();
            if (reads.stream().anyMatch(List::isEmpty)) {
                return Optional.empty();
            }
            if (reads.stream().flatMap(List::stream).allMatch(i -> InventoryInterface.STATE_DOWN.equals(i.state()))) {
                return Optional.of(RouteGaps.UnitReason.ALL_INTERFACES_DOWN);
            }
            boolean haOnly = TopologyInput.VENDOR_PALO_ALTO.equals(vendor) && reads.stream().flatMap(List::stream)
                    .filter(i -> !i.addresses().isEmpty()).allMatch(i -> PAN_HA_INTERFACE.matcher(i.name()).matches());
            return haOnly ? Optional.of(RouteGaps.UnitReason.HA_ADDRESS_ONLY) : Optional.empty();
        }

        private static Map<String, List<Ipv4Prefix>> connectedNetworks(List<InventoryRoute> routes) {
            Map<String, List<Ipv4Prefix>> out = new TreeMap<>();
            for (InventoryRoute r : routes) {
                if (isConnected(r) && r.interfaceName().isPresent()) {
                    Ipv4Prefix.parse(r.destination()).ifPresent(
                            p -> out.computeIfAbsent(r.interfaceName().get(), k -> new ArrayList<>()).add(p));
                }
            }
            return out;
        }

        /**
         * Stage 2 of the VSX VIP prefix decision: the recorded cluster_virtual IPv4 host set S of this unit and
         * context, matched against the management Virtual System objects by exact set equality. Exactly one equal
         * object (and one mask per address) gives address -> mask length; anything else gives nothing.
         */
        private Map<String, Integer> managementMasks(List<TopologyInput.DeviceFacts> collected, String context) {
            if (input.managementVs().isEmpty()) {
                return Map.of();
            }
            Set<String> recorded = new TreeSet<>();
            for (TopologyInput.DeviceFacts d : collected) {
                contextOf(d, context).ifPresent(c -> c.interfaces().forEach(i -> i.addresses().stream()
                        .filter(a -> InventoryAddress.FAMILY_IPV4.equals(a.family())
                                && InventoryAddress.ROLE_CLUSTER_VIRTUAL.equals(a.role()))
                        .map(a -> Ipv4Prefix.parseHost(a.address()).map(Ipv4Prefix.HostAddress::hostText))
                        .forEach(h -> recorded.add(h.orElse("")))));
            }
            if (recorded.isEmpty() || recorded.contains("")) {
                return Map.of();
            }
            Map<String, Integer> masks = null;
            int matches = 0;
            for (TopologyInput.ManagementVs vs : input.managementVs()) {
                Map<String, Integer> byAddress = new TreeMap<>();
                boolean conflicting = false;
                for (String entry : vs.addresses()) {
                    Optional<Ipv4Prefix.HostAddress> parsed = Ipv4Prefix.parseHost(entry);
                    if (parsed.isEmpty() || parsed.get().length().isEmpty()) {
                        conflicting = true;
                        break;
                    }
                    Integer previous = byAddress.put(parsed.get().hostText(), parsed.get().length().get());
                    conflicting |= previous != null && !previous.equals(parsed.get().length().get());
                }
                if (!conflicting && byAddress.keySet().equals(recorded)) {
                    matches++;
                    masks = byAddress;
                } else if (conflicting && vs.addresses().stream().map(e -> Ipv4Prefix.parseHost(e)
                        .map(Ipv4Prefix.HostAddress::hostText).orElse("")).collect(java.util.stream.Collectors.toSet())
                        .equals(recorded)) {
                    matches++; // same address set but not a single mask per address: ambiguous, never binds
                    masks = null;
                }
            }
            return matches == 1 && masks != null ? masks : Map.of();
        }

        private final Set<String> disagreeingClusters = new TreeSet<>();

        /** Members of one enrolled cluster that report no cluster, or Check Point members whose VIP sets differ. */
        private void clusterDisagreement(List<TopologyInput.DeviceFacts> collected, Set<String> contexts, boolean checkPoint) {
            String unitKey = "c:" + collected.get(0).clusterMemberRef().orElseThrow();
            for (TopologyInput.DeviceFacts d : collected) {
                boolean standalone = d.latestRun().get().haFacts().stream()
                        .anyMatch(f -> InventoryContext.PHYSICAL.equals(f.context())
                                && "STANDALONE".equalsIgnoreCase(f.role().strip()));
                if (standalone) {
                    disagreeingClusters.add(unitKey);
                    conflict(ConflictKind.CLUSTER_MEMBERS_DISAGREE, Optional.of(d.deviceId()), Optional.empty(),
                            Optional.of(InventoryContext.PHYSICAL), Optional.empty(), Optional.empty(), List.of());
                }
            }
            if (!checkPoint || collected.size() < 2) {
                return;
            }
            for (String context : contexts) {
                TopologyInput.DeviceFacts first = collected.get(0);
                Set<String> baseline = vips(first, context);
                for (TopologyInput.DeviceFacts other : collected.subList(1, collected.size())) {
                    if (!vips(other, context).equals(baseline)) {
                        disagreeingClusters.add(unitKey);
                        conflict(ConflictKind.CLUSTER_MEMBERS_DISAGREE, Optional.of(first.deviceId()),
                                Optional.of(other.deviceId()), Optional.of(context), Optional.empty(), Optional.empty(),
                                List.of());
                    }
                }
            }
        }

        private static Set<String> vips(TopologyInput.DeviceFacts d, String context) {
            Set<String> out = new TreeSet<>();
            contextOf(d, context).ifPresent(c -> c.interfaces().forEach(i -> i.addresses().stream()
                    .filter(a -> InventoryAddress.ROLE_CLUSTER_VIRTUAL.equals(a.role()))
                    .forEach(a -> out.add(i.name() + "|" + Ipv4Prefix.parseHost(a.address())
                            .map(Ipv4Prefix.HostAddress::hostText).orElse(a.address())))));
            return out;
        }

        /** A standalone unit routes on its own tables; a cluster unit on its single provable ACTIVE/PRIMARY member. */
        private static Optional<TopologyInput.DeviceFacts> routingMember(boolean cluster,
                List<TopologyInput.DeviceFacts> collected, String context) {
            if (!cluster) {
                return Optional.of(collected.get(0));
            }
            List<TopologyInput.DeviceFacts> active = collected.stream()
                    .filter(d -> haFact(d.latestRun().get(), context)
                            .filter(f -> f.clusterMode().filter(m -> "a-a".equalsIgnoreCase(m.strip())).isEmpty())
                            .map(InventoryHaFact::role).filter(TopologyBuilder::isActiveRole).isPresent())
                    .toList();
            return active.size() == 1 ? Optional.of(active.get(0)) : Optional.empty();
        }

        /** The context's own HA fact (VSX per-VS), else the physical one; empty = UNKNOWN. */
        private static Optional<InventoryHaFact> haFact(InventoryRun run, String context) {
            return run.haFacts().stream().filter(f -> f.context().equals(context)).findFirst()
                    .or(() -> run.haFacts().stream().filter(f -> InventoryContext.PHYSICAL.equals(f.context())).findFirst());
        }

        private static Optional<String> haRole(InventoryRun run, String context) {
            return haFact(run, context).map(InventoryHaFact::role);
        }

        private static boolean attaches(boolean cluster, boolean checkPoint, InventoryAddress address) {
            if (cluster && checkPoint) {
                return InventoryAddress.ROLE_CLUSTER_VIRTUAL.equals(address.role());
            }
            return InventoryAddress.ROLE_MEMBER.equals(address.role())
                    || InventoryAddress.ROLE_CLUSTER_VIRTUAL.equals(address.role()) && checkPoint;
        }

        private static boolean belongsToTable(InventoryInterface iface, Optional<String> table, int tableCount) {
            if (iface.routingContext().isPresent()) {
                return iface.routingContext().equals(table);
            }
            // No virtual router recorded: attachable only when the context has a single routing instance.
            return tableCount <= 1;
        }

        private static List<InventoryRoute> routesOf(InventoryContext context, Optional<String> table, boolean checkPoint) {
            return context.routes().stream().filter(r -> checkPoint
                    ? r.routeTable().filter(t -> !t.isBlank()).map(MAIN_TABLE::equals).orElse(true)
                    : table.isEmpty() || r.routeTable().equals(table)).toList();
        }

        private static Set<String> canonicalRoutes(List<InventoryRoute> routes) {
            Set<String> out = new TreeSet<>();
            for (InventoryRoute r : routes) {
                if (r.active().filter(a -> !a).isPresent()) {
                    continue;
                }
                String destination = Ipv4Prefix.parse(r.destination()).map(Ipv4Prefix::toString).orElse(r.destination());
                out.add(destination + "|" + r.nextHop().map(String::strip).orElse("") + "|"
                        + r.interfaceName().map(String::strip).orElse(""));
            }
            return out;
        }

        private static boolean isConnected(InventoryRoute r) {
            return InventoryRoute.PROTOCOL_CONNECTED.equals(r.protocol())
                    || r.nextHopKind().filter(InventoryRoute.NEXT_HOP_CONNECTED::equals).isPresent();
        }

        /** The single connected route on this interface in this context whose network contains the address (G5). */
        private static Optional<Ipv4Prefix> connectedPrefix(InventoryContext context, String interfaceName, long host) {
            Set<Ipv4Prefix> found = new TreeSet<>();
            for (InventoryRoute r : context.routes()) {
                if (isConnected(r) && r.interfaceName().filter(interfaceName::equals).isPresent()) {
                    Ipv4Prefix.parse(r.destination()).filter(p -> p.contains(host) && p.length() < 32).ifPresent(found::add);
                }
            }
            return found.size() == 1 ? Optional.of(found.iterator().next()) : Optional.empty();
        }

        private static Optional<InventoryContext> contextOf(TopologyInput.DeviceFacts d, String context) {
            return d.latestRun().flatMap(r -> r.contexts().stream().filter(c -> c.context().equals(context)).findFirst());
        }

        // ---- step 3/5: segments and overrides ------------------------------------------------------------------

        /** Union-find over node ids, scoped to one prefix. */
        private static final class Components {
            private final Map<String, String> parent = new TreeMap<>();

            void add(String n) {
                parent.putIfAbsent(n, n);
            }

            String find(String n) {
                String p = parent.get(n);
                if (p.equals(n)) {
                    return n;
                }
                String root = find(p);
                parent.put(n, root);
                return root;
            }

            void union(String a, String b) {
                String ra = find(a);
                String rb = find(b);
                if (!ra.equals(rb)) {
                    if (ra.compareTo(rb) < 0) {
                        parent.put(rb, ra);
                    } else {
                        parent.put(ra, rb);
                    }
                }
            }
        }

        private record Endpoint(String nodeId, String interfaceName) {
        }

        private record PlannedOverride(TopologyLinkOverride override, Endpoint a, Endpoint b) {
        }

        private void buildSegments(List<Segment> segments, List<Attachment> attachments, List<OverrideResult> results) {
            // Resolve every active override's ends first; an unmatched override is reported and changes nothing.
            List<PlannedOverride> planned = new ArrayList<>();
            List<TopologyLinkOverride> active = input.overrides().stream().filter(TopologyLinkOverride::active)
                    .sorted(Comparator.comparing(TopologyLinkOverride::overrideId)).toList();
            for (TopologyLinkOverride o : active) {
                if (o.orphaned()) {
                    noMatch(results, o, NoMatchReason.DEVICE_REMOVED);
                    continue;
                }
                String aInterface = overrideInterfaceName(o.aDeviceId().orElseThrow(), o.aInterfaceName());
                String bInterface = overrideInterfaceName(o.bDeviceId().orElseThrow(), o.bInterfaceName());
                List<String> aNodes = endpointNodes(o.aDeviceId().orElseThrow(), o.aContext(), aInterface);
                List<String> bNodes = endpointNodes(o.bDeviceId().orElseThrow(), o.bContext(), bInterface);
                if (aNodes.isEmpty() || bNodes.isEmpty()) {
                    noMatch(results, o, NoMatchReason.ENDPOINT_NOT_FOUND);
                } else if (aNodes.size() > 1 || bNodes.size() > 1) {
                    noMatch(results, o, NoMatchReason.ENDPOINT_AMBIGUOUS);
                } else if (aNodes.get(0).equals(bNodes.get(0))) {
                    noMatch(results, o, NoMatchReason.SAME_NODE);
                } else {
                    planned.add(new PlannedOverride(o, new Endpoint(aNodes.get(0), aInterface),
                            new Endpoint(bNodes.get(0), bInterface)));
                }
            }

            Map<Ipv4Prefix, List<Candidate>> byPrefix = new TreeMap<>();
            List<Candidate> warps = new ArrayList<>();
            for (Candidate c : candidates) {
                (c.warp() ? warps : byPrefix.computeIfAbsent(c.prefix(), k -> new ArrayList<>())).add(c);
            }
            Map<String, OverrideStatus> statuses = new TreeMap<>();
            Map<String, String> segmentOfCandidate = new LinkedHashMap<>();

            for (Map.Entry<Ipv4Prefix, List<Candidate>> group : byPrefix.entrySet()) {
                Ipv4Prefix prefix = group.getKey();
                List<Candidate> members = group.getValue();
                Set<String> nodes = new TreeSet<>(byNodeKey);
                members.forEach(c -> nodes.add(c.nodeId()));
                Components comps = new Components();
                nodes.forEach(comps::add);
                List<String> nodeList = List.copyOf(nodes);
                // Fabric VRFs are left out of the joins between devices: two of them on one network are two networks.
                List<String> fabric = nodeList.stream().filter(this::fabricVrf).toList();
                List<String> devicesHere = nodeList.stream().filter(n -> !fabricVrf(n)).toList();
                if (prefix.globallyReachable()) {
                    List<String> joined = fabric.size() > 1 ? devicesHere : nodeList;
                    joined.forEach(n -> comps.union(joined.get(0), n));
                } else {
                    for (int i = 0; i < devicesHere.size(); i++) {
                        for (int j = i + 1; j < devicesHere.size(); j++) {
                            if (corroborated(devicesHere.get(i), devicesHere.get(j), members)) {
                                comps.union(devicesHere.get(i), devicesHere.get(j));
                            }
                        }
                    }
                }
                List<String> refused = List.of();
                if (!prefix.globallyReachable()) {
                    joinHsrpPairs(members, comps);
                    if (fabric.size() == 1) {
                        refused = joinFabric(fabric.get(0), devicesHere, members, comps);
                    }
                }
                Map<String, String> segmentOfNode = new TreeMap<>();
                int componentsBefore = (int) nodes.stream().map(comps::find).distinct().count();
                Set<List<String>> declaredApart = new TreeSet<>(Comparator.comparing(Object::toString));
                Set<String> touching = new TreeSet<>();
                for (PlannedOverride p : planned) {
                    boolean aHere = members.stream().anyMatch(c -> c.nodeId().equals(p.a().nodeId())
                            && c.interfaceName().equals(p.a().interfaceName()));
                    boolean bHere = members.stream().anyMatch(c -> c.nodeId().equals(p.b().nodeId())
                            && c.interfaceName().equals(p.b().interfaceName()));
                    if (!aHere || !bHere) {
                        continue;
                    }
                    String id = p.override().overrideId();
                    touching.add(id);
                    if (TopologyLinkOverride.ACTION_FORCE_LINK.equals(p.override().action())) {
                        boolean already = comps.find(p.a().nodeId()).equals(comps.find(p.b().nodeId()));
                        comps.union(p.a().nodeId(), p.b().nodeId());
                        statuses.put(id, already ? OverrideStatus.NO_EFFECT : OverrideStatus.APPLIED);
                    } else {
                        declaredApart.add(List.of(p.a().nodeId(), p.b().nodeId()));
                        statuses.put(id, OverrideStatus.NO_EFFECT);
                    }
                }
                // SUPPRESS_LINK: the b end leaves a component it shares with the a end.
                Set<String> isolated = new TreeSet<>();
                for (PlannedOverride p : planned) {
                    if (TopologyLinkOverride.ACTION_SUPPRESS_LINK.equals(p.override().action())
                            && declaredApart.contains(List.of(p.a().nodeId(), p.b().nodeId()))
                            && comps.find(p.a().nodeId()).equals(comps.find(p.b().nodeId()))) {
                        isolated.add(p.b().nodeId());
                        statuses.put(p.override().overrideId(), OverrideStatus.APPLIED);
                    }
                }
                Map<String, List<String>> componentNodes = new TreeMap<>();
                for (String n : nodes) {
                    String root = isolated.contains(n) ? "iso|" + n : comps.find(n);
                    componentNodes.computeIfAbsent(root, k -> new ArrayList<>()).add(n);
                }
                if (!prefix.globallyReachable() && componentsBefore > 1) {
                    boolean resolved = componentNodes.size() == 1 || allPairsDeclaredApart(componentNodes, declaredApart);
                    conflict(ConflictKind.DUPLICATE_PRIVATE_PREFIX, firstMember(nodeList.get(0)),
                            firstMember(nodeList.get(1)), Optional.empty(), Optional.of(prefix),
                            resolved ? touching.stream().findFirst() : Optional.empty(),
                            nodeList, resolved ? Resolution.OVERRIDDEN : Resolution.OPEN);
                }
                for (List<String> componentMembers : componentNodes.values()) {
                    SegmentKind kind = componentMembers.size() == 1 ? SegmentKind.STUB
                            : componentMembers.size() == 2 && prefix.pointToPoint() ? SegmentKind.POINT_TO_POINT
                            : SegmentKind.SHARED;
                    String segmentId = id("ts-", "segment|" + prefix + "|" + String.join(",", componentMembers));
                    segments.add(new Segment(segmentId, Optional.of(prefix), kind, Optional.empty()));
                    componentMembers.forEach(n -> segmentOfNode.put(n, segmentId));
                    Map<String, String> hostOwner = new TreeMap<>();
                    for (Candidate c : holders(members.stream().filter(m -> componentMembers.contains(m.nodeId())).toList(),
                            segmentId)) {
                        segmentOfCandidate.put(c.key(), segmentId);
                        attachments.add(toAttachment(c, segmentId));
                        String owner = hostOwner.putIfAbsent(c.host().hostText(), c.nodeId());
                        if (owner != null && !owner.equals(c.nodeId())) {
                            conflict(ConflictKind.DUPLICATE_ADDRESS, firstMember(owner), firstMember(c.nodeId()),
                                    Optional.empty(), Optional.of(prefix), Optional.empty(), List.of(owner, c.nodeId()));
                        }
                    }
                }
                if (!refused.isEmpty()) {
                    Map<String, String> devices = new TreeMap<>();
                    refused.forEach(n -> devices.put(n, segmentOfNode.get(n)));
                    heldApart.add(new TopologyGraph.HeldApart(fabric.get(0), segmentOfNode.get(fabric.get(0)), devices));
                }
            }

            for (Candidate c : warps) {
                String segmentId = id("ts-", "warp|" + c.key());
                segments.add(new Segment(segmentId, Optional.of(c.prefix()), SegmentKind.VSX_WARP, Optional.empty()));
                attachments.add(toAttachment(c, segmentId));
                segmentOfCandidate.put(c.key(), segmentId);
            }

            // FORCE_LINK whose ends are not on one prefix: a declared (manual) segment between the two ends.
            for (PlannedOverride p : planned) {
                String id = p.override().overrideId();
                if (statuses.containsKey(id)) {
                    continue;
                }
                if (TopologyLinkOverride.ACTION_SUPPRESS_LINK.equals(p.override().action())) {
                    statuses.put(id, OverrideStatus.NO_EFFECT);
                    continue;
                }
                Optional<Ipv4Prefix> assumed = p.override().assumedSubnet().flatMap(Ipv4Prefix::parse);
                String segmentId = id("ts-", "manual|" + id);
                segments.add(new Segment(segmentId, assumed, SegmentKind.MANUAL, Optional.of(id)));
                for (Endpoint e : List.of(p.a(), p.b())) {
                    attachments.add(new Attachment(id("ta-", "manual|" + id + "|" + e.nodeId()), e.nodeId(), segmentId,
                            Optional.of(e.interfaceName()), Optional.empty(), Optional.empty(),
                            manualZone(e.nodeId(), e.interfaceName()), false,
                            Attachment.Source.OVERRIDE, Optional.empty()));
                }
                statuses.put(id, OverrideStatus.APPLIED);
            }
            statuses.forEach((id, status) -> results.add(new OverrideResult(id, status, Optional.empty())));
        }

        private boolean fabricVrf(String nodeId) {
            return nodesById.get(nodeId).kind() == NodeKind.FABRIC_VRF;
        }

        /**
         * The fabric joins the devices a route corroborates it with -- unless the joined network would then hold one
         * address twice, which makes them duplicates of each other: then it joins none of them.
         *
         * @return the corroborated devices it did not join for that reason; empty when it joined
         */
        private List<String> joinFabric(String fabric, List<String> devicesHere, List<Candidate> members, Components comps) {
            List<String> linked = devicesHere.stream().filter(n -> corroborated(fabric, n, members)).toList();
            Set<String> roots = new TreeSet<>();
            linked.forEach(n -> roots.add(comps.find(n)));
            roots.add(comps.find(fabric));
            Map<String, String> holder = new TreeMap<>();
            for (Candidate c : members) {
                if (roots.contains(comps.find(c.nodeId()))) {
                    String other = holder.putIfAbsent(c.host().hostText(), c.nodeId());
                    if (other != null && !other.equals(c.nodeId()) && c.claim().isEmpty()) {
                        return linked;
                    }
                }
            }
            linked.forEach(n -> comps.union(fabric, n));
            return List.of();
        }

        private static boolean allPairsDeclaredApart(Map<String, List<String>> componentNodes, Set<List<String>> apart) {
            List<List<String>> comps = List.copyOf(componentNodes.values());
            for (int i = 0; i < comps.size(); i++) {
                for (int j = i + 1; j < comps.size(); j++) {
                    boolean declared = false;
                    for (String a : comps.get(i)) {
                        for (String b : comps.get(j)) {
                            declared |= apart.contains(List.of(a, b)) || apart.contains(List.of(b, a));
                        }
                    }
                    if (!declared) {
                        return false;
                    }
                }
            }
            return true;
        }

        /** A route on one node whose next hop is exactly the other node's address on this prefix (either way). */
        private boolean corroborated(String a, String b, List<Candidate> members) {
            return pointsAt(a, b, members) || pointsAt(b, a, members);
        }

        private final Map<String, Set<String>> nextHopHosts = new LinkedHashMap<>();

        private boolean pointsAt(String from, String to, List<Candidate> members) {
            Set<String> hops = nextHopHosts.computeIfAbsent(from, n -> {
                Set<String> out = new TreeSet<>();
                nodesById.get(n).routes().stream().filter(r -> r.active().orElse(true))
                        .map(InventoryRoute::nextHop).flatMap(Optional::stream)
                        .map(Ipv4Prefix::parseHost).flatMap(Optional::stream)
                        .forEach(h -> out.add(h.hostText()));
                return out;
            });
            return members.stream().anyMatch(c -> c.nodeId().equals(to) && hops.contains(c.host().hostText()));
        }

        private Attachment toAttachment(Candidate c, String segmentId) {
            return new Attachment(id("ta-", "attachment|" + c.key()), c.nodeId(), segmentId, Optional.of(c.interfaceName()),
                    Optional.of(c.host().hostText() + "/" + c.prefix().length()), Optional.of(c.role()), c.zone(),
                    c.corroborated(), Attachment.Source.INVENTORY, c.grade());
        }

        private String overrideInterfaceName(String deviceId, String interfaceName) {
            Map<String, String> nameifs = input.interfaceNames().get(deviceId);
            if (nameifs == null || nameifs.isEmpty()) {
                return interfaceName;
            }
            return nameifs.getOrDefault(interfaceName, interfaceName);
        }

        private Optional<String> manualZone(String nodeId, String interfaceName) {
            Node n = nodesById.get(nodeId);
            if (n == null || !TopologyInput.VENDOR_CISCO_ASA.equals(n.vendor())) {
                return Optional.empty();
            }
            return interfaceZonesByNode.getOrDefault(nodeId, Map.of()).getOrDefault(interfaceName, Optional.empty());
        }

        private List<String> endpointNodes(String deviceId, String context, String interfaceName) {
            List<String> out = new ArrayList<>();
            for (Node n : nodesById.values()) {
                if (n.context().equals(context) && n.members().stream().anyMatch(m -> m.deviceId().equals(deviceId))
                        && interfacesByNode.getOrDefault(n.nodeId(), Set.of()).contains(interfaceName)) {
                    out.add(n.nodeId());
                }
            }
            return out;
        }

        private void noMatch(List<OverrideResult> results, TopologyLinkOverride o, NoMatchReason reason) {
            results.add(new OverrideResult(o.overrideId(), OverrideStatus.NO_MATCH, Optional.of(reason)));
            conflict(ConflictKind.OVERRIDE_NO_MATCH, o.aDeviceId(), o.bDeviceId(), Optional.empty(), Optional.empty(),
                    Optional.of(o.overrideId()), List.of());
        }

        private Optional<String> firstMember(String nodeId) {
            Node n = nodesById.get(nodeId);
            return n == null ? Optional.empty()
                    : n.activeMemberDeviceId().or(() -> n.members().stream().map(Member::deviceId).findFirst());
        }

        /** Unequal overlapping prefixes on different units (e.g. a /24 and a /25): a conflict, never a link. */
        private void detectOverlaps(List<Segment> segments, List<Attachment> attachments) {
            Map<Ipv4Prefix, Set<String>> nodesByPrefix = new TreeMap<>();
            Map<String, Segment> byId = new LinkedHashMap<>();
            segments.forEach(s -> byId.put(s.segmentId(), s));
            for (Attachment a : attachments) {
                Segment s = byId.get(a.segmentId());
                if (s.kind() == SegmentKind.VSX_WARP || s.kind() == SegmentKind.MANUAL || s.network().isEmpty()
                        || s.network().get().length() == 32) {
                    continue;
                }
                nodesByPrefix.computeIfAbsent(s.network().get(), k -> new TreeSet<>(byNodeKey)).add(a.nodeId());
            }
            List<Ipv4Prefix> open = new ArrayList<>();
            for (Ipv4Prefix p : nodesByPrefix.keySet()) {
                open.removeIf(q -> !q.contains(p));
                for (Ipv4Prefix outer : open) {
                    Set<String> outerNodes = nodesByPrefix.get(outer);
                    Set<String> innerNodes = nodesByPrefix.get(p);
                    // One conflict per pair of prefixes, naming the first pair of different units (bounded output).
                    pairs:
                    for (String o : outerNodes) {
                        for (String i : innerNodes) {
                            if (!o.equals(i)) {
                                conflict(ConflictKind.OVERLAPPING_PREFIX, firstMember(o), firstMember(i), Optional.empty(),
                                        Optional.of(outer), Optional.empty(), List.of(o, i));
                                break pairs;
                            }
                        }
                    }
                }
                open.add(p);
            }
        }

        // ---- step 6: next hops and clouds ------------------------------------------------------------------------

        private void resolveNextHops(List<Segment> segments, List<Attachment> attachments,
                List<TopologyGraph.NextHopEdge> edges) {
            Map<String, Segment> segmentById = new LinkedHashMap<>();
            segments.forEach(s -> segmentById.put(s.segmentId(), s));
            Map<String, String> cloudOfSegment = new TreeMap<>();
            for (Segment s : segments) {
                if (s.kind() == SegmentKind.VSX_WARP) {
                    cloudOfSegment.put(s.segmentId(), cloud(s, attachments, EnumSet.of(NodeFlag.VSX_WARP_CLOUD)));
                }
            }
            // Holders never change below: a cloud carries no address, so one index serves the whole pass.
            NextHopResolver resolver = new NextHopResolver(List.copyOf(nodesById.values()), segments, attachments,
                    disputedAddresses);
            List<Node> routing = nodesById.values().stream().filter(n -> n.kind() != NodeKind.CLOUD)
                    .sorted(Comparator.comparing(Node::nodeId)).toList();
            Map<String, Integer> edgeCounts = new TreeMap<>();
            for (Node node : routing) {
                boolean unreachable = false;
                Set<String> ambiguous = new TreeSet<>();
                for (InventoryRoute route : node.routes()) {
                    if (!followable(route)) {
                        continue;
                    }
                    TopologyGraph.NextHop hop = resolver.resolve(node.nodeId(), route.interfaceName(), route.nextHop().get());
                    Optional<TopologyGraph.LoadBalancerPair> both = answeredBy(hop, route.nextHop().get());
                    if (hop instanceof TopologyGraph.NextHop.Ambiguous held && twoLoadBalancers(held.nodeIds())) {
                        // One per (network, address): the same next hop named by many routes is counted once.
                        heldByTwo.put(held.segmentId() + "|" + route.nextHop().get().strip(), both.isPresent());
                    }
                    if (both.isPresent()) {
                        // Held by a pair: the route reaches both units, and nothing about it is ambiguous.
                        String segmentId = ((TopologyGraph.NextHop.Ambiguous) hop).segmentId();
                        for (String to : List.of(both.get().leadNodeId(), both.get().otherNodeId())) {
                            edgeCounts.merge(node.nodeId() + "|" + segmentId + "|" + to, 1, Integer::sum);
                        }
                        continue;
                    }
                    switch (hop) {
                        case TopologyGraph.NextHop.ToNode to ->
                            edgeCounts.merge(node.nodeId() + "|" + to.segmentId() + "|" + to.nodeId(), 1, Integer::sum);
                        case TopologyGraph.NextHop.ToCloud to ->
                            edgeCounts.merge(node.nodeId() + "|" + to.segmentId() + "|" + to.cloudNodeId(), 1, Integer::sum);
                        case TopologyGraph.NextHop.Unheld unheld -> {
                            String cloudId = cloudOfSegment.computeIfAbsent(unheld.segmentId(),
                                    k -> cloud(segmentById.get(k), attachments, EnumSet.noneOf(NodeFlag.class)));
                            edgeCounts.merge(node.nodeId() + "|" + unheld.segmentId() + "|" + cloudId, 1, Integer::sum);
                        }
                        case TopologyGraph.NextHop.Ambiguous amb -> ambiguous.add(amb.segmentId());
                        case TopologyGraph.NextHop.Unreachable u -> unreachable = true;
                    }
                }
                if (unreachable) {
                    conflict(ConflictKind.NEXT_HOP_UNREACHABLE, firstMember(node.nodeId()), Optional.empty(),
                            Optional.of(node.context()), Optional.empty(), Optional.empty(), List.of(node.nodeId()));
                }
                for (String segmentId : ambiguous) {
                    conflict(ConflictKind.NEXT_HOP_AMBIGUOUS, firstMember(node.nodeId()), Optional.empty(),
                            Optional.of(node.context()), segmentById.get(segmentId).network(), Optional.empty(),
                            List.of(node.nodeId()));
                }
            }
            edgeCounts.forEach((key, count) -> {
                String[] parts = key.split("\\|");
                edges.add(new TopologyGraph.NextHopEdge(parts[0], parts[1], parts[2], count));
            });
        }

        private boolean twoLoadBalancers(List<String> nodeIds) {
            return nodeIds.size() == 2 && nodeIds.stream().allMatch(n -> nodesById.get(n).kind() == NodeKind.LOAD_BALANCER);
        }

        private Optional<TopologyGraph.LoadBalancerPair> answeredBy(TopologyGraph.NextHop hop, String address) {
            if (!(hop instanceof TopologyGraph.NextHop.Ambiguous ambiguous) || ambiguous.nodeIds().size() != 2) {
                return Optional.empty();
            }
            Optional<String> host = Ipv4Prefix.parseHost(address).map(Ipv4Prefix.HostAddress::hostText);
            return pairs.stream()
                    .filter(p -> ambiguous.nodeIds().contains(p.leadNodeId()) && ambiguous.nodeIds().contains(p.otherNodeId())
                            && host.filter(p.sharedAddresses()::contains).isPresent())
                    .findFirst();
        }

        /** One cloud node per segment: an unknown device (or a VSX virtual switch) the estate does not enrol. */
        private String cloud(Segment segment, List<Attachment> attachments, EnumSet<NodeFlag> flags) {
            String nodeId = id("tn-", "cloud|" + segment.segmentId());
            nodesById.put(nodeId, new Node(nodeId, NodeKind.CLOUD, "unknown", Optional.empty(), "", Optional.empty(),
                    List.of(), Optional.empty(), flags, List.of()));
            attachments.add(new Attachment(id("ta-", "cloud|" + segment.segmentId()), nodeId, segment.segmentId(),
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), false,
                    Attachment.Source.INVENTORY, Optional.empty()));
            return nodeId;
        }

        // ---- conflicts and fingerprints --------------------------------------------------------------------------

        private void conflict(ConflictKind kind, Optional<String> device, Optional<String> peer, Optional<String> context,
                Optional<Ipv4Prefix> network, Optional<String> overrideId, List<String> nodeIds) {
            conflict(kind, device, peer, context, network, overrideId, nodeIds, Resolution.OPEN);
        }

        private void conflict(ConflictKind kind, Optional<String> device, Optional<String> peer, Optional<String> context,
                Optional<Ipv4Prefix> network, Optional<String> overrideId, List<String> nodeIds, Resolution resolution) {
            String key = "conflict|" + kind + "|" + device.orElse("") + "|" + peer.orElse("") + "|" + context.orElse("")
                    + "|" + network.map(Ipv4Prefix::toString).orElse("") + "|" + overrideId.orElse("") + "|"
                    + String.join(",", nodeIds);
            String conflictId = id("tc-", key);
            if (conflictIds.add(conflictId)) {
                conflicts.add(new Conflict(conflictId, kind, device, peer, context, network, overrideId, nodeIds,
                        resolution));
            }
        }

        private TopologyGraph.Fingerprints fingerprints(List<TopologyInput.DeviceFacts> devices) {
            List<String> inventory = new ArrayList<>();
            for (TopologyInput.DeviceFacts d : devices) {
                inventory.add(inventoryLine(d.deviceId(), d.latestRun().map(InventoryRun::runId),
                        d.latestRun().map(InventoryRun::collectedAt), d.clusterMemberRef()));
            }
            input.switches().forEach(s -> inventory.add(switchLine(s.deviceId(), s.stamp())));
            input.fabrics().forEach(f -> inventory.add(fabricLine(f.deviceId(), f.stamp())));
            input.loadBalancers().ifPresent(units -> units.stream().filter(u -> !u.stamp().isEmpty())
                    .forEach(u -> inventory.add(loadBalancerLine(u.deviceId(), u.stamp()))));
            List<String> overrides = new ArrayList<>();
            for (TopologyLinkOverride o : input.overrides()) {
                overrides.add(o.overrideId() + "|" + o.revokedAt().map(Object::toString).orElse("") + "|"
                        + o.orphanedAt().map(Object::toString).orElse(""));
            }
            overrides.sort(null);
            return new TopologyGraph.Fingerprints(inventoryFingerprint(inventory), sha256(String.join("\n", overrides)));
        }
    }

    /** One device's contribution to the inventory fingerprint (shared with the cheap change check in the service). */
    static String inventoryLine(String deviceId, Optional<String> runId, Optional<Instant> collectedAt,
            Optional<String> clusterMemberRef) {
        return deviceId + "|" + runId.orElse("") + "|" + collectedAt.map(Instant::toString).orElse("") + "|"
                + clusterMemberRef.map(TopologyBuilder::sha256).orElse("");
    }

    /** One switch's contribution to the inventory fingerprint: the read runs its facts come from. */
    static String switchLine(String deviceId, String stamp) {
        return "switch|" + deviceId + "|" + stamp;
    }

    /** One fabric's contribution to the inventory fingerprint: the class reads its facts come from. */
    static String fabricLine(String deviceId, String stamp) {
        return "fabric|" + deviceId + "|" + stamp;
    }

    /** One load balancer's contribution to the inventory fingerprint: the class reads its facts come from. */
    static String loadBalancerLine(String deviceId, String stamp) {
        return "load-balancer|" + deviceId + "|" + stamp;
    }

    /** The inventory fingerprint of a set of {@link #inventoryLine} values (order independent). */
    static String inventoryFingerprint(List<String> lines) {
        List<String> sorted = new ArrayList<>(lines);
        sorted.sort(null);
        return sha256(String.join("\n", sorted));
    }

    static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
