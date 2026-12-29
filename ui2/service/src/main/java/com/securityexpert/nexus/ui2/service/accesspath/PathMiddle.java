package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * Which switch, router, ACI fabric or load balancer stands between the firewalls of one topology snapshot, from the
 * stored Tufin path records and the devices read ({@link MiddleReadSource}). Pure: no I/O, no clock, no state.
 *
 * <p><b>For the drawing only.</b> Nothing here is an input to the path engine: path verdicts, Trace and the comparison
 * report never read it. What no record and no device read says stays out; nothing is guessed from a name, except that
 * {@code shownTogether} draws several numbered hops as one object and says so.</p>
 *
 * <ul>
 *   <li>A firewall hop is a unit of the graph only by its rules, never by its name: the tie is
 *       {@link TufinFirewallTie}.</li>
 *   <li>The address a middle device holds is the next hop of the firewall's longest-prefix route, to the pair's
 *       destination ("onward") or back to its source ("return"). Several candidate units must agree on it.</li>
 *   <li>A device read that holds the address wins over records. Switches or routers that hold one gateway group and
 *       virtual address are one device. An address that two unrelated read devices hold has no holder, unless exactly one
 *       of them can be where the firewalls that send to it are ({@code heldBySite}). A device of the
 *       records and a read device are one when the records give the former an address the latter holds, or when both have the same kind and
 *       the same set of member names, their sites do not contradict, and only one read device has that set. Two read
 *       devices are never joined by name, nor is a part of a name set.</li>
 *   <li>A gateway without a device that is the default route or a public address for enough firewalls of one site is a
 *       device of the kind {@code unknown}: it has no name, vendor or member.</li>
 *   <li>Without a read: onward records naming a switch, router or fabric;
 *       else return records naming one, on a default route or an address two or more firewalls use; else a load
 *       balancer. Equal counts decide nothing.</li>
 *   <li>A gateway of the drawing is a next hop address on one <em>network</em>, not on one segment of the graph: the graph
 *       keeps a private network apart until a route proves the join, the drawing joins the pieces unless something speaks
 *       against it ({@code gateways}). A piece joined without an observation of its own is counted as inferred.</li>
 *   <li>A standby copy does not answer for a firewall it copies.</li>
 *   <li>A read device also <em>stands in a network</em> ({@code stand}): a network of its own interface or self
 *       addresses that equals or lies in one a firewall hangs on, whether or not anybody sends to it. Where the piece and
 *       site rules leave more than one segment, it is attached to none; a segment of standby copies only is not another
 *       one. Its default next hop links it to what holds that
 *       address (a load balancer also to a firewall on a network it does not stand in, by the rule below). Two load balancers with one floating self address on one network are one object. {@code coverage} counts
 *       every read device as drawn or, with one closed reason, not drawn.</li>
 *   <li>A read load balancer attached to no network of the map is attached to what holds its default next hop on its own
 *       network ({@code byDefaultGateway}): a firewall unit, or a read switch or ACI fabric, which is then drawn. Not
 *       exactly one holder: it is not attached by this rule. {@code attachedBy} says which of the two attached a
 *       device.</li>
 *   <li>Two read devices that hold an address in one connected network are linked ({@code sharedNetworks}), unless an
 *       address is on a management or keepalive context or an interface not up, or the network is used in several places.
 *       The management network never places or joins a device that has another network. A network of /29 or smaller
 *       whose other side no read device holds is counted on the device ({@code unreadLinks}); no device is invented for
 *       it. A read switch or router that is not drawn is still listed ({@code otherSwitches}).</li>
 * </ul>
 */
final class PathMiddle {

    static final String SWITCH = "switch";
    static final String ROUTER = "router";
    static final String ACI = "aci";
    static final String LOAD_BALANCER = "load_balancer";
    static final String OTHER = "other";
    /** A gateway that enough firewalls send to and that nothing names a device for. */
    static final String UNKNOWN_DEVICE = "unknown";

    static final String PATH_RECORDS = "PATH_RECORDS";
    static final String DEVICE_READ = "DEVICE_READ";
    /** Neither: an unknown device and its gateway. */
    static final String NO_EVIDENCE = "NONE";

    /* Why a gateway has no device in the drawing ({@code left_out}); no word is a key the masked answer rewrites. */
    static final String NO_RECORD = "no_record";
    static final String RECORDS_DISAGREE = "records_disagree";
    static final String RECORD_NOT_USABLE = "record_not_usable";
    static final String SAME_IP_ELSEWHERE = "same_ip_elsewhere";
    static final String SITE_DIFFERS = "site_differs";
    static final String DEVICE_DIFFERS = "device_differs";
    static final String SEVERAL_FIT = "several_fit";
    static final String HELD_BY_FIREWALL = "held_by_firewall";
    static final String DECLARED_APART = "declared_apart";
    static final String TWO_HOLD_IT = "two_read_devices";

    /* Why a read device is not in the drawing ({@code coverage}). */
    static final String NO_ADDRESS = "NO_ADDRESS";
    static final String NO_NETWORK_IN_MAP = "NO_NETWORK_IN_MAP";
    static final String AMBIGUOUS_NETWORK = "AMBIGUOUS_NETWORK";
    static final String OTHER_ROUTE_DOMAIN = "OTHER_ROUTE_DOMAIN";
    /** A load balancer in no network of the map whose default next hop no firewall, switch or fabric read holds. */
    static final String DEFAULT_GATEWAY_NOT_READ = "DEFAULT_GATEWAY_NOT_READ";
    /** Drawn by the rules, but beyond the ceiling of one answer. */
    static final String OVER_LIMIT = "OVER_LIMIT";

    /* What attaches a device to the drawing ({@code attached_by}). */
    static final String NETWORK = "NETWORK";
    static final String DEFAULT_GATEWAY = "DEFAULT_GATEWAY";

    /** A router of the records that this many firewalls on one network send to is drawn as a switch. */
    private static final int SWITCHING_USERS = 3;
    private static final List<String> SWITCHING = List.of(SWITCH, ROUTER, ACI);

    /** Firewalls of one site that make an unnamed gateway a box of its own, and how many such boxes one site gets. */
    private static final int UNKNOWN_USERS = 3;
    private static final int UNKNOWN_PER_SITE = 3;

    private static final List<String> KIND_ORDER = List.of(SWITCH, ROUTER, ACI, LOAD_BALANCER, OTHER, UNKNOWN_DEVICE);
    private static final Pattern DIGITS = Pattern.compile("[0-9]+");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private PathMiddle() {
    }

    /** Ceilings of one answer. */
    record Limits(int devices, int gateways, int attachments, int links) {
        static final Limits DEFAULT = new Limits(500, 1_000, 10_000, 5_000);
    }

    /** One block of the imported IPAM with its location. */
    record Site(Ipv4Prefix block, String location) {
    }

    /**
     * {@code shownTogether}: several drawn as one object by a drawing choice; a pair proven by HSRP is not.
     * {@code attachedBy}: {@code NETWORK} when it has a gateway or stands in a network, {@code DEFAULT_GATEWAY} for a load
     * balancer attached only by what holds its default next hop, null when neither attaches it (records that only put it
     * beside another, or a switch or fabric drawn only for the load balancers it holds).
     */
    record Device(String id, String kind, String vendor, List<String> members, boolean shownTogether, String site,
            String evidence, int records, Instant readAt, String attachedBy, int unreadLinks) {
    }

    /**
     * {@code pieces}: the graph's segments drawn as this one gateway; {@code inferred}: how many of them have no record and
     * no device read of their own.
     */
    record Gateway(String id, String deviceId, String address, String network, boolean outside, int records, int against,
            int pieces, int inferred, String evidence) {
    }

    record Attachment(String gatewayId, String nodeId, String address, List<String> otherAddresses, String interfaceName,
            int routeCount, boolean defaultRoute) {
    }

    /**
     * {@code b} is a middle device id, or a node id for a load balancer next to a firewall. {@code sharedNetworks}: the
     * connected networks both hold an address in.
     */
    record Link(String a, String b, int records, int sharedNetworks) {
        Link(String a, String b, int records) {
            this(a, b, records, 0);
        }
    }

    /**
     * A point-to-point end of a read device whose other side no read device holds. {@code otherAddresses}: the far
     * side's address where the network or a next hop says it, else empty; nothing is named for it.
     */
    record UnreadLink(String deviceId, String address, String network, List<String> otherAddresses) {
    }

    record UnitSite(String nodeId, String site) {
    }

    record StandbyCopy(List<String> nodeIds, List<String> ofNodeIds, int sameAddresses, int addresses) {
    }

    /** A next hop that unrelated read devices hold ({@code against}: their names): nobody is drawn as its holder. */
    record Unheld(String address, String network, List<String> against, int records) {
    }

    /** A read device stands on a segment with this address of its own; {@code networkId} is the segment's id. */
    record NetworkOf(String deviceId, String networkId, String address, String evidence, boolean floating,
            boolean management) {
        NetworkOf(String deviceId, String networkId, String address, String evidence, boolean floating) {
            this(deviceId, networkId, address, evidence, floating, false);
        }
    }

    /** A next hop of a read device's routes; {@code holderId} is a middle device id, a node id, or null: not known. */
    record NextHopOf(String deviceId, String address, String holderId, boolean defaultRoute) {
    }

    /** Devices of one kind: {@code read} = {@code drawn} + the sum of {@code notDrawn}. */
    record Coverage(String kind, int read, int drawn, Map<String, Integer> notDrawn) {
    }

    /**
     * {@code recordsDropped}: records with a hop that several candidate units answer differently. {@code leftOut}: gateways
     * that are not drawn because no device can be named for them, counted by reason. {@code drawnNodeIds}: switch and
     * fabric units of the graph that are drawn here as devices, so the map does not draw them as units too.
     */
    record Result(boolean built, int records, int recordsDropped, Instant oldestRecordAt, Instant newestRecordAt,
            List<Device> devices, List<Gateway> gateways, List<Attachment> attachments, List<Link> links,
            List<UnitSite> unitSites, List<StandbyCopy> standbyCopies, Map<String, Integer> leftOut, Limits cut,
            List<Unheld> unheld, Set<String> drawnNodeIds, List<NetworkOf> networksOf, int networksOfCut,
            List<NextHopOf> nextHops, int nextHopsCut, List<Coverage> coverage, Map<String, Integer> linked,
            List<Device> otherSwitches, int otherSwitchesCut, List<UnreadLink> unreadLinks, int unreadLinksCut) {
    }

    // ------------------------------------------------------------------ the records

    private record Hop(String name, boolean firewall) {
    }

    private record Parsed(String source, String destination, Instant readAt, List<List<Hop>> routes) {
    }

    /** What one hop name carries across every record. */
    private static final class Named {
        private final Set<String> types = new TreeSet<>();
        private final Set<String> vendors = new TreeSet<>();
        private final Set<String> ruleVendors = new TreeSet<>();
        private final Set<Object> uids = new LinkedHashSet<>();
        private final Set<String> ruleNames = new TreeSet<>();

        private String type() {
            return types.isEmpty() ? "" : types.iterator().next();
        }

        private String vendor() {
            return vendors.isEmpty() ? "" : vendors.iterator().next();
        }

        private TufinFirewallTie.Rules rules() {
            Set<String> words = new TreeSet<>(vendors);
            words.addAll(ruleVendors);
            return new TufinFirewallTie.Rules(TufinFirewallTie.paloAlto(words), uids, ruleNames);
        }
    }

    /** From the hop's type and vendor words; what is not recognised is {@code other}. */
    static String kind(String type, String vendor) {
        String text = (type + " " + vendor).toLowerCase(Locale.ROOT);
        List<String> words = List.of(text.split("[^a-z0-9]+"));
        if (words.stream().anyMatch(w -> w.equals("aci") || w.equals("apic") || w.equals("ciscoaci")
                || w.startsWith("acifabric"))) {
            return ACI;
        }
        if (words.contains("f5") || words.contains("bigip") || text.contains("big-ip") || text.contains("citrix")
                || text.contains("netscaler") || text.contains("load balancer") || text.contains("loadbalancer")
                || words.contains("lb")) {
            return LOAD_BALANCER;
        }
        if (text.contains("nexus") || words.contains("nxos")) {
            return SWITCH;
        }
        return text.contains("cisco") && text.contains("router") ? ROUTER : OTHER;
    }

    // ------------------------------------------------------------------ the units

    private record Entry(Ipv4Prefix prefix, Optional<String> nextHop, InventoryRoute route) {
    }

    private static final class Unit {
        private final TopologyGraph.Node node;
        /** The box: a cluster, or one device; every context and routing instance of it. */
        private final String box;
        private final TufinFirewallTie.Rules rules;
        private final List<Entry> table = new ArrayList<>();

        private Unit(TopologyGraph.Node node, PathFirewallRules.Identifiers policy) {
            this.node = node;
            this.box = node.clusterMemberRef().map(ref -> "c:" + ref).orElseGet(() -> "d:" + node.members().stream()
                    .map(TopologyGraph.Member::deviceId).min(Comparator.naturalOrder()).orElseThrow());
            this.rules = TufinFirewallTie.Rules.of(TopologyInput.VENDOR_PALO_ALTO.equals(node.vendor()), policy.uids(),
                    policy.names());
            for (InventoryRoute route : node.routes()) {
                if (route.active().filter(a -> !a).isPresent()) {
                    continue;
                }
                Optional<Ipv4Prefix> prefix = "default".equalsIgnoreCase(route.destination().strip())
                        ? Ipv4Prefix.parse("0.0.0.0/0") : Ipv4Prefix.parse(route.destination());
                prefix.ifPresent(p -> table.add(new Entry(p, nextHop(route), route)));
            }
        }

        private boolean cluster() {
            return box.startsWith("c:");
        }

        /** The longest-prefix routes to an address; empty when the unit has no route to it. */
        private List<Entry> best(long address) {
            List<Entry> best = new ArrayList<>();
            int length = -1;
            for (Entry e : table) {
                if (e.prefix().contains(address) && e.prefix().length() >= length) {
                    if (e.prefix().length() > length) {
                        best.clear();
                        length = e.prefix().length();
                    }
                    best.add(e);
                }
            }
            return best;
        }
    }

    /** The address a route forwards to; empty for a connected or interface route. */
    static Optional<String> nextHop(InventoryRoute route) {
        if (route.nextHopKind().filter(k -> !InventoryRoute.NEXT_HOP_IP.equals(k)).isPresent()) {
            return Optional.empty();
        }
        return route.nextHop().flatMap(Ipv4Prefix::parseHost).map(Ipv4Prefix.HostAddress::hostText);
    }

    private record Key(String segmentId, String address) {
    }

    private record Leg(String nodeId, Optional<String> interfaceName, String address) {
    }

    /** Next hops resolved once each: a table holds thousands of routes over a handful of them. */
    private static final class Targets {
        private final TopologyGraph graph;
        private final Map<String, TopologyGraph.Node> nodes = new HashMap<>();
        private final Map<Leg, Optional<Key>> known = new HashMap<>();

        private Targets(TopologyGraph graph) {
            this.graph = graph;
            graph.nodes().forEach(n -> nodes.put(n.nodeId(), n));
        }

        private Optional<Key> of(TopologyGraph.Node from, Entry entry) {
            return entry.nextHop().flatMap(address -> known.computeIfAbsent(
                    new Leg(from.nodeId(), entry.route().interfaceName(), address),
                    leg -> target(graph, nodes, leg)));
        }
    }

    /** The segment and address a next hop leads to, when a switch, fabric or load balancer may hold it. */
    private static Optional<Key> target(TopologyGraph graph, Map<String, TopologyGraph.Node> nodes, Leg leg) {
        String address = leg.address();
        TopologyGraph.NextHop hop = graph.resolveNextHop(leg.nodeId(), leg.interfaceName(), address);
        if (hop instanceof TopologyGraph.NextHop.ToCloud to) {
            return Optional.of(new Key(to.segmentId(), address));
        }
        if (hop instanceof TopologyGraph.NextHop.Unheld unheld) {
            return Optional.of(new Key(unheld.segmentId(), address));
        }
        if (hop instanceof TopologyGraph.NextHop.ToNode to) {
            // Held by a firewall: the next hop is that firewall, not a device in between.
            return Optional.ofNullable(nodes.get(to.nodeId())).filter(n -> n.kind().routingOnly())
                    .map(n -> new Key(to.segmentId(), address));
        }
        if (hop instanceof TopologyGraph.NextHop.Ambiguous ambiguous && ambiguous.nodeIds().stream()
                .allMatch(id -> nodes.containsKey(id) && nodes.get(id).kind().routingOnly())) {
            return Optional.of(new Key(ambiguous.segmentId(), address));
        }
        return Optional.empty();
    }

    /** What one unit sends to one gateway address. */
    private static final class Use {
        private int routes;
        private boolean defaultRoute;
        private final Set<String> interfaces = new TreeSet<>();
    }

    private record Observation(Key key, String hop, boolean onward, int record, boolean defaultRoute) {
    }

    private static final class DeviceDraft {
        private final String key;
        private String kind;
        private String vendor;
        private final Set<String> members = new TreeSet<>();
        private final Set<Integer> records = new TreeSet<>();
        private final List<Group> gateways = new ArrayList<>();
        /** The site of an unknown device: its firewalls', not its network's. */
        private String site;
        /** Set for a device that was read. */
        private ReadObject read;
        /** Record names added to the read names that the read does not prove to be one object. */
        private boolean unproven;
        /** Networks it meets a load balancer on by that one's default gateway; says its site when nothing else does. */
        private final Set<Ipv4Prefix> meets = new TreeSet<>();
        /** Devices of the records that name this read device's address, whether they were merged into it or not. */
        private final Set<DeviceDraft> aliases = new LinkedHashSet<>();

        private DeviceDraft(String key, String kind, String vendor) {
            this.key = key;
            this.kind = kind;
            this.vendor = vendor;
        }
    }

    private record Held(Group gateway, DeviceDraft device, int records, int against) {
    }

    /** A gateway without a device that {@code firewalls} of one {@code site} ("" not known) send to. */
    private record Unnamed(Group gateway, String reason, String site, int firewalls) {
    }

    /** What joins for the drawing: one next hop address on one network. {@code only} names a segment that never joins. */
    private record Net(String network, String address, String only) implements Comparable<Net> {
        @Override
        public int compareTo(Net o) {
            return Comparator.comparing(Net::network).thenComparing(Net::address).thenComparing(Net::only).compare(this, o);
        }
    }

    /** One segment of the graph with one next hop address on it. */
    private static final class Piece {
        private final Key key;
        private final TopologyGraph.Segment segment;
        private final Map<String, Use> uses;
        private final List<Observation> said;
        private final Set<String> boxes = new TreeSet<>();
        private final Set<String> sites = new TreeSet<>();
        /** Address held on this segment -> the nodes that hold it. */
        private final Map<String, Set<String>> holds = new TreeMap<>();
        private DeviceDraft read;
        /** Why it may not join; null while it may. */
        private String apart;

        private Piece(Key key, TopologyGraph.Segment segment, Map<String, Use> uses, List<Observation> said) {
            this.key = key;
            this.segment = segment;
            this.uses = uses;
            this.said = said;
        }
    }

    /** One read device, or the switches that HSRP proves to be one. */
    private static final class ReadObject {
        private final String key;
        private final String kind;
        private final String vendor;
        private final Set<String> deviceIds = new TreeSet<>();
        private final Set<String> names = new TreeSet<>();
        private final Set<String> sites = new TreeSet<>();
        private final Map<Long, List<MiddleReadSource.Held>> held = new TreeMap<>();
        /** Next hop address -> whether a default route uses it. */
        private final Map<String, Boolean> nextHops = new TreeMap<>();
        private int otherDomain;
        private Instant readAt;
        /** Whether it has a network that is not a management one; its management addresses then count for nothing. */
        private boolean elsewhere;
        /** Where its own networks put it, and the sites of the firewalls there. */
        private final List<Stand> stands = new ArrayList<>();
        private final Set<String> standSites = new TreeSet<>();
        private final Set<String> standFirewallSites = new TreeSet<>();
        private boolean ambiguous;

        private ReadObject(MiddleReadSource.Read first) {
            this.key = "r:" + first.deviceId();
            this.kind = first.kind();
            this.vendor = first.vendor();
        }

        /** Whether it holds the address on this network; a held address of unknown length fits any. */
        private boolean holds(long host, Optional<Ipv4Prefix> network) {
            return held.getOrDefault(host, List.of()).stream()
                    .anyMatch(h -> counts(h) && sameNetwork(heldNetwork(h), network));
        }

        /** Whether an address may place or join the device. */
        private boolean counts(MiddleReadSource.Held h) {
            return !h.management() || !elsewhere;
        }
    }

    private static Optional<Ipv4Prefix> heldNetwork(MiddleReadSource.Held held) {
        return held.address().length().filter(length -> length < 32).flatMap(length -> held.address().prefix());
    }

    private static boolean sameNetwork(Optional<Ipv4Prefix> a, Optional<Ipv4Prefix> b) {
        return a.isEmpty() || b.isEmpty() || a.get().equals(b.get());
    }

    /** One address of a read device on one segment of the drawing. */
    private record Stand(String segmentId, Ipv4Prefix network, String address, boolean floating, boolean management) {
    }

    /**
     * The read devices as objects: switches or routers holding one gateway group and virtual address are joined, and
     * load balancers holding one floating self address on one network.
     */
    private static List<ReadObject> readObjects(List<MiddleReadSource.Read> reads,
            Map<Integer, Map<Long, Set<String>>> blocks) {
        List<MiddleReadSource.Read> ordered = reads.stream()
                .sorted(Comparator.comparing(MiddleReadSource.Read::deviceId)).toList();
        Map<String, String> parent = new HashMap<>();
        Map<String, List<Map.Entry<String, MiddleReadSource.Held>>> groups = new TreeMap<>();
        ordered.stream().filter(r -> SWITCH.equals(r.kind()) || ROUTER.equals(r.kind()))
                .forEach(r -> r.addresses().stream().filter(h -> h.hsrpGroup() != null).forEach(h -> groups
                        .computeIfAbsent(h.hsrpGroup() + "/" + h.address().host(), k -> new ArrayList<>())
                        .add(Map.entry(r.deviceId(), h))));
        ordered.stream().filter(r -> LOAD_BALANCER.equals(r.kind())).forEach(r -> r.addresses().stream()
                .filter(MiddleReadSource.Held::floating).forEach(h -> groups
                        .computeIfAbsent("floating/" + h.address().host(), k -> new ArrayList<>())
                        .add(Map.entry(r.deviceId(), h))));
        for (List<Map.Entry<String, MiddleReadSource.Held>> of : groups.values()) {
            for (int i = 0; i < of.size(); i++) {
                for (int j = i + 1; j < of.size(); j++) {
                    if (sameNetwork(heldNetwork(of.get(i).getValue()), heldNetwork(of.get(j).getValue()))) {
                        String a = root(parent, of.get(i).getKey());
                        String b = root(parent, of.get(j).getKey());
                        if (!a.equals(b)) {
                            parent.put(a.compareTo(b) < 0 ? b : a, a.compareTo(b) < 0 ? a : b);
                        }
                    }
                }
            }
        }
        Map<String, ReadObject> out = new TreeMap<>();
        for (MiddleReadSource.Read read : ordered) {
            ReadObject object = out.computeIfAbsent(root(parent, read.deviceId()), k -> new ReadObject(read));
            object.deviceIds.add(read.deviceId());
            read.name().ifPresent(object.names::add);
            // The age of the evidence: the oldest read behind the object.
            if (read.readAt() != null && (object.readAt == null || read.readAt().isBefore(object.readAt))) {
                object.readAt = read.readAt();
            }
            for (MiddleReadSource.Held h : read.addresses()) {
                object.held.computeIfAbsent(h.address().host(), k -> new ArrayList<>()).add(h);
                object.elsewhere |= !h.management() && !h.virtualServer() && ownNetwork(h).isPresent();
            }
            read.nextHops().forEach(n -> object.nextHops.merge(n.address(), n.defaultRoute(), Boolean::logicalOr));
            object.otherDomain += read.otherDomain();
        }
        out.values().forEach(object -> object.held.values().forEach(of -> of.stream().filter(object::counts)
                .forEach(h -> heldNetwork(h).flatMap(n -> location(blocks, n)).ifPresent(object.sites::add))));
        return List.copyOf(out.values());
    }

    /** A read device as the draft that stands for it in the drawing. */
    private static DeviceDraft draft(ReadObject object, Map<ReadObject, DeviceDraft> drafts) {
        return drafts.computeIfAbsent(object, o -> {
            DeviceDraft created = new DeviceDraft(o.key, o.kind, o.vendor);
            created.members.addAll(o.names);
            created.read = o;
            return created;
        });
    }

    /** A read device and the pieces whose next hop address it holds. */
    private record Claim(ReadObject object, List<Piece> pieces) {
    }

    /**
     * Which of several unrelated devices that hold one address holds it for each piece: the only one that can be where the
     * firewalls of the piece are, when it is known to be there and every other one is known to be elsewhere. Every piece
     * must get one, and the pieces of one device must not contradict each other; else nothing is decided. A network the
     * IPAM puts in one location tells no holder apart, as each of them has an address in it.
     */
    private static Optional<List<Claim>> heldBySite(List<Piece> pieces, List<ReadObject> holders,
            Map<Integer, Map<Long, Set<String>>> blocks) {
        Map<ReadObject, List<Piece>> out = new LinkedHashMap<>();
        for (Piece piece : pieces) {
            if (piece.apart != null || piece.sites.isEmpty()
                    || piece.segment.network().flatMap(n -> location(blocks, n)).isPresent()) {
                return Optional.empty();
            }
            List<ReadObject> can = holders.stream().filter(o -> compatible(o.sites, piece.sites)).toList();
            // A device of unknown place cannot be ruled out, and it is no answer by itself either.
            if (can.size() != 1 || can.get(0).sites.isEmpty()) {
                return Optional.empty();
            }
            out.computeIfAbsent(can.get(0), k -> new ArrayList<>()).add(piece);
        }
        if (out.values().stream().anyMatch(of -> of.stream()
                .anyMatch(a -> of.stream().anyMatch(b -> !compatible(a.sites, b.sites))))) {
            return Optional.empty();
        }
        return Optional.of(out.entrySet().stream().map(e -> new Claim(e.getKey(), e.getValue())).toList());
    }

    /**
     * Gives each piece the read device that holds its address, and returns the devices of the records that the records
     * give such an address, with the read devices concerned: those are one object. A network that pieces are kept apart
     * on, or whose pieces lie in sites that contradict, names no piece the device could be on.
     */
    private static Map<DeviceDraft, Set<DeviceDraft>> assignReads(List<Claim> held,
            Map<ReadObject, DeviceDraft> readDrafts, Map<String, DeviceDraft> byHop, Map<String, String> boxOfNode) {
        Map<DeviceDraft, Set<DeviceDraft>> claims = new LinkedHashMap<>();
        held.forEach(claim -> {
            ReadObject object = claim.object();
            List<Piece> fit = claim.pieces().stream()
                    .filter(p -> p.apart == null && compatible(object.sites, p.sites)).toList();
            if (fit.isEmpty() || fit.stream().anyMatch(a -> fit.stream().anyMatch(b -> !compatible(a.sites, b.sites)))) {
                return;
            }
            DeviceDraft device = draft(object, readDrafts);
            fit.forEach(p -> p.read = device);
            List<Observation> said = fit.stream().flatMap(p -> p.said.stream())
                    // A load balancer of the records is never a switch or fabric that was read, nor the other way round.
                    .filter(o -> LOAD_BALANCER.equals(byHop.get(o.hop()).kind) == LOAD_BALANCER.equals(object.kind))
                    .toList();
            leaders(said, byHop, users(fit, boxOfNode)).one()
                    .ifPresent(named -> claims.computeIfAbsent(named, k -> new LinkedHashSet<>()).add(device));
        });
        return claims;
    }

    /** Merges a device of the records into the one read device it names; with several, it stays its own object. */
    private static void merge(Map<DeviceDraft, Set<DeviceDraft>> claims, Map<String, DeviceDraft> byHop) {
        claims.forEach((named, reads) -> {
            reads.forEach(read -> read.aliases.add(named));
            if (reads.size() != 1) {
                return;
            }
            DeviceDraft read = reads.iterator().next();
            read.records.addAll(named.records);
            // More record names than the read has devices: they stay listed, as a drawing choice.
            if (read.members.isEmpty()) {
                read.members.addAll(named.members);
                read.unproven = true;
            } else if (named.members.size() > read.read.deviceIds.size()) {
                named.members.stream().filter(m -> read.members.stream().noneMatch(m::equalsIgnoreCase)).toList()
                        .forEach(m -> {
                            read.members.add(m);
                            read.unproven = true;
                        });
            }
            byHop.replaceAll((hop, device) -> device == named ? read : device);
        });
    }

    /**
     * A device of the records and the one read device of the same kind with the same set of member names are one object,
     * unless their sites contradict. A router of the records counts as a switch, as it is drawn as one. With several read
     * devices of that set, nothing is joined.
     */
    private static void joinByName(Map<Net, List<Piece>> nets, Map<String, DeviceDraft> byHop, List<ReadObject> objects,
            Map<ReadObject, DeviceDraft> readDrafts, Map<Integer, Map<Long, Set<String>>> blocks) {
        for (DeviceDraft named : new LinkedHashSet<>(byHop.values())) {
            if (named.read != null) {
                continue;
            }
            Set<String> wanted = lower(named.members);
            List<ReadObject> same = objects.stream().filter(o -> !o.held.isEmpty()).filter(o -> {
                DeviceDraft drawn = readDrafts.get(o);
                return lower(drawn == null ? o.names : drawn.members).equals(wanted);
            }).toList();
            DeviceDraft read = same.size() == 1 ? readDrafts.get(same.get(0)) : null;
            if (read == null || !(read.kind.equals(named.kind) || SWITCH.equals(read.kind) && ROUTER.equals(named.kind))) {
                continue;
            }
            Set<String> ofRecords = new TreeSet<>();
            Set<String> ofRead = new TreeSet<>(same.get(0).sites);
            ofRead.addAll(same.get(0).standSites);
            Set<String> firewallsOfRecords = new TreeSet<>();
            Set<String> firewallsOfRead = new TreeSet<>(same.get(0).standFirewallSites);
            nets.values().forEach(pieces -> pieces.forEach(p -> {
                if (p.said.stream().anyMatch(o -> byHop.get(o.hop()) == named)) {
                    site(blocks, p.segment, p.key.address()).ifPresent(ofRecords::add);
                    firewallsOfRecords.addAll(p.sites);
                }
                if (p.read == read) {
                    site(blocks, p.segment, p.key.address()).ifPresent(ofRead::add);
                    firewallsOfRead.addAll(p.sites);
                }
            }));
            // Where the networks have no location, the firewalls' sites say where each stands.
            if (!compatible(ofRecords.isEmpty() ? firewallsOfRecords : ofRecords,
                    ofRead.isEmpty() ? firewallsOfRead : ofRead)) {
                continue;
            }
            read.records.addAll(named.records);
            read.aliases.add(named);
            byHop.replaceAll((hop, device) -> device == named ? read : device);
        }
    }

    /** The segments a firewall hangs on, with what firewalls hold on each: the networks of the drawing. */
    private static final class Networks {
        private final Map<String, TopologyGraph.Segment> segments = new TreeMap<>();
        /** Segment id -> address held on it -> the firewall nodes that hold it. */
        private final Map<String, Map<String, Set<String>>> held = new HashMap<>();
        /** Segment id -> the firewall nodes that hang on it, with or without an address. */
        private final Map<String, Set<String>> hanging = new HashMap<>();

        private Networks(TopologyGraph graph, Map<String, TopologyGraph.Segment> all) {
            Set<String> firewalls = new TreeSet<>();
            graph.nodes().stream()
                    .filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD && !n.kind().routingOnly())
                    .forEach(n -> firewalls.add(n.nodeId()));
            for (TopologyGraph.Attachment a : graph.attachments()) {
                TopologyGraph.Segment segment = all.get(a.segmentId());
                if (!firewalls.contains(a.nodeId()) || segment.kind() == TopologyGraph.SegmentKind.VSX_WARP
                        || segment.network().filter(n -> n.length() > 0).isEmpty()) {
                    continue;
                }
                segments.put(segment.segmentId(), segment);
                hanging.computeIfAbsent(segment.segmentId(), k -> new TreeSet<>()).add(a.nodeId());
                Map<String, Set<String>> on = held.computeIfAbsent(segment.segmentId(), k -> new TreeMap<>());
                Stream.concat(hosts(a.address().stream()).stream(), hosts(graph.memberAddresses(a.nodeId()).stream()
                        .map(TopologyGraph.MemberAddress::address).filter(address -> within(segment, address))).stream())
                        .forEach(h -> on.computeIfAbsent(h, k -> new TreeSet<>()).add(a.nodeId()));
            }
        }

        /** The sites of the firewalls that hold an address on the segment. */
        private Set<String> firewallSites(TopologyGraph.Segment segment, Map<String, String> siteOfNode) {
            Set<String> out = new TreeSet<>();
            held.get(segment.segmentId()).values().forEach(nodes -> nodes
                    .forEach(node -> Optional.ofNullable(siteOfNode.get(node)).ifPresent(out::add)));
            return out;
        }

        /** Whether a firewall holds one of these addresses there: then the device's equal network is another one. */
        private boolean holdsOneOf(TopologyGraph.Segment segment, List<MiddleReadSource.Held> addresses) {
            return addresses.stream().anyMatch(h -> held.get(segment.segmentId()).containsKey(h.address().hostText()));
        }

        /**
         * Without the segments on which only standby copies of firewalls of another of these segments hang: those are the
         * same network again, not a second place. All of them when nothing else would be left.
         */
        private List<TopologyGraph.Segment> withoutCopyOnly(List<TopologyGraph.Segment> found,
                Map<String, String> boxOfNode, Map<String, String> copies) {
            Map<String, Set<String>> boxes = new HashMap<>();
            found.forEach(s -> hanging.get(s.segmentId()).forEach(node -> boxes
                    .computeIfAbsent(s.segmentId(), k -> new TreeSet<>()).add(boxOfNode.getOrDefault(node, node))));
            List<TopologyGraph.Segment> own = found.stream()
                    .filter(s -> !boxes.get(s.segmentId()).stream().allMatch(box -> copies.containsKey(box)
                            && found.stream().anyMatch(other -> other != s
                                    && boxes.get(other.segmentId()).contains(copies.get(box)))))
                    .toList();
            return own.isEmpty() ? found : own;
        }

        /** The segments of the most specific network that equals or holds this one. */
        private List<TopologyGraph.Segment> holding(Ipv4Prefix own) {
            List<TopologyGraph.Segment> out = new ArrayList<>();
            int length = -1;
            for (TopologyGraph.Segment segment : segments.values()) {
                Ipv4Prefix network = segment.network().orElseThrow();
                if (network.contains(own) && network.length() >= length) {
                    if (network.length() > length) {
                        out.clear();
                        length = network.length();
                    }
                    out.add(segment);
                }
            }
            return out;
        }
    }

    private static final Ipv4Prefix LOOPBACK = Ipv4Prefix.parse("127.0.0.0/8").orElseThrow();
    private static final Ipv4Prefix LINK_LOCAL = Ipv4Prefix.parse("169.254.0.0/16").orElseThrow();

    /**
     * The networks of the device's own interface or self addresses, with those addresses. A virtual server address and a
     * host address are not a network.
     */
    private static Map<Ipv4Prefix, List<MiddleReadSource.Held>> ownNetworks(ReadObject object) {
        Map<Ipv4Prefix, List<MiddleReadSource.Held>> out = new TreeMap<>();
        object.held.values().forEach(of -> of.stream().filter(h -> !h.virtualServer() && object.counts(h))
                .forEach(h -> ownNetwork(h).ifPresent(n -> out.computeIfAbsent(n, k -> new ArrayList<>()).add(h))));
        return out;
    }

    /** The network of a held address, when it is one a device can stand in. */
    private static Optional<Ipv4Prefix> ownNetwork(MiddleReadSource.Held held) {
        return heldNetwork(held)
                .filter(n -> n.length() > 0 && !LOOPBACK.contains(n.network()) && !LINK_LOCAL.contains(n.network()));
    }

    /**
     * The pairs of read devices that hold an address in one connected network, with how many such networks. A network is
     * used in several places, and links nothing, when two devices hold one address of it, a firewall holds an address one
     * of them holds, or an operator declared it apart. Two devices whose sites contradict are not linked; nor are two
     * that stand in none of the same places of a network that firewalls have in several.
     */
    private static Map<List<ReadObject>, Integer> sharedNetworks(List<ReadObject> objects, Networks networks,
            Map<String, Set<String>> firewallHeld, Set<String> declaredApart) {
        Map<Ipv4Prefix, Map<ReadObject, Set<String>>> on = new TreeMap<>();
        for (ReadObject object : objects) {
            object.held.values().forEach(of -> of.stream()
                    .filter(h -> !h.virtualServer() && !h.management() && !h.noLink())
                    .forEach(h -> ownNetwork(h).ifPresent(n -> on.computeIfAbsent(n, k -> new LinkedHashMap<>())
                            .computeIfAbsent(object, k -> new TreeSet<>()).add(h.address().hostText()))));
        }
        Map<List<ReadObject>, Integer> out = new LinkedHashMap<>();
        on.forEach((network, holders) -> {
            Set<String> seen = new TreeSet<>();
            boolean repeated = holders.values().stream().anyMatch(hosts -> hosts.stream().anyMatch(h -> !seen.add(h)));
            if (holders.size() < 2 || repeated || declaredApart.contains(network.toString())
                    || firewallHeld.getOrDefault(network.toString(), Set.of()).stream().anyMatch(seen::contains)) {
                return;
            }
            Set<String> places = new TreeSet<>();
            networks.segments.values().stream().filter(s -> s.network().filter(network::equals).isPresent())
                    .forEach(s -> places.add(s.segmentId()));
            List<ReadObject> of = List.copyOf(holders.keySet());
            for (int i = 0; i < of.size(); i++) {
                for (int j = i + 1; j < of.size(); j++) {
                    ReadObject a = of.get(i);
                    ReadObject b = of.get(j);
                    if (compatible(a.sites, b.sites) && (places.size() < 2 || a.stands.stream()
                            .filter(s -> places.contains(s.segmentId()))
                            .anyMatch(s -> b.stands.stream().anyMatch(t -> t.segmentId().equals(s.segmentId()))))) {
                        out.merge(List.of(a, b), 1, Integer::sum);
                    }
                }
            }
        });
        return out;
    }

    /** Whether a network is small enough to be one link: /29 to /31. */
    private static final int LINK_LENGTH = 29;

    /**
     * The point-to-point ends of one device whose other side no read device and no firewall holds. A network both of
     * whose ends the device holds itself (a pair's own link) has no other side.
     */
    private static List<UnreadLink> unreadLinks(String id, ReadObject object, List<ReadObject> objects,
            Map<String, Set<String>> firewallHeld) {
        Map<Ipv4Prefix, Set<String>> ends = new TreeMap<>();
        object.held.values().forEach(of -> of.stream()
                .filter(h -> !h.virtualServer() && !h.management() && !h.noLink())
                .forEach(h -> ownNetwork(h).filter(n -> n.length() >= LINK_LENGTH)
                        .ifPresent(n -> ends.computeIfAbsent(n, k -> new TreeSet<>()).add(h.address().hostText()))));
        List<UnreadLink> out = new ArrayList<>();
        ends.forEach((network, own) -> {
            boolean read = !firewallHeld.getOrDefault(network.toString(), Set.of()).isEmpty() || objects.stream()
                    .anyMatch(other -> other != object && other.held.keySet().stream().anyMatch(network::contains));
            // The first and last address of a /30 and /29 are the network's own.
            int size = 1 << (32 - network.length());
            int usable = network.length() == 31 ? size : size - 2;
            if (read || own.size() >= usable) {
                return;
            }
            Set<String> far = new TreeSet<>();
            if (usable == 2) {
                long first = network.length() == 31 ? network.network() : network.network() + 1;
                for (long host = first; host < first + 2; host++) {
                    String text = new Ipv4Prefix.HostAddress(host, Optional.empty()).hostText();
                    if (!own.contains(text)) {
                        far.add(text);
                    }
                }
            } else {
                object.nextHops.keySet().stream().filter(a -> !own.contains(a)
                        && Ipv4Prefix.parseHost(a).filter(h -> network.contains(h.host())).isPresent()).forEach(far::add);
            }
            out.add(new UnreadLink(id, own.iterator().next(), network.toString(), List.copyOf(far)));
        });
        return out;
    }

    /**
     * Puts each read device on the segments its own networks equal or lie in. Where it already holds a gateway, those
     * pieces say which segments; else the site rules of the pieces decide, and a segment whose firewall holds the
     * device's own address is another network. Several segments left: none.
     */
    private static void stand(List<ReadObject> objects, Networks networks, Map<Net, List<Piece>> nets,
            Map<ReadObject, DeviceDraft> readDrafts, Map<String, String> boxOfNode, Map<String, String> copies,
            Map<String, String> siteOfNode, Map<Integer, Map<Long, Set<String>>> blocks) {
        Map<DeviceDraft, Set<String>> assigned = new HashMap<>();
        nets.values().forEach(pieces -> pieces.stream().filter(p -> p.read != null)
                .forEach(p -> assigned.computeIfAbsent(p.read, k -> new TreeSet<>()).add(p.key.segmentId())));
        for (ReadObject object : objects) {
            Set<String> withGateway = Optional.ofNullable(readDrafts.get(object)).map(assigned::get).orElse(Set.of());
            ownNetworks(object).forEach((own, addresses) -> {
                List<TopologyGraph.Segment> candidates = networks.holding(own);
                List<TopologyGraph.Segment> placed = candidates.stream()
                        .filter(c -> withGateway.contains(c.segmentId())).toList();
                if (placed.isEmpty()) {
                    placed = candidates.stream()
                            .filter(c -> compatible(object.sites, networks.firewallSites(c, siteOfNode)))
                            .filter(c -> !networks.holdsOneOf(c, addresses))
                            .toList();
                    placed = networks.withoutCopyOnly(placed, boxOfNode, copies);
                    if (placed.size() > 1) {
                        object.ambiguous = true;
                        return;
                    }
                }
                for (TopologyGraph.Segment segment : placed) {
                    Ipv4Prefix network = segment.network().orElseThrow();
                    addresses.forEach(h -> object.stands.add(new Stand(segment.segmentId(), network,
                            h.address().hostText(), h.floating(), h.management())));
                    location(blocks, network).ifPresent(object.standSites::add);
                    object.standFirewallSites.addAll(networks.firewallSites(segment, siteOfNode));
                }
            });
            if (!object.stands.isEmpty()) {
                draft(object, readDrafts);
            }
        }
    }

    /**
     * What holds the default next hop of a load balancer that stands in no network: one read switch or fabric
     * ({@code holder}) or one firewall unit ({@code nodeId}), else neither and {@code reason} says why not.
     */
    private record ByGateway(ReadObject holder, String nodeId, Set<String> addresses, Set<Ipv4Prefix> networks,
            String reason) {
        private boolean attached() {
            return reason == null;
        }
    }

    /**
     * The next hop is on a network of the load balancer's own. A read switch or fabric holds it on an equal network and a
     * site that does not contradict; a firewall unit holds it on a segment of that network, by the same site and
     * own-address rules as for standing there. Several holders decide nothing. Empty: no default next hop to ask about.
     */
    private static Optional<ByGateway> byDefaultGateway(ReadObject balancer, List<ReadObject> objects, Networks networks,
            Map<String, String> boxOfNode, Map<String, String> copies, Map<String, String> siteOfNode) {
        Set<Ipv4Prefix> own = ownNetworks(balancer).keySet();
        Set<ReadObject> devices = new LinkedHashSet<>();
        Map<String, String> byBox = new TreeMap<>();
        Set<String> addresses = new TreeSet<>();
        Set<Ipv4Prefix> met = new TreeSet<>();
        balancer.nextHops.forEach((address, defaultRoute) -> {
            long host = Ipv4Prefix.parseHost(address).orElseThrow().host();
            Optional<Ipv4Prefix> network = own.stream().filter(n -> n.contains(host))
                    .max(Comparator.comparingInt(Ipv4Prefix::length));
            // A route to an address of its own is a connected one.
            if (!defaultRoute || network.isEmpty() || balancer.held.containsKey(host)) {
                return;
            }
            addresses.add(address);
            met.add(network.get());
            objects.stream().filter(o -> SWITCHING.contains(o.kind))
                    .filter(o -> o.holds(host, network) && compatible(balancer.sites, o.sites))
                    .forEach(devices::add);
            firewallsAt(address, network.get(), balancer, networks, boxOfNode, siteOfNode, byBox);
        });
        if (addresses.isEmpty()) {
            return Optional.empty();
        }
        byBox.keySet().removeIf(box -> copies.containsKey(box) && byBox.containsKey(copies.get(box)));
        int holders = devices.size() + byBox.size();
        return Optional.of(new ByGateway(holders == 1 ? devices.stream().findFirst().orElse(null) : null,
                holders == 1 ? byBox.values().stream().findFirst().orElse(null) : null, addresses, met,
                holders == 1 ? null : holders == 0 ? DEFAULT_GATEWAY_NOT_READ : AMBIGUOUS_NETWORK));
    }

    /**
     * Adds, by box, the firewall units that hold the address on a segment of the load balancer's own network: by the same
     * site and own-address rules as for standing there.
     */
    private static void firewallsAt(String address, Ipv4Prefix network, ReadObject balancer, Networks networks,
            Map<String, String> boxOfNode, Map<String, String> siteOfNode, Map<String, String> byBox) {
        List<MiddleReadSource.Held> own = ownNetworks(balancer).get(network);
        networks.segments.values().stream()
                .filter(segment -> segment.network().filter(network::equals).isPresent()
                        && compatible(balancer.sites, networks.firewallSites(segment, siteOfNode))
                        && !networks.holdsOneOf(segment, own))
                .forEach(segment -> networks.held.get(segment.segmentId()).getOrDefault(address, Set.of())
                        .forEach(node -> byBox.merge(boxOfNode.get(node), node,
                                (a, b) -> a.compareTo(b) <= 0 ? a : b)));
    }

    /**
     * The firewall that holds the default next hop of a load balancer on a network of its own that it does not stand in (a
     * network found in several places: that address says which), by the rule of {@code byDefaultGateway} for that one
     * address. A device read that holds it too, or not exactly one firewall: null.
     */
    private static String firewallBeyondStands(String address, ReadObject balancer, List<ReadObject> objects,
            Networks networks, Map<String, String> boxOfNode, Map<String, String> copies,
            Map<String, String> siteOfNode) {
        long host = Ipv4Prefix.parseHost(address).orElseThrow().host();
        if (balancer.stands.stream().anyMatch(s -> s.network().contains(host))) {
            return null;
        }
        Optional<Ipv4Prefix> network = ownNetworks(balancer).keySet().stream().filter(n -> n.contains(host))
                .max(Comparator.comparingInt(Ipv4Prefix::length));
        if (network.isEmpty() || objects.stream().anyMatch(o -> o != balancer && o.holds(host, network)
                && compatible(balancer.sites, o.sites))) {
            return null;
        }
        Map<String, String> byBox = new TreeMap<>();
        firewallsAt(address, network.get(), balancer, networks, boxOfNode, siteOfNode, byBox);
        byBox.keySet().removeIf(box -> copies.containsKey(box) && byBox.containsKey(copies.get(box)));
        return byBox.size() == 1 ? byBox.values().iterator().next() : null;
    }

    /**
     * What holds one next hop of a read device: another read device on the same network, else or also a firewall on a
     * segment the device stands on, else the gateway of the drawing with that address there. Not exactly one: null.
     */
    private static String holderOf(String address, ReadObject from, Networks networks,
            Map<ReadObject, DeviceDraft> readDrafts, Map<DeviceDraft, String> deviceIds, Map<Group, String> gatewayIds,
            Map<String, String> boxOfNode, Map<String, String> copies) {
        long host = Ipv4Prefix.parseHost(address).orElseThrow().host();
        Optional<Ipv4Prefix> own = ownNetworks(from).keySet().stream().filter(n -> n.contains(host))
                .max(Comparator.comparingInt(Ipv4Prefix::length));
        Set<String> on = new TreeSet<>();
        from.stands.stream().filter(s -> s.network().contains(host)).forEach(s -> on.add(s.segmentId()));
        Set<String> holders = new TreeSet<>();
        own.ifPresent(network -> readDrafts.forEach((other, draft) -> {
            if (other == from || !deviceIds.containsKey(draft) || !other.holds(host, own)
                    || !compatible(from.sites, other.sites)) {
                return;
            }
            Set<String> theirs = new TreeSet<>();
            other.stands.stream().filter(s -> s.network().contains(host)).forEach(s -> theirs.add(s.segmentId()));
            // Both placed, on different segments of an equal network: two places, not one.
            if (compatible(on, theirs)) {
                holders.add(deviceIds.get(draft));
            }
        }));
        Map<String, String> byBox = new TreeMap<>();
        on.forEach(segment -> networks.held.get(segment).getOrDefault(address, Set.of())
                .forEach(node -> byBox.merge(boxOfNode.get(node), node, (a, b) -> a.compareTo(b) <= 0 ? a : b)));
        byBox.forEach((box, node) -> {
            if (!copies.containsKey(box) || !byBox.containsKey(copies.get(box))) {
                holders.add(node);
            }
        });
        if (holders.isEmpty()) {
            gatewayIds.keySet().stream()
                    .filter(g -> g.device != null && g.address().equals(address) && deviceIds.containsKey(g.device)
                            && g.pieces.stream().anyMatch(p -> on.contains(p.key.segmentId())))
                    .forEach(g -> holders.add(deviceIds.get(g.device)));
        }
        return holders.size() == 1 ? holders.iterator().next() : null;
    }

    private static Set<String> lower(Set<String> names) {
        Set<String> out = new TreeSet<>();
        names.forEach(n -> out.add(n.toLowerCase(Locale.ROOT)));
        return out;
    }

    /** The site with the most of the firewalls that send here by default, or at all when the address is public. */
    private static Unnamed unnamed(Group gateway, String reason, Map<String, String> boxOfNode, Map<String, String> copies,
            Map<String, String> siteOfBox) {
        boolean outside = Ipv4Prefix.parse(gateway.address()).orElseThrow().globallyReachable();
        Map<String, Set<String>> bySite = new TreeMap<>();
        gateway.uses().forEach((node, use) -> {
            String box = boxOfNode.get(node);
            if (!copies.containsKey(box) && (outside || use.defaultRoute)) {
                bySite.computeIfAbsent(siteOfBox.getOrDefault(box, ""), k -> new TreeSet<>()).add(box);
            }
        });
        String site = "";
        int most = 0;
        for (Map.Entry<String, Set<String>> of : bySite.entrySet()) {
            if (of.getValue().size() > most) {
                site = of.getKey();
                most = of.getValue().size();
            }
        }
        return new Unnamed(gateway, reason, site, most);
    }

    /** The devices the first tier with observations names most often: none, one, or several that tie. */
    private record Leaders(List<DeviceDraft> devices, boolean switching) {
        private Optional<DeviceDraft> one() {
            return devices.size() == 1 ? Optional.of(devices.get(0)) : Optional.empty();
        }
    }

    /** The pieces drawn as one gateway. */
    private static final class Group {
        private final List<Piece> pieces = new ArrayList<>();
        private final Set<String> sites = new TreeSet<>();
        private DeviceDraft device;
        private String apart;

        private Group(Piece first, DeviceDraft device) {
            this.device = device;
            add(first);
        }

        private void add(Piece piece) {
            pieces.add(piece);
            if (sites.isEmpty()) {
                sites.addAll(piece.sites);
            } else if (!piece.sites.isEmpty()) {
                sites.retainAll(piece.sites);
            }
        }

        private Set<Integer> said() {
            Set<Integer> out = new TreeSet<>();
            pieces.forEach(p -> p.said.forEach(o -> out.add(o.record())));
            return out;
        }

        private TopologyGraph.Segment segment() {
            return pieces.get(0).segment;
        }

        private String address() {
            return pieces.get(0).key.address();
        }

        /** Every unit once, with what it sends over any of the pieces. */
        private Map<String, Use> uses() {
            Map<String, Use> out = new TreeMap<>();
            pieces.forEach(p -> p.uses.forEach((node, use) -> {
                Use merged = out.computeIfAbsent(node, k -> new Use());
                merged.routes += use.routes;
                merged.defaultRoute |= use.defaultRoute;
                merged.interfaces.addAll(use.interfaces);
            }));
            return out;
        }
    }

    // ------------------------------------------------------------------ the computation

    static Result of(TopologyGraph graph, List<AccessPathStore.PathRecord> stored,
            Function<TopologyGraph.Node, PathFirewallRules.Identifiers> policies, List<Site> sites) {
        return of(graph, stored, policies, sites, List.of(), Limits.DEFAULT);
    }

    static Result of(TopologyGraph graph, List<AccessPathStore.PathRecord> stored,
            Function<TopologyGraph.Node, PathFirewallRules.Identifiers> policies, List<Site> sites,
            List<MiddleReadSource.Read> reads) {
        return of(graph, stored, policies, sites, reads, Limits.DEFAULT);
    }

    static Result of(TopologyGraph graph, List<AccessPathStore.PathRecord> stored,
            Function<TopologyGraph.Node, PathFirewallRules.Identifiers> policies, List<Site> sites,
            List<MiddleReadSource.Read> reads, Limits limits) {
        Map<String, Named> names = new TreeMap<>();
        List<Parsed> records = parse(stored, names);
        List<Unit> units = graph.nodes().stream()
                .filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD && !n.kind().routingOnly() && !n.members().isEmpty())
                .map(n -> new Unit(n, policies.apply(n)))
                .sorted(Comparator.comparing((Unit u) -> !u.cluster()).thenComparing(u -> u.node.nodeId()))
                .toList();

        // Every active route of every unit that leaves to an address records or a device read may name.
        Map<Key, Map<String, Use>> uses = new LinkedHashMap<>();
        Targets targets = new Targets(graph);
        for (Unit unit : units) {
            for (Entry entry : unit.table) {
                targets.of(unit.node, entry).ifPresent(key -> {
                    Use use = uses.computeIfAbsent(key, k -> new LinkedHashMap<>())
                            .computeIfAbsent(unit.node.nodeId(), k -> new Use());
                    use.routes++;
                    use.defaultRoute |= entry.prefix().length() == 0;
                    entry.route().interfaceName().ifPresent(use.interfaces::add);
                });
            }
        }

        Map<String, List<TopologyGraph.Attachment>> attachedByNode = new HashMap<>();
        graph.attachments().forEach(a -> attachedByNode.computeIfAbsent(a.nodeId(), k -> new ArrayList<>()).add(a));
        Map<String, TopologyGraph.Segment> segments = new HashMap<>();
        graph.segments().forEach(s -> segments.put(s.segmentId(), s));
        Map<String, Box> boxes = boxes(graph, units, segments, attachedByNode);
        Map<String, String> copies = copies(boxes);

        // What the records say: who stands beside whom, and at which address beside a firewall.
        Map<String, List<Unit>> candidates = new HashMap<>();
        Function<String, List<Unit>> unitsOf = name -> candidates.computeIfAbsent(name,
                n -> candidates(names.get(n), units));
        List<Observation> observations = new ArrayList<>();
        Set<Integer> dropped = new TreeSet<>();
        Map<String, Set<Integer>> hopRecords = new TreeMap<>();
        Map<List<String>, Set<Integer>> middleAdjacent = new LinkedHashMap<>();
        Map<List<String>, Set<Integer>> balancerBesideUnit = new LinkedHashMap<>();
        Set<Integer> saying = new TreeSet<>();
        Instant oldest = null;
        Instant newest = null;
        for (int i = 0; i < records.size(); i++) {
            Parsed record = records.get(i);
            for (List<Hop> route : record.routes()) {
                for (Hop hop : route) {
                    if (!hop.firewall()) {
                        saying.add(i);
                        hopRecords.computeIfAbsent(hop.name(), k -> new TreeSet<>()).add(i);
                    }
                }
                for (int h = 0; h + 1 < route.size(); h++) {
                    Hop first = route.get(h);
                    Hop second = route.get(h + 1);
                    if (!first.firewall() && !second.firewall()) {
                        if (!first.name().equals(second.name())) {
                            middleAdjacent.computeIfAbsent(List.of(first.name(), second.name()), k -> new TreeSet<>()).add(i);
                        }
                        continue;
                    }
                    if (first.firewall() && second.firewall()) {
                        continue;
                    }
                    boolean onward = first.firewall();
                    Hop firewall = onward ? first : second;
                    Hop middle = onward ? second : first;
                    Named named = names.get(middle.name());
                    if (LOAD_BALANCER.equals(kind(named.type(), named.vendor()))) {
                        int record0 = i;
                        oneUnit(withoutCopies(unitsOf.apply(firewall.name()), copies)).ifPresent(u -> balancerBesideUnit
                                .computeIfAbsent(List.of(middle.name(), u.node.nodeId()), k -> new TreeSet<>())
                                .add(record0));
                    }
                    Optional<Ipv4Prefix.HostAddress> towards = Ipv4Prefix.parseHost(onward ? record.destination() : record.source());
                    if (towards.isEmpty()) {
                        continue;
                    }
                    Agreement agreed = agree(unitsOf.apply(firewall.name()), towards.get().host(), copies);
                    if (agreed.disagree()) {
                        dropped.add(i);
                    } else if (agreed.unit() != null) {
                        Optional<Key> target = targets.of(agreed.unit().node, agreed.entry());
                        if (target.isPresent()) {
                            observations.add(new Observation(target.get(), middle.name(), onward, i,
                                    agreed.entry().prefix().length() == 0));
                        }
                    }
                }
            }
        }
        for (int i : saying) {
            Instant at = records.get(i).readAt();
            if (at != null) {
                oldest = oldest == null || at.isBefore(oldest) ? at : oldest;
                newest = newest == null || at.isAfter(newest) ? at : newest;
            }
        }

        // Hops drawn as one object: same vendor and type, beside each other, names equal but for their digits.
        Map<String, String> parent = new HashMap<>();
        for (List<String> pair : middleAdjacent.keySet()) {
            Named a = names.get(pair.get(0));
            Named b = names.get(pair.get(1));
            if (a.type().equalsIgnoreCase(b.type()) && a.vendor().equalsIgnoreCase(b.vendor())
                    && DIGITS.matcher(pair.get(0)).replaceAll("#").equals(DIGITS.matcher(pair.get(1)).replaceAll("#"))) {
                String ra = root(parent, pair.get(0));
                String rb = root(parent, pair.get(1));
                if (!ra.equals(rb)) {
                    parent.put(ra.compareTo(rb) < 0 ? rb : ra, ra.compareTo(rb) < 0 ? ra : rb);
                }
            }
        }
        Map<String, DeviceDraft> drafts = new TreeMap<>();
        Map<String, DeviceDraft> byHop = new HashMap<>();
        hopRecords.forEach((name, of) -> {
            String group = root(parent, name);
            Named named = names.get(group);
            DeviceDraft draft = drafts.computeIfAbsent("p:" + group,
                    k -> new DeviceDraft(k, kind(named.type(), named.vendor()), named.vendor()));
            draft.members.add(name);
            draft.records.addAll(of);
            byHop.put(name, draft);
        });

        Map<Key, List<Observation>> byKey = new HashMap<>();
        observations.forEach(o -> byKey.computeIfAbsent(o.key(), k -> new ArrayList<>()).add(o));
        Map<Integer, Map<Long, Set<String>>> blocks = blocks(sites);
        List<UnitSite> unitSites = unitSites(graph, blocks, segments, attachedByNode);
        Map<String, String> siteOfNode = new HashMap<>();
        unitSites.forEach(u -> siteOfNode.put(u.nodeId(), u.site()));
        Map<String, String> boxOfNode = new HashMap<>();
        units.forEach(u -> boxOfNode.put(u.node.nodeId(), u.box));

        Set<String> routing = new TreeSet<>();
        graph.nodes().stream().filter(n -> n.kind().routingOnly()).forEach(n -> routing.add(n.nodeId()));
        Map<Net, List<Piece>> nets = new TreeMap<>();
        uses.keySet().stream().sorted(Comparator.comparing(Key::segmentId).thenComparing(Key::address)).forEach(key -> {
            TopologyGraph.Segment segment = segments.get(key.segmentId());
            Piece piece = new Piece(key, segment, uses.get(key), byKey.getOrDefault(key, List.of()));
            piece.uses.keySet().forEach(node -> {
                String box = boxOfNode.get(node);
                if (!copies.containsKey(box)) {
                    piece.boxes.add(box);
                }
                Optional.ofNullable(siteOfNode.get(node)).ifPresent(piece.sites::add);
            });
            holds(graph, segment, routing, piece.holds);
            nets.computeIfAbsent(new Net(network(segment), key.address(), joinable(segment) ? "" : key.segmentId()),
                    k -> new ArrayList<>()).add(piece);
        });

        Map<String, Set<String>> firewallHeld = firewallHeld(graph, segments);
        Set<String> declaredApart = declaredApart(graph);
        nets.forEach((net, pieces) -> separate(pieces, boxOfNode, copies,
                firewallHeld.getOrDefault(net.network(), Set.of()).contains(net.address()),
                declaredApart.contains(net.network())));

        // Who holds each address by the devices' own word.
        List<ReadObject> objects = readObjects(reads, blocks);
        List<Claim> claimed = new ArrayList<>();
        Map<Net, List<ReadObject>> contested = new LinkedHashMap<>();
        nets.forEach((net, pieces) -> {
            if (!net.only().isEmpty()) {
                return;
            }
            long host = Ipv4Prefix.parseHost(net.address()).orElseThrow().host();
            Optional<Ipv4Prefix> network = pieces.get(0).segment.network();
            List<ReadObject> of = objects.stream().filter(o -> o.holds(host, network)).toList();
            if (of.size() == 1) {
                claimed.add(new Claim(of.get(0), pieces));
            } else if (of.size() > 1) {
                heldBySite(pieces, of, blocks).ifPresentOrElse(claimed::addAll, () -> contested.put(net, of));
            }
        });
        Map<ReadObject, DeviceDraft> readDrafts = new HashMap<>();
        merge(assignReads(claimed, readDrafts, byHop, boxOfNode), byHop);
        Networks networks = new Networks(graph, segments);
        stand(objects, networks, nets, readDrafts, boxOfNode, copies, siteOfNode, blocks);
        // Load balancers in no network of the map. Before names are joined: a holder drawn for one is then one object
        // with the records' device of its names.
        Set<DeviceDraft> onPieces = new LinkedHashSet<>();
        nets.values().forEach(pieces -> pieces.stream().filter(p -> p.read != null).forEach(p -> onPieces.add(p.read)));
        Map<ReadObject, ByGateway> byGateway = new LinkedHashMap<>();
        for (ReadObject object : objects) {
            DeviceDraft own = readDrafts.get(object);
            if (!LOAD_BALANCER.equals(object.kind) || !object.stands.isEmpty() || own != null && onPieces.contains(own)) {
                continue;
            }
            byDefaultGateway(object, objects, networks, boxOfNode, copies, siteOfNode)
                    .ifPresent(found -> byGateway.put(object, found));
        }
        byGateway.forEach((object, found) -> {
            if (found.attached()) {
                draft(object, readDrafts).meets.addAll(found.networks());
                if (found.holder() != null) {
                    draft(found.holder(), readDrafts).meets.addAll(found.networks());
                }
            }
        });
        Map<List<ReadObject>, Integer> shared = sharedNetworks(objects, networks, firewallHeld, declaredApart);
        shared.keySet().forEach(pair -> pair.forEach(object -> draft(object, readDrafts)));
        joinByName(nets, byHop, objects, readDrafts, blocks);
        Map<String, String> siteOfBox = new HashMap<>();
        siteOfNode.forEach((node, site) -> {
            if (boxOfNode.containsKey(node)) {
                siteOfBox.merge(boxOfNode.get(node), site, (a, b) -> a.compareTo(b) <= 0 ? a : b);
            }
        });
        List<Unnamed> unnamed = new ArrayList<>();

        List<Held> held = new ArrayList<>();
        List<Unheld> unheld = new ArrayList<>();
        Map<String, Integer> leftOut = new TreeMap<>();
        nets.forEach((net, pieces) -> {
            List<ReadObject> several = contested.get(net);
            if (several != null) {
                // Nothing is guessed, by the records neither.
                Set<Integer> said = new TreeSet<>();
                pieces.forEach(p -> p.said.forEach(o -> said.add(o.record())));
                unheld.add(new Unheld(net.address(), net.network().isEmpty() ? null : net.network(),
                        several.stream().flatMap(o -> o.names.stream()).sorted().toList(), said.size()));
                leftOut.merge(TWO_HOLD_IT, 1, Integer::sum);
                return;
            }
            List<Group> groups = gateways(pieces, byHop, boxOfNode);
            boolean anyDrawn = groups.stream().anyMatch(g -> g.device != null);
            for (Group group : groups) {
                List<Observation> said = group.pieces.stream().flatMap(p -> p.said.stream()).toList();
                if (group.device == null) {
                    String reason = anyDrawn && group.apart != null ? group.apart
                            : said.isEmpty() ? NO_RECORD
                            : leaders(said, byHop, users(group.pieces, boxOfNode)).devices().isEmpty() ? RECORD_NOT_USABLE
                            : RECORDS_DISAGREE;
                    Unnamed candidate = HELD_BY_FIREWALL.equals(reason) ? null
                            : unnamed(group, reason, boxOfNode, copies, siteOfBox);
                    if (candidate != null && candidate.firewalls() >= UNKNOWN_USERS) {
                        unnamed.add(candidate);
                    } else {
                        leftOut.merge(reason, 1, Integer::sum);
                    }
                    continue;
                }
                Set<Integer> forIt = new TreeSet<>();
                Set<Integer> against = new TreeSet<>();
                for (Observation o : said) {
                    DeviceDraft named = byHop.get(o.hop());
                    (named == group.device || group.device.aliases.contains(named) ? forIt : against).add(o.record());
                }
                against.removeAll(forIt);
                group.device.gateways.add(group);
                // A router that was read is drawn as what it is.
                if (ROUTER.equals(group.device.kind) && group.device.read == null
                        && firewalls(group.pieces) >= SWITCHING_USERS) {
                    group.device.kind = SWITCH;
                }
                held.add(new Held(group, group.device, forIt.size(), against.size()));
            }
        });

        // The unnamed gateways most firewalls of a site send to are boxes of their own; the others stay counted.
        unnamed.sort(Comparator.comparing(Unnamed::site).thenComparingInt(u -> -u.firewalls())
                .thenComparingLong(u -> Ipv4Prefix.parseHost(u.gateway().address()).orElseThrow().host())
                .thenComparing(u -> network(u.gateway().segment()))
                .thenComparing(u -> String.join(",", u.gateway().uses().keySet())));
        Map<String, Integer> boxed = new HashMap<>();
        for (Unnamed u : unnamed) {
            if (boxed.merge(u.site(), 1, Integer::sum) > UNKNOWN_PER_SITE) {
                leftOut.merge(u.reason(), 1, Integer::sum);
                continue;
            }
            DeviceDraft device = new DeviceDraft("u:" + u.gateway().address() + "/" + network(u.gateway().segment()) + "/"
                    + String.join(",", u.gateway().uses().keySet()), UNKNOWN_DEVICE, "");
            device.site = u.site().isEmpty() ? null : u.site();
            device.gateways.add(u.gateway());
            held.add(new Held(u.gateway(), device, 0, 0));
        }

        // Links between middle objects, and a load balancer beside a firewall.
        Map<List<DeviceDraft>, Set<Integer>> middleLinks = new LinkedHashMap<>();
        middleAdjacent.forEach((pair, of) -> {
            DeviceDraft a = byHop.get(pair.get(0));
            DeviceDraft b = byHop.get(pair.get(1));
            if (a != b) {
                middleLinks.computeIfAbsent(a.key.compareTo(b.key) < 0 ? List.of(a, b) : List.of(b, a),
                        k -> new TreeSet<>()).addAll(of);
            }
        });
        Map<List<DeviceDraft>, Integer> sharedLinks = new LinkedHashMap<>();
        shared.forEach((pair, count) -> {
            DeviceDraft a = readDrafts.get(pair.get(0));
            DeviceDraft b = readDrafts.get(pair.get(1));
            List<DeviceDraft> ends = a.key.compareTo(b.key) < 0 ? List.of(a, b) : List.of(b, a);
            sharedLinks.put(ends, count);
            middleLinks.computeIfAbsent(ends, k -> new TreeSet<>());
        });
        Set<DeviceDraft> drawn = new LinkedHashSet<>();
        held.forEach(h -> drawn.add(h.device()));
        middleLinks.keySet().forEach(drawn::addAll);
        balancerBesideUnit.keySet().forEach(pair -> drawn.add(byHop.get(pair.get(0))));
        readDrafts.forEach((object, draft) -> {
            if (!object.stands.isEmpty()) {
                drawn.add(draft);
            }
        });
        // A gateway the records gave a load balancer after all puts it in that network: not by its default gateway then.
        byGateway.keySet().removeIf(object -> readDrafts.containsKey(object) && !readDrafts.get(object).gateways.isEmpty());
        byGateway.forEach((object, found) -> {
            if (found.attached()) {
                drawn.add(readDrafts.get(object));
                if (found.holder() != null) {
                    drawn.add(readDrafts.get(found.holder()));
                }
            }
        });

        // ---- the lists -------------------------------------------------------------------------------------------
        List<DeviceDraft> ordered = drawn.stream()
                .sorted(Comparator.comparingInt((DeviceDraft d) -> KIND_ORDER.indexOf(d.kind))
                        .thenComparing(d -> d.members.isEmpty() ? "" : d.members.iterator().next())
                        .thenComparing(d -> d.key))
                .toList();
        Map<DeviceDraft, String> deviceIds = new LinkedHashMap<>();
        List<Device> devices = new ArrayList<>();
        for (DeviceDraft d : head(ordered, limits.devices())) {
            String id = "md-" + (devices.size() + 1);
            deviceIds.put(d, id);
            List<String> gatewaySites = new ArrayList<>();
            d.gateways.forEach(g -> site(blocks, g.segment(), g.address()).ifPresent(gatewaySites::add));
            if (d.read != null) {
                d.read.stands.stream().map(Stand::network).distinct()
                        .forEach(n -> location(blocks, n).ifPresent(gatewaySites::add));
            }
            if (gatewaySites.isEmpty()) {
                d.meets.forEach(n -> location(blocks, n).ifPresent(gatewaySites::add));
            }
            ByGateway attached = d.read == null ? null : byGateway.get(d.read);
            String attachedBy = attached != null && attached.attached() ? DEFAULT_GATEWAY
                    : !d.gateways.isEmpty() || d.read != null && !d.read.stands.isEmpty() ? NETWORK : null;
            Instant readAt = d.read != null ? d.read.readAt
                    : d.records.stream().map(i -> records.get(i).readAt()).filter(Objects::nonNull)
                            .max(Comparator.naturalOrder()).orElse(null);
            boolean together = d.members.size() > 1 && (d.read == null || d.unproven);
            devices.add(new Device(id, d.kind, d.vendor, List.copyOf(d.members), together,
                    UNKNOWN_DEVICE.equals(d.kind) ? d.site : most(gatewaySites).orElse(null),
                    UNKNOWN_DEVICE.equals(d.kind) ? NO_EVIDENCE : d.read != null ? DEVICE_READ : PATH_RECORDS,
                    d.records.size(), readAt, attachedBy, 0));
        }

        List<Held> placed = held.stream().filter(h -> deviceIds.containsKey(h.device()))
                .sorted(Comparator.comparingInt((Held h) -> ordered.indexOf(h.device()))
                        .thenComparingLong(h -> Ipv4Prefix.parseHost(h.gateway().address()).orElseThrow().host())
                        .thenComparing(h -> network(h.gateway().segment()))
                        .thenComparing(h -> String.join(",", h.gateway().uses().keySet())))
                .toList();
        Map<Group, String> gatewayIds = new LinkedHashMap<>();
        List<Gateway> gateways = new ArrayList<>();
        for (Held h : head(placed, limits.gateways())) {
            String id = "gw-" + (gateways.size() + 1);
            gatewayIds.put(h.gateway(), id);
            boolean outside = Ipv4Prefix.parse(h.gateway().address()).orElseThrow().globallyReachable();
            String network = network(h.gateway().segment());
            // A read holds the address of the network, not of one segment: it speaks for one piece no record does.
            int inferred = (int) h.gateway().pieces.stream().filter(p -> p.said.isEmpty()).count();
            if (inferred == h.gateway().pieces.size() && h.gateway().pieces.stream().anyMatch(p -> p.read != null)) {
                inferred--;
            }
            gateways.add(new Gateway(id, deviceIds.get(h.device()), h.gateway().address(),
                    network.isEmpty() ? null : network, outside, h.records(), h.against(), h.gateway().pieces.size(),
                    inferred, UNKNOWN_DEVICE.equals(h.device().kind) ? NO_EVIDENCE
                            : h.gateway().pieces.stream().anyMatch(p -> p.read == h.device()) ? DEVICE_READ : PATH_RECORDS));
        }

        List<Attachment> attachments = new ArrayList<>();
        int totalAttachments = 0;
        for (Held h : placed) {
            Map<String, Use> of = h.gateway().uses();
            totalAttachments += of.size();
            if (!gatewayIds.containsKey(h.gateway())) {
                continue;
            }
            Set<String> segmentIds = new TreeSet<>();
            h.gateway().pieces.forEach(p -> segmentIds.add(p.key.segmentId()));
            for (Map.Entry<String, Use> e : of.entrySet()) {
                if (attachments.size() < limits.attachments()) {
                    attachments.add(attachment(graph, gatewayIds.get(h.gateway()), e.getKey(), e.getValue(), segmentIds,
                            h.gateway().segment().network(), attachedByNode.getOrDefault(e.getKey(), List.of())));
                }
            }
        }

        List<Link> links = new ArrayList<>();
        middleLinks.forEach((pair, of) -> {
            if (deviceIds.containsKey(pair.get(0)) && deviceIds.containsKey(pair.get(1))) {
                String a = deviceIds.get(pair.get(0));
                String b = deviceIds.get(pair.get(1));
                int networkCount = sharedLinks.getOrDefault(pair, 0);
                links.add(ordered.indexOf(pair.get(0)) < ordered.indexOf(pair.get(1))
                        ? new Link(a, b, of.size(), networkCount) : new Link(b, a, of.size(), networkCount));
            }
        });
        // Several hops of one group beside one unit are one link.
        Map<List<String>, Set<Integer>> besides = new LinkedHashMap<>();
        balancerBesideUnit.forEach((pair, of) -> {
            String id = deviceIds.get(byHop.get(pair.get(0)));
            if (id != null) {
                besides.computeIfAbsent(List.of(id, pair.get(1)), k -> new TreeSet<>()).addAll(of);
            }
        });
        besides.forEach((pair, of) -> links.add(new Link(pair.get(0), pair.get(1), of.size())));

        // ---- where the read devices stand, where they send, and how many of them are drawn ------------------------
        Set<Set<String>> linked = new LinkedHashSet<>();
        links.forEach(l -> linked.add(new TreeSet<>(List.of(l.a(), l.b()))));
        Map<String, String> deviceOfGateway = new HashMap<>();
        gateways.forEach(g -> deviceOfGateway.put(g.id(), g.deviceId()));
        attachments.forEach(a -> linked.add(new TreeSet<>(List.of(deviceOfGateway.get(a.gatewayId()), a.nodeId()))));
        List<NetworkOf> networksOf = new ArrayList<>();
        List<NextHopOf> nextHops = new ArrayList<>();
        for (DeviceDraft d : ordered) {
            String id = deviceIds.get(d);
            if (id == null || d.read == null) {
                continue;
            }
            Map<List<String>, Boolean> standing = new TreeMap<>(Comparator.comparing((List<String> k) -> k.get(0))
                    .thenComparing(k -> k.get(1)));
            d.read.stands.forEach(s -> standing.merge(List.of(s.segmentId(), s.address()), s.floating(),
                    Boolean::logicalOr));
            standing.forEach((at, floating) -> networksOf.add(new NetworkOf(id, at.get(0), at.get(1), DEVICE_READ,
                    floating, d.read.stands.stream().anyMatch(s -> s.management() && s.segmentId().equals(at.get(0))
                            && s.address().equals(at.get(1))))));
            d.read.nextHops.entrySet().stream()
                    .sorted(Comparator.comparingLong(
                            (Map.Entry<String, Boolean> e) -> Ipv4Prefix.parseHost(e.getKey()).orElseThrow().host()))
                    .forEach(hop -> {
                        String address = hop.getKey();
                        // A route to an address of its own is a connected one.
                        if (d.read.held.containsKey(Ipv4Prefix.parseHost(address).orElseThrow().host())) {
                            return;
                        }
                        ByGateway found = byGateway.get(d.read);
                        // What attached it is what holds that address.
                        String known = found != null && found.attached() && found.addresses().contains(address)
                                ? found.holder() == null ? found.nodeId() : deviceIds.get(readDrafts.get(found.holder()))
                                : holderOf(address, d.read, networks, readDrafts, deviceIds, gatewayIds, boxOfNode,
                                        copies);
                        String holderId = known != null || !hop.getValue() || !LOAD_BALANCER.equals(d.read.kind) ? known
                                : firewallBeyondStands(address, d.read, objects, networks, boxOfNode, copies, siteOfNode);
                        nextHops.add(new NextHopOf(id, address, holderId, hop.getValue()));
                        if (hop.getValue() && holderId != null && !holderId.equals(id)
                                && linked.add(new TreeSet<>(List.of(id, holderId)))) {
                            links.add(number(id) <= number(holderId) ? new Link(id, holderId, 0)
                                    : new Link(holderId, id, 0));
                        }
                    });
        }
        Map<String, int[]> counted = new TreeMap<>(Comparator.comparingInt(KIND_ORDER::indexOf));
        Map<String, Map<String, Integer>> notDrawn = new HashMap<>();
        for (ReadObject object : objects) {
            int[] of = counted.computeIfAbsent(object.kind, k -> new int[2]);
            of[0] += object.deviceIds.size();
            DeviceDraft draft = readDrafts.get(object);
            if (draft != null && deviceIds.containsKey(draft)) {
                of[1] += object.deviceIds.size();
                continue;
            }
            String byDefault = Optional.ofNullable(byGateway.get(object)).map(ByGateway::reason).orElse(null);
            String reason = draft != null && drawn.contains(draft) ? OVER_LIMIT
                    : object.ambiguous || AMBIGUOUS_NETWORK.equals(byDefault) ? AMBIGUOUS_NETWORK
                    : byDefault != null ? byDefault
                    : !ownNetworks(object).isEmpty() ? NO_NETWORK_IN_MAP
                    : object.otherDomain > 0 ? OTHER_ROUTE_DOMAIN : NO_ADDRESS;
            notDrawn.computeIfAbsent(object.kind, k -> new TreeMap<>())
                    .merge(reason, object.deviceIds.size(), Integer::sum);
        }
        List<Coverage> coverage = counted.entrySet().stream().map(e -> new Coverage(e.getKey(), e.getValue()[0],
                e.getValue()[1], Collections.unmodifiableMap(notDrawn.getOrDefault(e.getKey(), Map.of())))).toList();
        links.sort(Comparator.comparingInt((Link l) -> number(l.a())).thenComparingInt(l -> number(l.b()))
                .thenComparing(Link::b));

        // ---- switches that are not drawn, ends nobody read answers, and who has a known link -----------------------
        List<Device> otherSwitches = new ArrayList<>();
        Map<ReadObject, String> listedIds = new LinkedHashMap<>();
        objects.forEach(object -> Optional.ofNullable(readDrafts.get(object)).map(deviceIds::get)
                .ifPresent(id -> listedIds.put(object, id)));
        List<ReadObject> undrawn = objects.stream()
                .filter(o -> (SWITCH.equals(o.kind) || ROUTER.equals(o.kind))
                        && (readDrafts.get(o) == null || !drawn.contains(readDrafts.get(o))))
                .sorted(Comparator.comparing((ReadObject o) -> o.names.isEmpty() ? "" : o.names.iterator().next())
                        .thenComparing(o -> o.key))
                .toList();
        for (ReadObject object : head(undrawn, limits.devices())) {
            String id = "md-" + (devices.size() + otherSwitches.size() + 1);
            listedIds.put(object, id);
            otherSwitches.add(new Device(id, object.kind, object.vendor, List.copyOf(object.names), false, null,
                    DEVICE_READ, 0, object.readAt, null, 0));
        }
        List<UnreadLink> unread = new ArrayList<>();
        Map<String, Integer> unreadOf = new HashMap<>();
        listedIds.forEach((object, id) -> {
            List<UnreadLink> of = unreadLinks(id, object, objects, firewallHeld);
            unreadOf.put(id, of.size());
            unread.addAll(of);
        });
        unread.sort(Comparator.comparingInt((UnreadLink u) -> number(u.deviceId())).thenComparing(UnreadLink::network));
        Set<String> withLink = new TreeSet<>();
        links.forEach(l -> {
            withLink.add(l.a());
            withLink.add(l.b());
        });
        attachments.forEach(a -> withLink.add(deviceOfGateway.get(a.gatewayId())));
        Map<String, Integer> linkedByKind = new TreeMap<>();
        listedIds.forEach((object, id) -> {
            if (withLink.contains(id)) {
                linkedByKind.merge(object.kind, object.deviceIds.size(), Integer::sum);
            }
        });
        // A device no evidence places takes the site of its linked neighbours, when those that have one all agree.
        Map<String, String> siteOfId = new HashMap<>();
        devices.stream().filter(d -> d.site() != null).forEach(d -> siteOfId.put(d.id(), d.site()));
        List<Device> sited = devices.stream().map(d -> {
            Set<String> around = new TreeSet<>();
            links.forEach(l -> {
                String other = l.a().equals(d.id()) ? l.b() : l.b().equals(d.id()) ? l.a() : null;
                if (other != null && siteOfId.containsKey(other)) {
                    around.add(siteOfId.get(other));
                }
            });
            String site = d.site() != null || UNKNOWN_DEVICE.equals(d.kind()) || around.size() != 1
                    ? d.site() : around.iterator().next();
            return new Device(d.id(), d.kind(), d.vendor(), d.members(), d.shownTogether(), site, d.evidence(),
                    d.records(), d.readAt(), d.attachedBy(), unreadOf.getOrDefault(d.id(), 0));
        }).toList();
        List<Device> others = otherSwitches.stream().map(d -> new Device(d.id(), d.kind(), d.vendor(), d.members(),
                false, null, d.evidence(), 0, d.readAt(), null, unreadOf.getOrDefault(d.id(), 0))).toList();

        Limits cut = new Limits(ordered.size() - devices.size(), held.size() - gateways.size(),
                totalAttachments - attachments.size(), Math.max(0, links.size() - limits.links()));
        // A switch or fabric that is a unit of the graph and a device here is drawn once, as the device.
        Set<String> drawnDevices = new TreeSet<>();
        deviceIds.keySet().stream().filter(d -> d.read != null).forEach(d -> drawnDevices.addAll(d.read.deviceIds));
        Set<String> drawnNodes = new TreeSet<>();
        graph.nodes().stream().filter(n -> n.kind().routingOnly() && !n.members().isEmpty()
                && n.members().stream().allMatch(m -> drawnDevices.contains(m.deviceId())))
                .forEach(n -> drawnNodes.add(n.nodeId()));
        List<UnitSite> sitesOfUnits = unitSites.stream().filter(u -> !drawnNodes.contains(u.nodeId())).toList();
        unheld.sort(Comparator.comparing((Unheld u) -> Ipv4Prefix.parseHost(u.address()).orElseThrow().host())
                .thenComparing(u -> Objects.toString(u.network(), "")));

        return new Result(!devices.isEmpty(), saying.size(), dropped.size(), oldest, newest, sited,
                List.copyOf(gateways), List.copyOf(attachments), List.copyOf(head(links, limits.links())),
                sitesOfUnits, standbyCopies(boxes, copies), Collections.unmodifiableMap(leftOut), cut,
                List.copyOf(head(unheld, limits.gateways())), Collections.unmodifiableSet(drawnNodes),
                List.copyOf(head(networksOf, limits.attachments())),
                Math.max(0, networksOf.size() - limits.attachments()),
                List.copyOf(head(nextHops, limits.attachments())), Math.max(0, nextHops.size() - limits.attachments()),
                coverage, Collections.unmodifiableMap(linkedByKind), others, undrawn.size() - others.size(),
                List.copyOf(head(unread, limits.links())), Math.max(0, unread.size() - limits.links()));
    }

    // ------------------------------------------------------------------ parsing

    private static List<Parsed> parse(List<AccessPathStore.PathRecord> stored, Map<String, Named> names) {
        List<AccessPathStore.PathRecord> ordered = stored.stream()
                .sorted(Comparator.comparing((AccessPathStore.PathRecord r) -> Objects.toString(r.sourceIp(), ""))
                        .thenComparing(r -> Objects.toString(r.destinationIp(), ""))
                        .thenComparing(r -> Objects.toString(r.readAt(), ""))
                        .thenComparing(r -> Objects.toString(r.detailJson(), "")))
                .toList();
        List<Parsed> out = new ArrayList<>();
        for (AccessPathStore.PathRecord record : ordered) {
            JsonNode root;
            try {
                root = record.detailJson() == null ? null : MAPPER.readTree(record.detailJson());
            } catch (IOException unreadable) {
                continue;
            }
            if (root == null || !root.path("routes").isArray()) {
                continue;
            }
            List<List<Hop>> routes = new ArrayList<>();
            for (JsonNode route : root.path("routes")) {
                Set<String> firewalls = new TreeSet<>();
                route.path("firewalls").forEach(f -> firewalls.add(f.path("name").asText()));
                List<Hop> hops = new ArrayList<>();
                for (JsonNode hop : route.path("hops")) {
                    String name = hop.path("name").asText();
                    if (name.isBlank()) {
                        continue;
                    }
                    Named named = names.computeIfAbsent(name, k -> new Named());
                    add(named.types, hop.path("type").asText());
                    add(named.vendors, hop.path("vendor").asText());
                    hops.add(new Hop(name, firewalls.contains(name)));
                }
                routes.add(hops);
            }
            for (AccessPathStore.HopRule rule : record.rules()) {
                Named named = names.computeIfAbsent(rule.firewall(), k -> new Named());
                add(named.ruleVendors, rule.vendor());
                add(named.ruleNames, rule.ruleName());
                if (rule.ruleUid() != null && !rule.ruleUid().isBlank()) {
                    named.uids.add(TufinFirewallTie.uid(rule.ruleUid()));
                }
            }
            out.add(new Parsed(record.sourceIp(), record.destinationIp(), record.readAt(), routes));
        }
        return out;
    }

    private static void add(Set<String> into, String value) {
        if (value != null && !value.isBlank()) {
            into.add(value);
        }
    }

    // ------------------------------------------------------------------ which unit, which address

    private static List<Unit> candidates(Named named, List<Unit> units) {
        TufinFirewallTie.Rules said = named.rules();
        return units.stream().filter(u -> u.rules.holds(said)).toList();
    }

    /** The one firewall among the candidates: the only cluster, else the only box (a standby copy shares its policy). */
    private static Optional<Unit> oneUnit(List<Unit> candidates) {
        for (Predicate<Unit> of : List.<Predicate<Unit>>of(Unit::cluster, u -> true)) {
            List<Unit> some = candidates.stream().filter(of).toList();
            if (some.stream().map(u -> u.box).distinct().count() == 1) {
                return Optional.of(some.get(0));
            }
        }
        return Optional.empty();
    }

    private record Agreement(Unit unit, Entry entry, boolean disagree) {
    }

    /** The candidates without the standby copies of other candidates. */
    private static List<Unit> withoutCopies(List<Unit> candidates, Map<String, String> copies) {
        Set<String> here = new TreeSet<>();
        candidates.forEach(u -> here.add(u.box));
        return candidates.stream().filter(u -> !copies.containsKey(u.box) || !here.contains(copies.get(u.box))).toList();
    }

    /**
     * Every candidate with a route to the address must give the same next hop address. A standby copy is asked only when
     * the firewall it copies has no route there.
     */
    private static Agreement agree(List<Unit> candidates, long towards, Map<String, String> copies) {
        Set<Set<Optional<String>>> answers = new LinkedHashSet<>();
        Unit unit = null;
        Entry entry = null;
        for (Unit candidate : withoutCopies(candidates.stream().filter(u -> !u.best(towards).isEmpty()).toList(),
                copies)) {
            List<Entry> best = candidate.best(towards);
            Set<Optional<String>> hops = new LinkedHashSet<>();
            best.forEach(e -> hops.add(e.nextHop()));
            answers.add(hops);
            if (unit == null) {
                unit = candidate;
                entry = best.get(0);
            }
        }
        if (answers.size() > 1) {
            return new Agreement(null, null, true);
        }
        // Equal-cost next hops, or a connected route: no one address.
        boolean one = answers.size() == 1 && answers.iterator().next().size() == 1
                && answers.iterator().next().iterator().next().isPresent();
        return one ? new Agreement(unit, entry, false) : new Agreement(null, null, false);
    }

    // ------------------------------------------------------------------ who holds it

    private static Leaders leaders(List<Observation> said, Map<String, DeviceDraft> byHop, int firewalls) {
        Predicate<Observation> switching = o -> SWITCHING.contains(byHop.get(o.hop()).kind);
        List<Predicate<Observation>> tiers = List.of(
                o -> o.onward() && switching.test(o),
                o -> !o.onward() && switching.test(o) && (o.defaultRoute() || firewalls >= 2),
                o -> LOAD_BALANCER.equals(byHop.get(o.hop()).kind),
                o -> o.onward() && OTHER.equals(byHop.get(o.hop()).kind));
        for (int tier = 0; tier < tiers.size(); tier++) {
            Map<DeviceDraft, Set<Integer>> counts = new LinkedHashMap<>();
            said.stream().filter(tiers.get(tier)).forEach(o -> counts
                    .computeIfAbsent(byHop.get(o.hop()), k -> new TreeSet<>()).add(o.record()));
            if (!counts.isEmpty()) {
                int most = counts.values().stream().mapToInt(Set::size).max().orElse(0);
                return new Leaders(counts.keySet().stream().filter(d -> counts.get(d).size() == most).toList(), tier < 2);
            }
        }
        return new Leaders(List.of(), false);
    }

    // ------------------------------------------------------------------ which pieces are one gateway

    private static boolean joinable(TopologyGraph.Segment segment) {
        return segment.kind() != TopologyGraph.SegmentKind.VSX_WARP && segment.kind() != TopologyGraph.SegmentKind.MANUAL
                && segment.network().isPresent();
    }

    /**
     * The addresses firewalls hold on a segment, with who holds each: the attachments and the cluster members' own
     * addresses. What a switch or fabric holds is the read's to say, whether or not it is a unit of the graph.
     */
    private static void holds(TopologyGraph graph, TopologyGraph.Segment segment, Set<String> routing,
            Map<String, Set<String>> into) {
        for (TopologyGraph.Attachment a : graph.attachmentsOn(segment.segmentId())) {
            if (routing.contains(a.nodeId())) {
                continue;
            }
            hosts(a.address().stream()).forEach(h -> into.computeIfAbsent(h, k -> new TreeSet<>()).add(a.nodeId()));
            for (TopologyGraph.MemberAddress m : graph.memberAddresses(a.nodeId())) {
                if (within(segment, m.address())) {
                    hosts(java.util.stream.Stream.of(m.address()))
                            .forEach(h -> into.computeIfAbsent(h, k -> new TreeSet<>()).add(a.nodeId()));
                }
            }
        }
    }

    private static boolean within(TopologyGraph.Segment segment, String address) {
        return segment.network().isPresent() && Ipv4Prefix.parseHost(address)
                .filter(h -> segment.network().get().contains(h.host())).isPresent();
    }

    /** Network -> the addresses a firewall holds on any segment of it. */
    private static Map<String, Set<String>> firewallHeld(TopologyGraph graph, Map<String, TopologyGraph.Segment> segments) {
        Set<String> firewalls = new TreeSet<>();
        graph.nodes().stream().filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD && !n.kind().routingOnly())
                .forEach(n -> firewalls.add(n.nodeId()));
        Map<String, Set<String>> out = new HashMap<>();
        for (TopologyGraph.Attachment a : graph.attachments()) {
            TopologyGraph.Segment segment = segments.get(a.segmentId());
            if (!firewalls.contains(a.nodeId()) || segment.network().isEmpty()) {
                continue;
            }
            Set<String> held = out.computeIfAbsent(network(segment), k -> new TreeSet<>());
            held.addAll(hosts(a.address().stream()));
            held.addAll(hosts(graph.memberAddresses(a.nodeId()).stream().map(TopologyGraph.MemberAddress::address)
                    .filter(address -> within(segment, address))));
        }
        return out;
    }

    /** Networks an operator override declared apart, every pair of them. */
    private static Set<String> declaredApart(TopologyGraph graph) {
        Set<String> out = new TreeSet<>();
        graph.conflicts().stream()
                .filter(c -> c.kind() == TopologyGraph.ConflictKind.DUPLICATE_PRIVATE_PREFIX
                        && c.resolution() == TopologyGraph.Resolution.OVERRIDDEN)
                .forEach(c -> c.network().ifPresent(n -> out.add(n.toString())));
        return out;
    }

    /** Firewalls (standby copies not counted) over the pieces. */
    private static int firewalls(List<Piece> pieces) {
        Set<String> out = new TreeSet<>();
        pieces.forEach(p -> out.addAll(p.boxes));
        return out.size();
    }

    /** Every box that sends to one of the pieces, a standby copy included: the threshold of a return record. */
    private static int users(List<Piece> pieces, Map<String, String> boxOfNode) {
        Set<String> out = new TreeSet<>();
        pieces.forEach(p -> p.uses.keySet().forEach(node -> out.add(boxOfNode.get(node))));
        return out.size();
    }

    private static boolean compatible(Set<String> a, Set<String> b) {
        return a.isEmpty() || b.isEmpty() || a.stream().anyMatch(b::contains);
    }

    /** Its records name, most often, a switching device that is not this one, or only devices unlike this one. */
    private static boolean contradicts(Leaders own, DeviceDraft device) {
        return !own.devices().isEmpty() && !own.devices().contains(device)
                && (own.switching() || !SWITCHING.contains(device.kind));
    }

    /** Marks the pieces of one network and next hop address that may not join. */
    private static void separate(List<Piece> pieces, Map<String, String> boxOfNode, Map<String, String> copies,
            boolean firewallHeld, boolean declaredApart) {
        if (pieces.size() > 1) {
            if (firewallHeld || declaredApart) {
                pieces.forEach(p -> p.apart = firewallHeld ? HELD_BY_FIREWALL : DECLARED_APART);
            } else {
                separateRepeated(pieces, boxOfNode, copies);
            }
        }
    }

    /**
     * The pieces of one network and next hop address as the gateways of the drawing. They are one gateway unless: two of
     * them hold one address (a standby copy and its original are one holder), a firewall holds the next hop, an override
     * declared them apart, their sites differ, or their records or device reads name different devices. A piece that
     * names no device joins the one gateway it fits; where it fits several equally, none.
     */
    private static List<Group> gateways(List<Piece> pieces, Map<String, DeviceDraft> byHop,
            Map<String, String> boxOfNode) {
        List<Piece> open = pieces.stream().filter(p -> p.apart == null).toList();
        Map<Piece, Leaders> own = new HashMap<>();
        for (Piece piece : pieces) {
            // The two-user threshold counts the firewalls of every piece this one may be drawn with.
            List<Piece> with = piece.apart != null ? List.of(piece)
                    : open.stream().filter(o -> compatible(o.sites, piece.sites)).toList();
            own.put(piece, piece.read != null ? new Leaders(List.of(piece.read), true)
                    : leaders(piece.said, byHop, users(with, boxOfNode)));
        }

        List<Group> out = new ArrayList<>();
        for (Piece piece : pieces) {
            if (piece.apart != null) {
                Group alone = new Group(piece, own.get(piece).one().orElse(null));
                alone.apart = piece.apart;
                out.add(alone);
            }
        }
        // Pieces with a known site first: a piece without one never decides which sites there are.
        Comparator<Piece> order = Comparator.comparing((Piece p) -> p.sites.isEmpty()).thenComparing(p -> p.read == null)
                .thenComparing(p -> -p.said.size()).thenComparing(p -> p.key.segmentId());
        boolean anySwitching = open.stream().anyMatch(p -> own.get(p).switching() && own.get(p).one().isPresent());
        Predicate<Piece> naming = p -> own.get(p).one().isPresent() && (own.get(p).switching() || !anySwitching);

        List<Group> named = new ArrayList<>();
        open.stream().filter(naming).sorted(order).forEach(piece -> {
            DeviceDraft device = own.get(piece).one().orElseThrow();
            List<Group> fits = named.stream()
                    .filter(g -> g.device == device && compatible(g.sites, piece.sites)).toList();
            if (fits.size() == 1) {
                fits.get(0).add(piece);
            } else {
                Group group = new Group(piece, device);
                if (!named.isEmpty()) {
                    group.apart = named.stream().anyMatch(g -> g.device == device) ? SITE_DIFFERS : DEVICE_DIFFERS;
                }
                named.add(group);
            }
        });
        List<Piece> others = open.stream().filter(naming.negate()).sorted(order).toList();
        if (!named.isEmpty()) {
            // Weighed before anything joins, so the order of the others decides nothing.
            Map<Group, Integer> weight = new HashMap<>();
            named.forEach(g -> weight.put(g, g.said().size()));
            for (Piece piece : others) {
                List<Group> here = named.stream().filter(g -> compatible(g.sites, piece.sites)).toList();
                List<Group> fits = here.stream().filter(g -> !contradicts(own.get(piece), g.device)).toList();
                int most = fits.stream().mapToInt(weight::get).max().orElse(0);
                List<Group> first = fits.stream().filter(g -> weight.get(g) == most).toList();
                if (first.size() == 1) {
                    first.get(0).add(piece);
                } else {
                    Group alone = new Group(piece, own.get(piece).one().orElse(null));
                    alone.apart = here.isEmpty() ? SITE_DIFFERS : fits.isEmpty() ? DEVICE_DIFFERS : SEVERAL_FIT;
                    out.add(alone);
                }
            }
            out.addAll(named);
            return out;
        }

        // No piece names a device by itself: they are one network per site, and their records are read together.
        List<Group> bySite = new ArrayList<>();
        for (Piece piece : others) {
            List<Group> fits = bySite.stream().filter(g -> compatible(g.sites, piece.sites)).toList();
            if (fits.size() == 1) {
                fits.get(0).add(piece);
            } else {
                Group group = new Group(piece, null);
                if (!bySite.isEmpty()) {
                    group.apart = fits.isEmpty() ? SITE_DIFFERS : SEVERAL_FIT;
                }
                bySite.add(group);
            }
        }
        for (Group group : bySite) {
            List<Observation> said = group.pieces.stream().flatMap(p -> p.said.stream()).toList();
            group.device = leaders(said, byHop, users(group.pieces, boxOfNode)).one().orElse(null);
            if (group.device != null) {
                for (Piece piece : List.copyOf(group.pieces)) {
                    if (group.pieces.size() > 1 && contradicts(own.get(piece), group.device)) {
                        group.pieces.remove(piece);
                        Group alone = new Group(piece, null);
                        alone.apart = DEVICE_DIFFERS;
                        out.add(alone);
                    }
                }
            }
        }
        out.addAll(bySite);
        return out;
    }

    /**
     * A piece that holds an address another piece holds is another network. The one with more evidence (a record, then
     * more firewalls) stays in the join; where none has more, none does.
     */
    private static void separateRepeated(List<Piece> pieces, Map<String, String> boxOfNode, Map<String, String> copies) {
        Map<String, List<Piece>> holding = new TreeMap<>();
        pieces.forEach(p -> p.holds.keySet().forEach(a -> holding.computeIfAbsent(a, k -> new ArrayList<>()).add(p)));
        Comparator<Piece> evidence = Comparator.comparing((Piece p) -> !p.said.isEmpty())
                .thenComparing(p -> p.boxes.size());
        Set<Piece> repeated = new LinkedHashSet<>();
        holding.forEach((address, of) -> {
            List<Piece> involved = of.stream().filter(p -> of.stream().anyMatch(q -> q != p
                    && !oneHolder(p.holds.get(address), q.holds.get(address), boxOfNode, copies))).toList();
            if (involved.isEmpty()) {
                return;
            }
            Piece best = involved.stream().max(evidence).orElseThrow();
            boolean one = involved.stream().filter(p -> evidence.compare(p, best) == 0).count() == 1;
            involved.stream().filter(p -> !one || p != best).forEach(repeated::add);
        });
        repeated.forEach(p -> p.apart = SAME_IP_ELSEWHERE);
    }

    /** Whether every holder on one side is the same unit as, or a standby copy relative of, every holder on the other. */
    private static boolean oneHolder(Set<String> a, Set<String> b, Map<String, String> boxOfNode,
            Map<String, String> copies) {
        return a.stream().allMatch(x -> b.stream().allMatch(y -> {
            if (x.equals(y)) {
                return true;
            }
            String bx = boxOfNode.getOrDefault(x, x);
            String by = boxOfNode.getOrDefault(y, y);
            return !bx.equals(by) && copies.getOrDefault(bx, bx).equals(copies.getOrDefault(by, by));
        }));
    }

    private static Attachment attachment(TopologyGraph graph, String gatewayId, String nodeId, Use use,
            Set<String> segmentIds, Optional<Ipv4Prefix> network, List<TopologyGraph.Attachment> ofNode) {
        List<TopologyGraph.Attachment> on = ofNode.stream().filter(a -> segmentIds.contains(a.segmentId()))
                .sorted(Comparator.comparing((TopologyGraph.Attachment a) -> !a.interfaceName()
                        .filter(use.interfaces::contains).isPresent())
                        .thenComparing(a -> a.interfaceName().orElse(""))
                        .thenComparing(a -> a.address().orElse("")))
                .toList();
        List<String> virtual = hosts(on.stream()
                .filter(a -> a.addressRole().filter(InventoryAddress.ROLE_CLUSTER_VIRTUAL::equals).isPresent())
                .flatMap(a -> a.address().stream()));
        List<String> members = hosts(graph.memberAddresses(nodeId).stream()
                .filter(m -> network.isPresent() && Ipv4Prefix.parseHost(m.address())
                        .filter(h -> network.get().contains(h.host())).isPresent())
                .sorted(Comparator.comparing((TopologyGraph.MemberAddress m) -> !m.activeMember())
                        .thenComparingLong(m -> Ipv4Prefix.parseHost(m.address()).orElseThrow().host()))
                .map(TopologyGraph.MemberAddress::address));
        Set<String> all = new LinkedHashSet<>(virtual);
        all.addAll(members);
        all.addAll(hosts(on.stream().flatMap(a -> a.address().stream())));
        List<String> addresses = new ArrayList<>(all);
        String interfaceName = on.stream().flatMap(a -> a.interfaceName().stream()).findFirst()
                .orElse(use.interfaces.isEmpty() ? null : use.interfaces.iterator().next());
        return new Attachment(gatewayId, nodeId, addresses.isEmpty() ? null : addresses.get(0),
                addresses.isEmpty() ? List.of() : List.copyOf(addresses.subList(1, addresses.size())), interfaceName,
                use.routes, use.defaultRoute);
    }

    private static List<String> hosts(java.util.stream.Stream<String> addresses) {
        return addresses.map(a -> Ipv4Prefix.parseHost(a).map(Ipv4Prefix.HostAddress::hostText).orElse(null))
                .filter(Objects::nonNull).distinct().toList();
    }

    // ------------------------------------------------------------------ sites

    private static Map<Integer, Map<Long, Set<String>>> blocks(List<Site> sites) {
        Map<Integer, Map<Long, Set<String>>> out = new TreeMap<>(Comparator.reverseOrder());
        sites.forEach(s -> out.computeIfAbsent(s.block().length(), k -> new HashMap<>())
                .computeIfAbsent(s.block().network(), k -> new TreeSet<>()).add(s.location()));
        return out;
    }

    /** The location of the most specific block that holds the whole network (or the address); none when they disagree. */
    private static Optional<String> location(Map<Integer, Map<Long, Set<String>>> blocks, Ipv4Prefix network) {
        for (Map.Entry<Integer, Map<Long, Set<String>>> length : blocks.entrySet()) {
            if (length.getKey() > network.length()) {
                continue;
            }
            Set<String> found = length.getValue().get(new Ipv4Prefix(network.network(), length.getKey()).network());
            if (found != null) {
                return found.size() == 1 ? Optional.of(found.iterator().next()) : Optional.empty();
            }
        }
        return Optional.empty();
    }

    private static Optional<String> site(Map<Integer, Map<Long, Set<String>>> blocks, TopologyGraph.Segment segment,
            String address) {
        return segment.network().or(() -> Ipv4Prefix.parse(address)).flatMap(n -> location(blocks, n));
    }

    /** The value most entries have; empty when there is none or two tie. */
    private static Optional<String> most(List<String> values) {
        Map<String, Integer> counts = new TreeMap<>();
        values.forEach(v -> counts.merge(v, 1, Integer::sum));
        int most = counts.values().stream().mapToInt(Integer::intValue).max().orElse(0);
        List<String> first = counts.keySet().stream().filter(v -> counts.get(v) == most).toList();
        return first.size() == 1 ? Optional.of(first.get(0)) : Optional.empty();
    }

    private static List<UnitSite> unitSites(TopologyGraph graph, Map<Integer, Map<Long, Set<String>>> blocks,
            Map<String, TopologyGraph.Segment> segments, Map<String, List<TopologyGraph.Attachment>> attachedByNode) {
        List<UnitSite> out = new ArrayList<>();
        graph.nodes().stream().filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD)
                .map(TopologyGraph.Node::nodeId).sorted().forEach(nodeId -> {
                    List<String> found = new ArrayList<>();
                    attachedByNode.getOrDefault(nodeId, List.of()).stream()
                            .flatMap(a -> segments.get(a.segmentId()).network().stream()).distinct()
                            .forEach(n -> location(blocks, n).ifPresent(found::add));
                    most(found).ifPresent(site -> out.add(new UnitSite(nodeId, site)));
                });
        return List.copyOf(out);
    }

    // ------------------------------------------------------------------ standby copies

    private static final class Box {
        private final Set<String> nodeIds = new TreeSet<>();
        private final Set<String> devices = new TreeSet<>();
        private final Set<String> networks = new TreeSet<>();
        private final Set<String> addresses = new TreeSet<>();
        private boolean cluster;
    }

    private static Map<String, Box> boxes(TopologyGraph graph, List<Unit> units,
            Map<String, TopologyGraph.Segment> segments, Map<String, List<TopologyGraph.Attachment>> attachedByNode) {
        Map<String, Box> boxes = new TreeMap<>();
        for (Unit unit : units) {
            Box box = boxes.computeIfAbsent(unit.box, k -> new Box());
            box.cluster = unit.cluster();
            box.nodeIds.add(unit.node.nodeId());
            unit.node.members().forEach(m -> box.devices.add(m.deviceId()));
            for (TopologyGraph.Attachment a : attachedByNode.getOrDefault(unit.node.nodeId(), List.of())) {
                segments.get(a.segmentId()).network().ifPresent(n -> box.networks.add(n.toString()));
                box.addresses.addAll(hosts(a.address().stream()));
            }
            graph.memberAddresses(unit.node.nodeId()).forEach(m -> box.addresses.add(m.address()));
        }
        return boxes;
    }

    /**
     * Standby copy -> the box it copies: a single device without a cluster reference that shares at least 80 % and at least
     * two of its networks with one other firewall, and at least half of whose addresses are also addresses of that one. Two
     * single devices that are each other's copy are listed once.
     */
    private static Map<String, String> copies(Map<String, Box> boxes) {
        Map<String, List<String>> copyOf = new TreeMap<>();
        boxes.forEach((key, single) -> {
            if (single.cluster || single.devices.size() != 1 || single.addresses.isEmpty()) {
                return;
            }
            copyOf.put(key, boxes.entrySet().stream().filter(other -> !other.getKey().equals(key)).filter(other -> {
                long networks = single.networks.stream().filter(other.getValue().networks::contains).count();
                long addresses = single.addresses.stream().filter(other.getValue().addresses::contains).count();
                return networks >= 2 && networks * 5 >= single.networks.size() * 4L
                        && addresses * 2 >= single.addresses.size();
            }).map(Map.Entry::getKey).toList());
        });
        Map<String, String> out = new TreeMap<>();
        copyOf.forEach((key, others) -> {
            if (others.size() != 1) {
                return;
            }
            String other = others.get(0);
            if (key.compareTo(other) < 0 && List.of(key).equals(copyOf.get(other))) {
                return;
            }
            out.put(key, other);
        });
        return out;
    }

    private static List<StandbyCopy> standbyCopies(Map<String, Box> boxes, Map<String, String> copies) {
        List<StandbyCopy> out = new ArrayList<>();
        copies.forEach((key, other) -> {
            Box single = boxes.get(key);
            int same = (int) single.addresses.stream().filter(boxes.get(other).addresses::contains).count();
            out.add(new StandbyCopy(List.copyOf(single.nodeIds), List.copyOf(boxes.get(other).nodeIds), same,
                    single.addresses.size()));
        });
        out.sort(Comparator.comparing(c -> c.nodeIds().get(0)));
        return List.copyOf(out);
    }

    // ------------------------------------------------------------------ small things

    private static String network(TopologyGraph.Segment segment) {
        return segment.network().map(Ipv4Prefix::toString).orElse("");
    }

    private static String root(Map<String, String> parent, String name) {
        String at = name;
        while (parent.containsKey(at)) {
            at = parent.get(at);
        }
        return at;
    }

    /** The running number of a middle id; a node id sorts after every middle id. */
    private static int number(String id) {
        return id.startsWith("md-") ? Integer.parseInt(id.substring(3)) : Integer.MAX_VALUE;
    }

    private static <T> List<T> head(List<T> list, int max) {
        return list.size() <= max ? list : list.subList(0, max);
    }
}
