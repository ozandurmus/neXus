package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.MapMiddleSource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.privacy.AlreadyProjected;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The {@code middle} object of the Network map ({@link PathMiddle}): read only, asks neither Tufin nor a device, and for
 * the drawing only. Computed once per topology snapshot and newest path record. In the masked answer names and sites are
 * projected here; addresses stay under the keys the response advice masks, so they equal the rest of the map's.
 */
public final class PathMiddleService implements MapMiddleSource {

    static final int MAX_RECORDS = 2_000;
    /** Vendor words that are products, though the closed-word rule would refuse them. */
    private static final Set<String> PRODUCTS = Set.of("f5", "f5 networks", "f5_bigip", "citrix_adc");

    private static final Logger LOG = LoggerFactory.getLogger(PathMiddleService.class);

    private final AccessPathStore store;
    private final Supplier<Function<TopologyGraph.Node, PathFirewallRules.Identifiers>> policies;
    private final IpamNetworkRepository ipam;
    private final AccessPathMasking masking;
    private final MiddleReadSource reads;

    private record Key(String snapshotId, AccessPathStore.PathRecordStamp stamp, String reads) {
    }

    private Key key;
    private PathMiddle.Result held;

    /** {@code ipam} may be null: no sites then. */
    public PathMiddleService(AccessPathStore store,
            Supplier<Function<TopologyGraph.Node, PathFirewallRules.Identifiers>> policies, IpamNetworkRepository ipam,
            TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips, MiddleReadSource reads) {
        this.store = Objects.requireNonNull(store, "store");
        this.policies = Objects.requireNonNull(policies, "policies");
        this.ipam = ipam;
        this.masking = new AccessPathMasking(names, ips);
        this.reads = Objects.requireNonNull(reads, "reads");
    }

    @Override
    public Optional<Middle> middle(TopologyGraph graph, boolean masked) {
        if (masked && !masking.available()) {
            return Optional.empty();
        }
        try {
            PathMiddle.Result result = result(graph);
            return Optional.of(new Middle(view(result, masked), result.drawnNodeIds()));
        } catch (RuntimeException failed) {
            // The map is still answered; without the object the screen shows it as before.
            LOG.warn("path middle not answered: {}", failed.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    private synchronized PathMiddle.Result result(TopologyGraph graph) {
        Key wanted = new Key(graph.snapshotId(), store.pathRecordStamp(), reads.stamp());
        if (!wanted.equals(key)) {
            held = PathMiddle.of(graph, store.newestPathRecords(MAX_RECORDS), policies.get(), sites(), reads.load());
            key = wanted;
        }
        return held;
    }

    private List<PathMiddle.Site> sites() {
        if (ipam == null) {
            return List.of();
        }
        List<PathMiddle.Site> out = new ArrayList<>();
        for (IpamNetworkRepository.Network n : ipam.all()) {
            String location = n.row().attributes().location();
            if (IpamNetworkRepository.ACTIVE.equals(n.state()) && location != null && !location.isBlank()) {
                Ipv4Prefix.parse(n.row().block())
                        .ifPresent(block -> out.add(new PathMiddle.Site(block, location.strip())));
            }
        }
        return out;
    }

    private Map<String, Object> view(PathMiddle.Result r, boolean masked) {
        Function<String, Object> text = masked ? v -> v == null ? null : new AlreadyProjected(v) : v -> v;
        UnaryOperator<String> device = masked ? masking::device : v -> v;
        Map<String, String> siteNames = masked ? numberedSites(r) : Map.of();
        Function<String, Object> site = v -> v == null ? null : text.apply(masked ? siteNames.get(v) : v);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", r.built() ? "BUILT" : "NONE");
        out.put("records", r.records());
        out.put("records_dropped", r.recordsDropped());
        out.put("oldest_record_at", time(r.oldestRecordAt()));
        out.put("newest_record_at", time(r.newestRecordAt()));
        Function<PathMiddle.Device, Map<String, Object>> deviceRow = d -> {
            List<String> members = d.members().stream().map(device).toList();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", text.apply(d.id()));
            row.put("kind", d.kind());
            row.put("vendor", text.apply(masked ? vendor(d.vendor()) : d.vendor()));
            row.put("name", text.apply(name(members)));
            row.put("members", members.stream().map(text).toList());
            row.put("shown_together", d.shownTogether());
            row.put("site", site.apply(d.site()));
            row.put("evidence", d.evidence());
            row.put("records", d.records());
            row.put("read_at", time(d.readAt()));
            row.put("attached_by", d.attachedBy());
            row.put("unread_links", d.unreadLinks());
            return row;
        };
        out.put("devices", r.devices().stream().map(deviceRow).toList());
        out.put("other_switches", r.otherSwitches().stream().map(deviceRow).toList());
        out.put("unread_links", r.unreadLinks().stream().map(u -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", u.deviceId());
            row.put("address", u.address());
            row.put("network", u.network());
            row.put("other_addresses", u.otherAddresses());
            return row;
        }).toList());
        out.put("gateways", r.gateways().stream().map(g -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", text.apply(g.id()));
            row.put("device_id", g.deviceId());
            row.put("address", g.address());
            row.put("network", g.network());
            row.put("outside", g.outside());
            row.put("records", g.records());
            row.put("against", g.against());
            row.put("pieces", g.pieces());
            row.put("inferred", g.inferred());
            row.put("evidence", g.evidence());
            return row;
        }).toList());
        out.put("attachments", r.attachments().stream().map(a -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("gateway_id", text.apply(a.gatewayId()));
            row.put("node_id", a.nodeId());
            row.put("address", a.address());
            row.put("other_addresses", a.otherAddresses());
            row.put("interface_name", a.interfaceName());
            row.put("route_count", a.routeCount());
            row.put("default_route", a.defaultRoute());
            return row;
        }).toList());
        out.put("links", r.links().stream().map(l -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("a", text.apply(l.a()));
            row.put("b", text.apply(l.b()));
            row.put("records", l.records());
            row.put("shared_networks", l.sharedNetworks());
            row.put("evidence", l.sharedNetworks() > 0 || l.records() == 0
                    ? PathMiddle.DEVICE_READ : PathMiddle.PATH_RECORDS);
            return row;
        }).toList());
        out.put("unit_sites", r.unitSites().stream().map(u -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("node_id", u.nodeId());
            row.put("site", site.apply(u.site()));
            return row;
        }).toList());
        out.put("standby_copies", r.standbyCopies().stream().map(c -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("node_ids", c.nodeIds());
            row.put("of_node_ids", c.ofNodeIds().stream().map(text).toList());
            row.put("same_addresses", c.sameAddresses());
            row.put("addresses", c.addresses());
            return row;
        }).toList());
        out.put("networks_of", r.networksOf().stream().map(n -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", n.deviceId());
            row.put("network_id", text.apply(n.networkId()));
            row.put("address", n.address());
            row.put("evidence", n.evidence());
            row.put("floating", n.floating());
            row.put("management", n.management());
            return row;
        }).toList());
        out.put("next_hops", r.nextHops().stream().map(n -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", n.deviceId());
            row.put("address", n.address());
            row.put("holder_id", text.apply(n.holderId()));
            row.put("default", n.defaultRoute());
            return row;
        }).toList());
        out.put("coverage", r.coverage().stream().map(c -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", c.kind());
            row.put("read", c.read());
            row.put("drawn", c.drawn());
            row.put("not_drawn", c.notDrawn());
            row.put("linked", r.linked().getOrDefault(c.kind(), 0));
            return row;
        }).toList());
        Map<String, Object> cut = new LinkedHashMap<>();
        cut.put("devices", r.cut().devices());
        cut.put("gateways", r.cut().gateways());
        cut.put("attachments", r.cut().attachments());
        cut.put("links", r.cut().links());
        cut.put("networks_of", r.networksOfCut());
        cut.put("next_hops", r.nextHopsCut());
        cut.put("other_switches", r.otherSwitchesCut());
        cut.put("unread_links", r.unreadLinksCut());
        out.put("unheld", r.unheld().stream().map(u -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("address", u.address());
            row.put("network", u.network());
            row.put("against", u.against().stream().map(device).map(text).toList());
            row.put("records", u.records());
            return row;
        }).toList());
        out.put("left_out", r.leftOut());
        out.put("cut", cut);
        return out;
    }

    /** One member's name, two of them, or the first two and how many more. */
    private static String name(List<String> members) {
        if (members.isEmpty()) {
            return null;
        }
        String first = String.join(" / ", members.subList(0, Math.min(2, members.size())));
        return members.size() <= 2 ? first : first + " +" + (members.size() - 2) + " more";
    }

    private static String vendor(String vendor) {
        return PRODUCTS.contains(vendor.toLowerCase(Locale.ROOT)) || vendor.startsWith("cisco_")
                ? vendor : AccessPathMasking.word(vendor);
    }

    /** IPAM shows a masked session no location: "Site 1" is the one with the most units, then the most devices. */
    private static Map<String, String> numberedSites(PathMiddle.Result r) {
        Map<String, int[]> size = new TreeMap<>();
        r.unitSites().forEach(u -> size.computeIfAbsent(u.site(), k -> new int[2])[0]++);
        r.devices().stream().map(PathMiddle.Device::site).filter(Objects::nonNull)
                .forEach(s -> size.computeIfAbsent(s, k -> new int[2])[1]++);
        List<String> ordered = size.keySet().stream()
                .sorted(Comparator.<String>comparingInt(s -> -size.get(s)[0]).thenComparingInt(s -> -size.get(s)[1]))
                .toList();
        Map<String, String> out = new LinkedHashMap<>();
        ordered.forEach(s -> out.put(s, "Site " + (out.size() + 1)));
        return out;
    }

    private static String time(Instant at) {
        return at == null ? null : at.toString();
    }
}
