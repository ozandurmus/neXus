package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.ClassState;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.ForwardingSetting;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.OwnAddress;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.RouteRow;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.ServiceRow;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.VirtualAddress;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.VirtualServerRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The stored facts of the BIG-IP and NetScaler reads as topology input (load balancer path hop contract section 1). A unit
 * is a node only when every class it needs has a complete read and its routing context is proven; otherwise it is reported
 * with the reason, never guessed.
 *
 * <p>BIG-IP: the self addresses ({@code S4}) hold the next hops; routes are the device's own table ({@code S6}), the
 * configured routes ({@code S5}) only when {@code S6} is not complete. NetScaler: the subnet addresses ({@code N5}) and the
 * routes of {@code N7}, which are configuration. A virtual address holds no next hop and joins no network: it is only
 * handed to the hop rules ({@link LoadBalancerRows}) with the virtual servers, services and forwarding settings.</p>
 */
public final class StoredLoadBalancerTopologySource implements LoadBalancerTopologySource {

    /** The one interface a load balancer node has per context: where its next-hop addresses are. */
    static final String SELF_INTERFACE = "self";
    static final String SNIP_INTERFACE = "snip";
    /** A destination that is not stored: the route lookup reports the table as not fully readable. */
    static final String UNKNOWN_DESTINATION = "UNKNOWN";
    /** NetScaler reserves this traffic domain id; it is not a routing context. */
    private static final int RESERVED_TRAFFIC_DOMAIN = 4095;

    private static final List<Request> F5_NEEDED = List.of(Request.S2, Request.S3, Request.S4, Request.S7);
    private static final List<Request> CITRIX_NEEDED =
            List.of(Request.N5, Request.N6, Request.N7, Request.N9, Request.N13a, Request.N15);
    /** Not needed to be on the map; without all of them no packet is passed on by rule C2. */
    private static final List<Request> CITRIX_BACKENDS = List.of(Request.N12a, Request.N12b, Request.N12c, Request.N12d);

    private final DeviceRepository devices;
    private final DeviceDeclaredNameRepository declaredNames;
    private final LoadBalancerTopologyReads reads;

    public StoredLoadBalancerTopologySource(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            LoadBalancerTopologyReads reads) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.declaredNames = Objects.requireNonNull(declaredNames, "declaredNames");
        this.reads = Objects.requireNonNull(reads, "reads");
    }

    @Override
    public Map<String, String> stamps() {
        List<DeviceSummaryRecord> listed = listed();
        Map<String, Map<Request, ClassState>> classes = reads.classes(ids(listed));
        Map<String, String> out = new LinkedHashMap<>();
        for (DeviceSummaryRecord device : listed) {
            Optional.ofNullable(classes.get(device.deviceId())).filter(c -> !c.isEmpty())
                    .ifPresent(c -> out.put(device.deviceId(), stamp(device.vendorHint(), c)));
        }
        return out;
    }

    @Override
    public Optional<List<TopologyInput.LoadBalancerFacts>> load() {
        List<DeviceSummaryRecord> listed = listed();
        Map<String, LoadBalancerTopologyReads.Unit> units = reads.read(ids(listed));
        var declared = declaredNames.findAll();
        List<TopologyInput.LoadBalancerFacts> out = new ArrayList<>();
        for (DeviceSummaryRecord device : listed) {
            // The name the device list shows, so that the response masks it the same way.
            Optional<String> name = device.observedHostname().or(() -> Optional.ofNullable(declared.get(device.deviceId()))
                    .map(d -> d.name()));
            out.add(facts(device.deviceId(), device.vendorHint(), name, units.get(device.deviceId())));
        }
        return Optional.of(out);
    }

    private static TopologyInput.LoadBalancerFacts facts(String deviceId, String vendor, Optional<String> name,
            LoadBalancerTopologyReads.Unit unit) {
        if (unit == null || unit.classes().isEmpty()) {
            return refused(deviceId, vendor, name, TopologyInput.LoadBalancerRefusal.LB_NEVER_READ, List.of(), "");
        }
        boolean f5 = TopologyInput.VENDOR_F5_BIGIP.equals(vendor);
        String stamp = stamp(vendor, unit.classes());
        List<String> missing = new ArrayList<>((f5 ? F5_NEEDED : CITRIX_NEEDED).stream()
                .filter(r -> !unit.classes().containsKey(r)).map(Request::name).toList());
        if (f5 && !unit.classes().containsKey(Request.S6) && !unit.classes().containsKey(Request.S5)) {
            missing.add("S5_OR_S6");
        }
        if (!missing.isEmpty()) {
            return refused(deviceId, vendor, name, TopologyInput.LoadBalancerRefusal.LB_CLASS_MISSING, missing, stamp);
        }
        Optional<List<TopologyInput.LoadBalancerContext>> contexts = f5 ? f5Contexts(unit) : citrixContexts(unit);
        if (contexts.isEmpty()) {
            return refused(deviceId, vendor, name, TopologyInput.LoadBalancerRefusal.LB_CONTEXT_UNPROVEN, List.of(), stamp);
        }
        Instant evidenceAt = used(vendor, unit.classes()).stream().map(r -> unit.classes().get(r))
                .filter(Objects::nonNull).map(ClassState::readAt).min(Instant::compareTo).orElseThrow();
        return new TopologyInput.LoadBalancerFacts(deviceId, vendor, name, Optional.empty(), List.of(),
                Optional.of(evidenceAt), stamp, contexts.get());
    }

    private static TopologyInput.LoadBalancerFacts refused(String deviceId, String vendor, Optional<String> name,
            TopologyInput.LoadBalancerRefusal why, List<String> missing, String stamp) {
        return new TopologyInput.LoadBalancerFacts(deviceId, vendor, name, Optional.of(why), missing, Optional.empty(), stamp,
                List.of());
    }

    /** One partition and one route domain, or nothing: which table an address belongs to would be a guess. */
    private static Optional<List<TopologyInput.LoadBalancerContext>> f5Contexts(LoadBalancerTopologyReads.Unit unit) {
        Integer partitions = unit.classes().get(Request.S2).objectCount();
        if (partitions == null || partitions != 1 || unit.routeDomains().size() != 1 || unit.routeDomains().get(0) == null) {
            return Optional.empty();
        }
        int domain = unit.routeDomains().get(0);
        if (unit.addresses().stream().anyMatch(a -> a.td() != null && a.td() != domain)
                || unit.routes().stream().anyMatch(r -> r.td() != null && r.td() != domain)) {
            return Optional.empty();
        }
        Set<String> shared = new TreeSet<>();
        boolean judged = true;
        for (OwnAddress address : unit.addresses()) {
            if (address.host() == null || !("yes".equals(address.floating()) || "no".equals(address.floating()))) {
                judged = false;
            } else if ("yes".equals(address.floating())) {
                shared.add(address.host());
            }
        }
        LoadBalancerRows rules = rows(true, unit.addresses(),
                unit.virtualServers().stream().filter(v -> v.td() == null || v.td() == domain).toList(), List.of(),
                List.of(), List.of(), true);
        return Optional.of(List.of(context("rd" + domain, SELF_INTERFACE, unit.addresses(), unit.routes(),
                judged ? shared : Set.of(), !unit.classes().containsKey(Request.S6), rules)));
    }

    /** One context per traffic domain; a cluster address or a row whose domain was not read proves none. */
    private static Optional<List<TopologyInput.LoadBalancerContext>> citrixContexts(LoadBalancerTopologyReads.Unit unit) {
        if (unit.clusterAddress().isEmpty() || !unit.clusterAddress().stream().allMatch("no"::equals)) {
            return Optional.empty();
        }
        Set<Integer> domains = new TreeSet<>();
        for (Integer td : java.util.stream.Stream.concat(unit.addresses().stream().map(OwnAddress::td),
                unit.routes().stream().map(RouteRow::td)).toList()) {
            if (td == null || td == RESERVED_TRAFFIC_DOMAIN) {
                return Optional.empty();
            }
            domains.add(td);
        }
        if (domains.isEmpty()) {
            return Optional.empty();
        }
        List<TopologyInput.LoadBalancerContext> out = new ArrayList<>();
        for (int domain : domains) {
            List<OwnAddress> addresses = unit.addresses().stream().filter(a -> a.td() == domain).toList();
            // A subnet address without a prefix proves no network, so the unit's networks cannot be compared.
            boolean judged = addresses.stream().allMatch(a -> a.host() != null && a.prefixLength() < 32);
            Set<String> shared = judged
                    ? addresses.stream().map(OwnAddress::host).collect(Collectors.toCollection(TreeSet::new))
                    : Set.of();
            LoadBalancerRows rules = rows(false, addresses,
                    unit.virtualServers().stream().filter(v -> v.td() == null || v.td() == domain).toList(),
                    unit.services().stream().filter(b -> b.td() == null || b.td() == domain).toList(),
                    unit.virtualAddresses().stream().filter(a -> a.td() == null || a.td() == domain).toList(),
                    unit.settings(), CITRIX_BACKENDS.stream().allMatch(unit.classes()::containsKey));
            out.add(context("td" + domain, SNIP_INTERFACE, addresses,
                    unit.routes().stream().filter(r -> r.td() == domain).toList(), shared, true, rules));
        }
        return Optional.of(out);
    }

    /** The stored rows of one context as the hop rules take them. */
    private static LoadBalancerRows rows(boolean f5, List<OwnAddress> addresses, List<VirtualServerRow> servers,
            List<ServiceRow> services, List<VirtualAddress> virtualAddresses, List<ForwardingSetting> settings,
            boolean backendsComplete) {
        return new LoadBalancerRows(f5,
                addresses.stream().map(a -> new LoadBalancerRows.SelfAddress(a.host(), a.prefixLength(), a.vlanKey()))
                        .toList(),
                servers.stream().map(v -> new LoadBalancerRows.VirtualServer(v.kind(), v.address(), v.ipPattern(),
                        v.ipMask(), v.addressRange(), v.port(), v.serviceType(), v.sourceNetwork(), v.enabled(),
                        v.vlanMode(), v.vlanKeys(), v.sourceTranslation(), v.rulesPresent(), v.policiesPresent(),
                        v.addressAny(), v.portAny(), v.sourceAny(), v.unmodelledSetting())).toList(),
                services.stream().map(b -> new LoadBalancerRows.Service(b.address(), b.port(), b.serviceType())).toList(),
                virtualAddresses.stream().map(VirtualAddress::host).filter(Objects::nonNull).collect(Collectors.toSet()),
                settings.stream().map(m -> new LoadBalancerRows.Setting(m.useSourceIp(), m.layer3Mode())).toList(),
                backendsComplete);
    }

    /** The context as the builder takes it: the addresses on one interface, their connected routes and the read routes. */
    private static TopologyInput.LoadBalancerContext context(String label, String interfaceName, List<OwnAddress> addresses,
            List<RouteRow> rows, Set<String> shared, boolean configDerived, LoadBalancerRows rules) {
        List<InventoryAddress> held = new ArrayList<>();
        Set<Ipv4Prefix> connected = new LinkedHashSet<>();
        Set<String> own = new TreeSet<>();
        for (OwnAddress address : addresses) {
            if (address.host() == null || address.host().indexOf(':') >= 0) {
                continue;
            }
            String text = address.host() + "/" + address.prefixLength();
            Optional<Ipv4Prefix.HostAddress> parsed = Ipv4Prefix.parseHost(text);
            if (parsed.isEmpty()) {
                continue;
            }
            own.add(parsed.get().hostText());
            held.add(new InventoryAddress("lba-" + held.size(), text, InventoryAddress.FAMILY_IPV4,
                    InventoryAddress.ROLE_MEMBER));
            if (address.prefixLength() < 32) {
                parsed.get().prefix().ifPresent(connected::add);
            }
        }
        List<InventoryRoute> routes = new ArrayList<>();
        for (Ipv4Prefix prefix : connected) {
            routes.add(new InventoryRoute("lbc-" + routes.size(), prefix.toString(), Optional.empty(),
                    Optional.of(interfaceName), InventoryRoute.PROTOCOL_CONNECTED, Optional.empty(), Optional.of(true),
                    Optional.empty(), Optional.empty(), Optional.of(InventoryRoute.NEXT_HOP_CONNECTED)));
        }
        int number = 0;
        for (RouteRow row : rows) {
            route(row, "lbr-" + number++, connected, own).ifPresent(routes::add);
        }
        InventoryInterface face = new InventoryInterface("lbi-" + label, interfaceName, Optional.empty(),
                InventoryInterface.KIND_OTHER, InventoryInterface.STATE_UNKNOWN, held);
        return new TopologyInput.LoadBalancerContext(new InventoryContext(label, List.of(face), routes), shared, configDerived,
                rules);
    }

    /**
     * Empty: the row forwards no transit packet (IPv6, loopback, or the device's own entry for a connected network, which
     * the connected route already says). Only an {@code IP} next hop and a discard are followed; every other form stays a
     * route whose next hop kind is unknown.
     */
    private static Optional<InventoryRoute> route(RouteRow row, String id, Set<Ipv4Prefix> connected, Set<String> own) {
        String destination = row.destination() == null ? UNKNOWN_DESTINATION : row.destination();
        String nextHop = row.nextHop();
        if (destination.indexOf(':') >= 0 || nextHop != null && nextHop.indexOf(':') >= 0
                || destination.startsWith("127.") || nextHop != null && nextHop.startsWith("127.")) {
            return Optional.empty();
        }
        boolean ip = "IP".equals(row.nextHopKind()) && nextHop != null;
        boolean discard = "DISCARD".equals(row.nextHopKind());
        if (!discard && Ipv4Prefix.parse(destination).filter(connected::contains).isPresent()
                && (!ip || own.contains(nextHop))) {
            return Optional.empty();
        }
        Optional<String> kind = discard ? Optional.of(InventoryRoute.NEXT_HOP_DISCARD)
                : ip ? Optional.of(InventoryRoute.NEXT_HOP_IP) : Optional.empty();
        return Optional.of(new InventoryRoute(id, destination, ip ? Optional.of(nextHop) : Optional.empty(), Optional.empty(),
                "static", Optional.empty(), Optional.of(true), Optional.empty(), Optional.empty(), kind));
    }

    /** The classes whose age and identity the node depends on. */
    private static List<Request> needed(String vendor, Map<Request, ClassState> classes) {
        if (!TopologyInput.VENDOR_F5_BIGIP.equals(vendor)) {
            return CITRIX_NEEDED;
        }
        List<Request> needed = new ArrayList<>(F5_NEEDED);
        needed.add(classes.containsKey(Request.S6) ? Request.S6 : Request.S5);
        return needed;
    }

    /** The needed classes and the backend classes that were read: what the node and its hop rules rest on. */
    private static List<Request> used(String vendor, Map<Request, ClassState> classes) {
        List<Request> used = new ArrayList<>(needed(vendor, classes));
        if (!TopologyInput.VENDOR_F5_BIGIP.equals(vendor)) {
            CITRIX_BACKENDS.stream().filter(classes::containsKey).forEach(used::add);
        }
        return used;
    }

    private static String stamp(String vendor, Map<Request, ClassState> classes) {
        return used(vendor, classes).stream()
                .map(r -> Optional.ofNullable(classes.get(r)).map(ClassState::runId).orElse(""))
                .collect(Collectors.joining("|"));
    }

    private static List<String> ids(List<DeviceSummaryRecord> listed) {
        return listed.stream().map(DeviceSummaryRecord::deviceId).toList();
    }

    private List<DeviceSummaryRecord> listed() {
        return devices.listGeneric().stream()
                .filter(d -> TopologyInput.loadBalancerVendor(d.vendorHint()))
                .filter(d -> d.enrollmentState() != DeviceEnrollmentState.DRAFT)
                .limit(TopologyService.MAX_DEVICES)
                .toList();
    }
}
