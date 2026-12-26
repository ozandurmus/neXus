package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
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
import java.util.stream.Collectors;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassCount;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.RouterReadClasses;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * The stored facts of the regular switch, router, APIC, NetScaler and F5 reads as {@link MiddleReadSource}. Reads the
 * store only.
 * A class never read gives no address, which is not the same as holding none. A run that read only some classes counts
 * for those: the store keeps the latest complete answer of each class.
 */
public final class StoredMiddleReadSource implements MiddleReadSource {

    // Row ids of the regular switch read (V442).
    private static final String INTERFACES = "N5";
    private static final String ROUTES = "N6";
    private static final String HSRP = "N7";
    private static final List<String> SWITCH_ROWS = List.of(INTERFACES, ROUTES, HSRP);

    private static final String APIC = "cisco_apic";
    private static final String NETSCALER = "citrix_adc";
    private static final String F5 = "f5_bigip";
    /** Bridge domains, endpoint groups, L3Out interfaces and static routes of a fabric. */
    private static final Set<Request> FABRIC = Set.of(Request.A2, Request.A3, Request.A6, Request.A7);
    /** A NetScaler's own addresses and routes. */
    private static final Set<Request> BALANCER = Set.of(Request.N5, Request.N7);
    /** An F5's self addresses, configured and device-table routes and virtual servers. */
    private static final Set<Request> BIG_IP = Set.of(Request.S4, Request.S5, Request.S6, Request.S7);
    private static final int MAX_DEVICES = 5_000;

    private final DeviceRepository devices;
    private final DeviceDeclaredNameRepository declaredNames;
    private final DeviceInventoryRepository inventory;
    private final SwitchReadRepository switches;
    private final TopologySourceRepository sources;

    public StoredMiddleReadSource(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            DeviceInventoryRepository inventory, SwitchReadRepository switches, TopologySourceRepository sources) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.declaredNames = Objects.requireNonNull(declaredNames, "declaredNames");
        this.inventory = Objects.requireNonNull(inventory, "inventory");
        this.switches = Objects.requireNonNull(switches, "switches");
        this.sources = Objects.requireNonNull(sources, "sources");
    }

    @Override
    public String stamp() {
        List<DeviceSummaryRecord> listed = listed();
        Map<String, Map<String, ClassRead>> switchReads = switchReads(listed);
        var declared = declaredNames.findAll();
        StringBuilder out = new StringBuilder();
        for (DeviceSummaryRecord device : listed) {
            out.append(device.deviceId()).append('=')
                    .append(device.observedHostname().or(() -> Optional.ofNullable(declared.get(device.deviceId()))
                            .map(d -> d.name())).orElse(""))
                    .append(':');
            if (switchRead(device.vendorHint())) {
                Map<String, ClassRead> classes = switchReads.getOrDefault(device.deviceId(), Map.of());
                for (String row : rows(device.vendorHint())) {
                    out.append(Optional.ofNullable(classes.get(row)).map(ClassRead::runId).orElse("")).append(',');
                }
            } else {
                Set<Request> wanted = APIC.equals(device.vendorHint()) ? FABRIC
                        : F5.equals(device.vendorHint()) ? BIG_IP : BALANCER;
                sources.classCounts(device.deviceId()).stream().filter(c -> wanted.contains(c.request()))
                        .sorted(Comparator.comparing(ClassCount::request))
                        .forEach(c -> out.append(c.request()).append('@').append(c.readAt()).append(','));
            }
            out.append(';');
        }
        return out.toString();
    }

    @Override
    public List<Read> load() {
        List<DeviceSummaryRecord> listed = listed();
        Map<String, Map<String, ClassRead>> switchReads = switchReads(listed);
        var declared = declaredNames.findAll();
        List<Read> out = new ArrayList<>();
        for (DeviceSummaryRecord device : listed) {
            // The name the device list shows, so that the response masks it the same way.
            Optional<String> name = device.observedHostname()
                    .or(() -> Optional.ofNullable(declared.get(device.deviceId())).map(d -> d.name()));
            switch (device.vendorHint()) {
                case APIC -> fabric(device, name).ifPresent(out::add);
                case NETSCALER -> balancer(device, name).ifPresent(out::add);
                case F5 -> bigIp(device, name).ifPresent(out::add);
                default -> switchRead(device, name, switchReads.getOrDefault(device.deviceId(), Map.of()))
                        .ifPresent(out::add);
            }
        }
        return out;
    }

    private List<DeviceSummaryRecord> listed() {
        Set<String> vendors = Set.of(TopologyInput.VENDOR_CISCO_NXOS, TopologyInput.VENDOR_CISCO_IOSXR,
                TopologyInput.VENDOR_CISCO_IOS, APIC, NETSCALER, F5);
        return devices.listGeneric().stream()
                .filter(d -> d.vendorHint() != null && vendors.contains(d.vendorHint()))
                .filter(d -> d.enrollmentState() != DeviceEnrollmentState.DRAFT)
                .sorted(Comparator.comparing(DeviceSummaryRecord::deviceId))
                .limit(MAX_DEVICES)
                .toList();
    }

    /** Switches and routers: their facts are in the switch read tables. */
    private static boolean switchRead(String vendor) {
        return TopologyInput.VENDOR_CISCO_NXOS.equals(vendor) || TopologyInput.routerVendor(vendor);
    }

    private static List<String> rows(String vendor) {
        return TopologyInput.routerVendor(vendor) ? RouterReadClasses.ALL : SWITCH_ROWS;
    }

    private Map<String, Map<String, ClassRead>> switchReads(List<DeviceSummaryRecord> listed) {
        Map<String, Map<String, ClassRead>> out = new HashMap<>();
        for (List<String> rows : List.of(SWITCH_ROWS, RouterReadClasses.ALL)) {
            List<String> ids = listed.stream().filter(d -> switchRead(d.vendorHint()) && rows(d.vendorHint()).equals(rows))
                    .map(DeviceSummaryRecord::deviceId).toList();
            if (!ids.isEmpty()) {
                out.putAll(switches.latestClassReads(ids, rows));
            }
        }
        return out;
    }

    // ------------------------------------------------------ switch, router: interface and HSRP or VRRP virtual addresses

    private Optional<Read> switchRead(DeviceSummaryRecord device, Optional<String> name, Map<String, ClassRead> classes) {
        Optional<ClassRead> interfaceRead = Optional.ofNullable(classes.get(INTERFACES));
        boolean router = TopologyInput.routerVendor(device.vendorHint());
        Optional<ClassRead> routeRead = Optional.ofNullable(classes.get(ROUTES));
        Optional<ClassRead> otherRouteRead = Optional.ofNullable(classes.get(RouterReadClasses.OTHER_ROUTES));
        Optional<ClassRead> hsrpRead = Optional.ofNullable(classes.get(HSRP));
        Map<String, Optional<InventoryRun>> runs = new HashMap<>();
        Function<ClassRead, List<InventoryContext>> contexts = read -> read.inventoryRunId()
                .flatMap(id -> runs.computeIfAbsent(id, inventory::findRun))
                .map(InventoryRun::contexts).orElse(List.of());
        Set<Held> held = new LinkedHashSet<>();
        Set<String> down = new LinkedHashSet<>();
        Map<String, List<Ipv4Prefix>> connected = new HashMap<>();
        Map<String, LinkUse> uses = new HashMap<>();
        for (InventoryContext context : interfaceRead.map(contexts).orElse(List.of())) {
            for (InventoryInterface one : context.interfaces()) {
                if (InventoryInterface.STATE_DOWN.equals(one.state())) {
                    // A down interface holds nothing now.
                    down.add(one.name());
                    continue;
                }
                String vrf = one.routingContext().orElse(context.context());
                LinkUse use = new LinkUse(managementInterface(one.name()) || managementContext(vrf)
                        || router && routerManagementContext(vrf),
                        keepaliveContext(vrf) || !InventoryInterface.STATE_UP.equals(one.state()));
                uses.put(one.name(), use);
                one.addresses().forEach(a -> Ipv4Prefix.parseHost(a.address()).ifPresent(host -> {
                    held.add(new Held(host, null, false, false, use.management(), use.noLink()));
                    host.prefix().ifPresent(p -> connected.computeIfAbsent(one.name(), k -> new ArrayList<>()).add(p));
                }));
            }
        }
        hsrpRead.ifPresent(read -> switches.hsrpGroups(read.runId()).stream()
                .filter(g -> !g.ipv6() && !down.contains(g.interfaceName()))
                .forEach(g -> g.virtualAddress().flatMap(Ipv4Prefix::parseHost).ifPresent(virtual -> {
                    // The virtual address has no length of its own: that of its interface, when one was read.
                    Optional<Integer> length = connected.getOrDefault(g.interfaceName(), List.of()).stream()
                            .filter(p -> p.contains(virtual.host())).map(Ipv4Prefix::length).findFirst()
                            .or(virtual::length);
                    // An interface that was not read says nothing against it: only the name can.
                    LinkUse use = uses.getOrDefault(g.interfaceName(),
                            new LinkUse(managementInterface(g.interfaceName()), true));
                    held.add(new Held(new Ipv4Prefix.HostAddress(virtual.host(), length), g.group(), false, false,
                            use.management(), use.noLink()));
                })));
        // A switch forwards to many next hops; only that of its default route says where it leads. The keepalive context
        // leads nowhere, and the management network leads nowhere for a switch that has another network.
        boolean elsewhere = held.stream().anyMatch(h -> !h.management()
                && h.address().length().filter(length -> length < 32).isPresent());
        Set<String> gateways = new TreeSet<>();
        // A router's default table and its other tables are two classes.
        List<InventoryContext> routed = router
                ? RouterReadClasses.routes(classes, id -> runs.computeIfAbsent(id, inventory::findRun))
                : routeRead.map(contexts).orElse(List.of());
        for (InventoryContext context : routed) {
            if (keepaliveContext(context.context())) {
                continue;
            }
            context.routes().stream()
                    .filter(r -> !r.active().filter(a -> !a).isPresent() && defaultDestination(r.destination()))
                    .filter(r -> !elsewhere || !(managementContext(context.context())
                            || router && routerManagementContext(context.context())
                            || r.interfaceName().filter(StoredMiddleReadSource::managementInterface).isPresent()))
                    .forEach(r -> PathMiddle.nextHop(r).ifPresent(gateways::add));
        }
        Optional<Instant> readAt = Stream.of(interfaceRead, routeRead, otherRouteRead, hsrpRead).flatMap(Optional::stream)
                .map(ClassRead::readAt).min(Comparator.naturalOrder());
        return readAt.map(at -> new Read(device.deviceId(), router ? PathMiddle.ROUTER : PathMiddle.SWITCH,
                device.vendorHint(), name, at,
                List.copyOf(held), gateways.stream().map(g -> new NextHop(g, true)).toList(), 0));
    }

    /** How the interface an address is on may be used by the drawing. */
    private record LinkUse(boolean management, boolean noLink) {
    }

    private static boolean managementInterface(String name) {
        return name.toLowerCase(Locale.ROOT).startsWith("mgmt");
    }

    private static boolean managementContext(String context) {
        return "management".equalsIgnoreCase(context);
    }

    /** IOS XE built-in management VRFs of a router's out-of-band port. */
    private static boolean routerManagementContext(String context) {
        return "Mgmt-vrf".equals(context) || "Mgmt-intf".equals(context);
    }

    /** A context for the keepalive of a switch pair, however its name separates the words. */
    private static boolean keepaliveContext(String context) {
        return context.toLowerCase(Locale.ROOT).replaceAll("[^a-z]", "").contains("keepalive");
    }

    private static boolean defaultDestination(String destination) {
        return "default".equalsIgnoreCase(destination.strip())
                || Ipv4Prefix.parse(destination).filter(p -> p.length() == 0).isPresent();
    }

    // ------------------------------------------------------------------ ACI: bridge domain subnets, L3Out interfaces

    private Optional<Read> fabric(DeviceSummaryRecord device, Optional<String> name) {
        Snapshot snapshot = sources.read(device.deviceId());
        Map<String, Map<String, String>> objects = snapshot.rows("ts_aci_object").stream()
                .filter(r -> r.get("object_key") != null)
                .collect(Collectors.toMap(r -> r.get("object_key"), r -> r, (a, b) -> a));
        Set<Held> held = new LinkedHashSet<>();
        for (Map<String, String> row : snapshot.rows("ts_aci_subnet")) {
            String owner = row.get("owner_key");
            String domain = "BD".equals(row.get("owner_kind")) ? owner
                    : "EPG".equals(row.get("owner_kind")) && objects.containsKey(owner)
                            ? objects.get(owner).get("parent_key") : null;
            // A bridge domain that does not route does not answer on its subnet's address.
            boolean unrouted = domain != null && objects.containsKey(domain)
                    && "no".equals(objects.get(domain).get("unicast_routing"));
            if (("BD".equals(row.get("owner_kind")) || "EPG".equals(row.get("owner_kind"))) && !unrouted) {
                Ipv4Prefix.parseHost(row.get("gateway"))
                        .ifPresent(host -> held.add(new Held(inSubnet(host, row.get("network")), null)));
            }
        }
        snapshot.rows("ts_address").stream().filter(r -> "ACI_L3OUT_IF".equals(r.get("role")))
                .forEach(r -> Ipv4Prefix.parseHost(r.get("address")).ifPresent(host -> held.add(new Held(host, null))));
        return read(device, name, snapshot, FABRIC, held, 0, PathMiddle.ACI);
    }

    /** The collector keeps a subnet's gateway without its length: that of the subnet it is in. */
    private static Ipv4Prefix.HostAddress inSubnet(Ipv4Prefix.HostAddress gateway, String network) {
        return gateway.length().isPresent() ? gateway : new Ipv4Prefix.HostAddress(gateway.host(),
                Ipv4Prefix.parse(network).filter(n -> n.contains(gateway.host())).map(Ipv4Prefix::length));
    }

    // ------------------------------------------------------------------ NetScaler: its own addresses

    private Optional<Read> balancer(DeviceSummaryRecord device, Optional<String> name) {
        Snapshot snapshot = sources.read(device.deviceId());
        Set<Held> held = new LinkedHashSet<>();
        int otherDomain = 0;
        for (Map<String, String> row : snapshot.rows("ts_address")) {
            boolean service = "LB_VIP".equals(row.get("role"));
            if (!service && !"LB_SNIP".equals(row.get("role"))) {
                continue;
            }
            if (otherDomain(row)) {
                otherDomain++;
                continue;
            }
            Ipv4Prefix.parseHost(row.get("address"))
                    .ifPresent(host -> held.add(new Held(host, null, false, service)));
        }
        return read(device, name, snapshot, BALANCER, held, otherDomain, PathMiddle.LOAD_BALANCER);
    }

    // ------------------------------------------------------------------ F5: self and virtual server addresses

    /**
     * A self address without a value is one that carried a route domain suffix (the parser does not measure it): it is
     * counted with the addresses of other route domains.
     */
    private Optional<Read> bigIp(DeviceSummaryRecord device, Optional<String> name) {
        Snapshot snapshot = sources.read(device.deviceId());
        Set<Held> held = new LinkedHashSet<>();
        int otherDomain = 0;
        for (Map<String, String> row : snapshot.rows("ts_address")) {
            if (!"LB_SELF".equals(row.get("role"))) {
                continue;
            }
            if (row.get("address") == null || otherDomain(row)) {
                otherDomain++;
                continue;
            }
            boolean floating = "yes".equals(row.get("floating"));
            Ipv4Prefix.parseHost(row.get("address"))
                    .ifPresent(host -> held.add(new Held(host, null, floating, false)));
        }
        for (Map<String, String> row : snapshot.rows("ts_virtual_server")) {
            if (otherDomain(row)) {
                otherDomain++;
                continue;
            }
            // 0.0.0.0 is a wildcard service, not an address the device holds.
            Ipv4Prefix.parseHost(row.get("address")).filter(host -> host.host() != 0)
                    .ifPresent(host -> held.add(new Held(host, null, false, true)));
        }
        return read(device, name, snapshot, BIG_IP, held, otherDomain, PathMiddle.LOAD_BALANCER);
    }

    // ------------------------------------------------------------------ what the source rows share

    /** A route domain (NetScaler: traffic domain) other than the default one; unknown is taken as written. */
    private static boolean otherDomain(Map<String, String> row) {
        String domain = row.get("td");
        return domain != null && !"0".equals(domain);
    }

    private static List<NextHop> nextHops(Snapshot snapshot) {
        Map<String, Boolean> out = new TreeMap<>();
        for (Map<String, String> row : snapshot.rows("ts_route")) {
            if (otherDomain(row) || !InventoryRoute.NEXT_HOP_IP.equalsIgnoreCase(row.get("next_hop_kind"))) {
                continue;
            }
            Ipv4Prefix.parseHost(row.get("next_hop")).filter(hop -> hop.host() != 0 && !hop.hostText().startsWith("127."))
                    .ifPresent(hop -> out.merge(hop.hostText(),
                            row.get("destination") != null && defaultDestination(row.get("destination")),
                            Boolean::logicalOr));
        }
        return out.entrySet().stream().map(e -> new NextHop(e.getKey(), e.getValue())).toList();
    }

    private static Optional<Read> read(DeviceSummaryRecord device, Optional<String> name, Snapshot snapshot,
            Set<Request> used, Set<Held> held, int otherDomain, String kind) {
        Optional<Instant> readAt = used.stream().map(snapshot.classes()::get).filter(Objects::nonNull)
                .map(TopologySourceRepository.ClassRead::readAt).min(Comparator.naturalOrder());
        return readAt.map(at -> new Read(device.deviceId(), kind, device.vendorHint(), name, at, List.copyOf(held),
                nextHops(snapshot), otherDomain));
    }
}
