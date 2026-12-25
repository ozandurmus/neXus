package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassCount;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * The stored facts of the regular switch, APIC and NetScaler reads as {@link MiddleReadSource}. Reads the store only. A
 * class never read gives no address, which is not the same as holding none.
 */
public final class StoredMiddleReadSource implements MiddleReadSource {

    // Row ids of the regular switch read (V442).
    private static final String INTERFACES = "N5";
    private static final String HSRP = "N7";

    private static final String APIC = "cisco_apic";
    private static final String NETSCALER = "citrix_adc";
    /** Bridge domains, endpoint groups and L3Out interfaces: the requests that say which addresses a fabric holds. */
    private static final Set<Request> FABRIC = Set.of(Request.A2, Request.A3, Request.A6);
    private static final Set<Request> BALANCER = Set.of(Request.N5);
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
            if (TopologyInput.VENDOR_CISCO_NXOS.equals(device.vendorHint())) {
                Map<String, ClassRead> classes = switchReads.getOrDefault(device.deviceId(), Map.of());
                for (String row : List.of(INTERFACES, HSRP)) {
                    out.append(Optional.ofNullable(classes.get(row)).map(ClassRead::runId).orElse("")).append(',');
                }
            } else {
                Set<Request> wanted = APIC.equals(device.vendorHint()) ? FABRIC : BALANCER;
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
                default -> switchRead(device, name, switchReads.getOrDefault(device.deviceId(), Map.of()))
                        .ifPresent(out::add);
            }
        }
        return out;
    }

    private List<DeviceSummaryRecord> listed() {
        Set<String> vendors = Set.of(TopologyInput.VENDOR_CISCO_NXOS, APIC, NETSCALER);
        return devices.listGeneric().stream()
                .filter(d -> d.vendorHint() != null && vendors.contains(d.vendorHint()))
                .filter(d -> d.enrollmentState() != DeviceEnrollmentState.DRAFT)
                .sorted(Comparator.comparing(DeviceSummaryRecord::deviceId))
                .limit(MAX_DEVICES)
                .toList();
    }

    private Map<String, Map<String, ClassRead>> switchReads(List<DeviceSummaryRecord> listed) {
        List<String> ids = listed.stream().filter(d -> TopologyInput.VENDOR_CISCO_NXOS.equals(d.vendorHint()))
                .map(DeviceSummaryRecord::deviceId).toList();
        return ids.isEmpty() ? Map.of() : switches.latestClassReads(ids, List.of(INTERFACES, HSRP));
    }

    // ------------------------------------------------------------------ switch: interface and HSRP virtual addresses

    private Optional<Read> switchRead(DeviceSummaryRecord device, Optional<String> name, Map<String, ClassRead> classes) {
        Optional<ClassRead> interfaceRead = Optional.ofNullable(classes.get(INTERFACES));
        Optional<ClassRead> hsrpRead = Optional.ofNullable(classes.get(HSRP));
        List<InventoryInterface> interfaces = interfaceRead.flatMap(ClassRead::inventoryRunId).flatMap(inventory::findRun)
                .map(run -> run.contexts().stream().flatMap(c -> c.interfaces().stream()).toList()).orElse(List.of());

        Set<Held> held = new LinkedHashSet<>();
        Set<String> down = new LinkedHashSet<>();
        Map<String, List<Ipv4Prefix>> connected = new HashMap<>();
        for (InventoryInterface one : interfaces) {
            if (InventoryInterface.STATE_DOWN.equals(one.state())) {
                // A down interface holds nothing now.
                down.add(one.name());
                continue;
            }
            one.addresses().forEach(a -> Ipv4Prefix.parseHost(a.address()).ifPresent(host -> {
                held.add(new Held(host, null));
                host.prefix().ifPresent(p -> connected.computeIfAbsent(one.name(), k -> new ArrayList<>()).add(p));
            }));
        }
        hsrpRead.ifPresent(read -> switches.hsrpGroups(read.runId()).stream()
                .filter(g -> !g.ipv6() && !down.contains(g.interfaceName()))
                .forEach(g -> g.virtualAddress().flatMap(Ipv4Prefix::parseHost).ifPresent(virtual -> {
                    // The virtual address has no length of its own: that of its interface, when one was read.
                    Optional<Integer> length = connected.getOrDefault(g.interfaceName(), List.of()).stream()
                            .filter(p -> p.contains(virtual.host())).map(Ipv4Prefix::length).findFirst()
                            .or(virtual::length);
                    held.add(new Held(new Ipv4Prefix.HostAddress(virtual.host(), length), g.group()));
                })));
        Optional<Instant> readAt = Stream.concat(interfaceRead.stream(), hsrpRead.stream()).map(ClassRead::readAt)
                .min(Comparator.naturalOrder());
        return held.isEmpty() || readAt.isEmpty() ? Optional.empty() : Optional.of(new Read(device.deviceId(),
                PathMiddle.SWITCH, device.vendorHint(), name, readAt.get(), List.copyOf(held)));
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
                Ipv4Prefix.parseHost(row.get("gateway")).ifPresent(host -> held.add(new Held(host, null)));
            }
        }
        snapshot.rows("ts_address").stream().filter(r -> "ACI_L3OUT_IF".equals(r.get("role")))
                .forEach(r -> Ipv4Prefix.parseHost(r.get("address")).ifPresent(host -> held.add(new Held(host, null))));
        return read(device, name, snapshot, FABRIC, held, PathMiddle.ACI);
    }

    // ------------------------------------------------------------------ NetScaler: its own addresses

    private Optional<Read> balancer(DeviceSummaryRecord device, Optional<String> name) {
        Snapshot snapshot = sources.read(device.deviceId());
        Set<Held> held = new LinkedHashSet<>();
        snapshot.rows("ts_address").stream()
                .filter(r -> "LB_SNIP".equals(r.get("role")) || "LB_VIP".equals(r.get("role")))
                .forEach(r -> Ipv4Prefix.parseHost(r.get("address")).ifPresent(host -> held.add(new Held(host, null))));
        return read(device, name, snapshot, BALANCER, held, PathMiddle.LOAD_BALANCER);
    }

    private static Optional<Read> read(DeviceSummaryRecord device, Optional<String> name, Snapshot snapshot,
            Set<Request> used, Set<Held> held, String kind) {
        Optional<Instant> readAt = used.stream().map(snapshot.classes()::get).filter(Objects::nonNull)
                .map(TopologySourceRepository.ClassRead::readAt).min(Comparator.naturalOrder());
        return held.isEmpty() || readAt.isEmpty() ? Optional.empty() : Optional.of(new Read(device.deviceId(), kind,
                device.vendorHint(), name, readAt.get(), List.copyOf(held)));
    }
}
