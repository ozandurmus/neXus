package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository.ClassRead;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The stored facts of the regular switch and router reads as topology input. Interfaces, routes, HSRP groups and features
 * each come from the newest run that read that class (a class not read keeps its earlier data); a switch whose routes were
 * never read is not a source at all. A router is a source only when every class of {@link RouterReadClasses#ALL} was read:
 * with one missing, its tables or virtual addresses would be silently incomplete.
 */
public final class StoredSwitchTopologySource implements SwitchTopologySource {

    // Row ids of the regular switch read (V442).
    private static final String INTERFACES = "N5";
    private static final String ROUTES = "N6";
    private static final String HSRP = "N7";
    private static final String FEATURES = "N10";
    private static final List<String> CLASSES = List.of(INTERFACES, ROUTES, HSRP, FEATURES);

    private final DeviceRepository devices;
    private final DeviceDeclaredNameRepository declaredNames;
    private final DeviceInventoryRepository inventory;
    private final SwitchReadRepository reads;

    public StoredSwitchTopologySource(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            DeviceInventoryRepository inventory, SwitchReadRepository reads) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.declaredNames = Objects.requireNonNull(declaredNames, "declaredNames");
        this.inventory = Objects.requireNonNull(inventory, "inventory");
        this.reads = Objects.requireNonNull(reads, "reads");
    }

    @Override
    public Map<String, String> stamps() {
        List<DeviceSummaryRecord> listed = listed();
        Map<String, Map<String, ClassRead>> classReads = classReads(listed);
        Map<String, String> out = new LinkedHashMap<>();
        for (DeviceSummaryRecord device : listed) {
            Optional.ofNullable(classReads.get(device.deviceId()))
                    .ifPresent(classes -> out.put(device.deviceId(), stamp(device.vendorHint(), classes)));
        }
        return out;
    }

    @Override
    public List<TopologyInput.SwitchFacts> load() {
        List<DeviceSummaryRecord> listed = listed();
        Map<String, Map<String, ClassRead>> classReads = classReads(listed);
        var declared = declaredNames.findAll();
        List<TopologyInput.SwitchFacts> out = new ArrayList<>();
        for (DeviceSummaryRecord device : listed) {
            Map<String, ClassRead> classes = classReads.get(device.deviceId());
            if (classes == null) {
                continue;
            }
            // The name the device list shows, so that the response masks it the same way.
            Optional<String> name = device.observedHostname().or(() -> Optional.ofNullable(declared.get(device.deviceId()))
                    .map(d -> d.name()));
            out.add(TopologyInput.routerVendor(device.vendorHint())
                    ? routerFacts(device.deviceId(), device.vendorHint(), name, classes)
                    : facts(device.deviceId(), name, classes));
        }
        return out;
    }

    private TopologyInput.SwitchFacts facts(String deviceId, Optional<String> name, Map<String, ClassRead> classes) {
        Optional<ClassRead> interfaceRead = Optional.ofNullable(classes.get(INTERFACES));
        ClassRead routeRead = classes.get(ROUTES);
        Optional<ClassRead> hsrpRead = Optional.ofNullable(classes.get(HSRP));
        Optional<InventoryRun> routeRun = routeRead.inventoryRunId().flatMap(inventory::findRun);
        Optional<InventoryRun> interfaceRun = interfaceRead.flatMap(ClassRead::inventoryRunId)
                .flatMap(id -> routeRead.inventoryRunId().filter(id::equals).isPresent() ? routeRun : inventory.findRun(id));
        Map<String, InventoryContext> contexts = new LinkedHashMap<>();
        interfaceRun.ifPresent(run -> run.contexts().forEach(c -> contexts.put(c.context(),
                new InventoryContext(c.context(), c.interfaces(), List.of()))));
        routeRun.ifPresent(run -> run.contexts().forEach(c -> contexts.merge(c.context(),
                new InventoryContext(c.context(), List.of(), c.routes()),
                (held, added) -> new InventoryContext(held.context(), held.interfaces(), added.routes()))));
        Map<String, String> features = new LinkedHashMap<>();
        Optional.ofNullable(classes.get(FEATURES)).ifPresent(read -> reads.features(read.runId())
                .forEach(f -> features.put(f.feature(), f.state())));
        List<TopologyInput.HsrpGroup> hsrp = hsrpRead.map(read -> reads.hsrpGroups(read.runId()).stream()
                .filter(g -> !g.ipv6() && g.virtualAddress().isPresent())
                .map(g -> new TopologyInput.HsrpGroup(g.interfaceName(), g.group(), g.state(), g.virtualAddress().get()))
                .toList()).orElse(List.of());

        Set<TopologyGraph.NodeFlag> flags = EnumSet.noneOf(TopologyGraph.NodeFlag.class);
        if (interfaceRead.isEmpty()
                || Stream.of(interfaceRead, Optional.of(routeRead), hsrpRead).flatMap(Optional::stream)
                        .anyMatch(read -> read.skippedCount() > 0)) {
            flags.add(TopologyGraph.NodeFlag.SWITCH_EVIDENCE_INCOMPLETE);
        }
        // A feature that is off has nothing to read; one that is on, or of unread state, leaves virtual addresses unknown.
        // A NOT_APPLICABLE read says "no group" only while the newest features read still says the feature is off.
        if ((hsrpRead.isEmpty() || hsrpRead.get().notApplicable()) && !"disabled".equals(features.get("hsrp"))) {
            flags.add(TopologyGraph.NodeFlag.SWITCH_HSRP_NOT_READ);
        }
        if ("enabled".equals(features.get("nat"))) {
            flags.add(TopologyGraph.NodeFlag.SWITCH_NAT_PRESENT);
        }
        if ("enabled".equals(features.get("pbr"))) {
            flags.add(TopologyGraph.NodeFlag.PBR_PRESENT);
        }

        Instant evidenceAt = Stream.of(interfaceRead, Optional.of(routeRead), hsrpRead).flatMap(Optional::stream)
                .map(ClassRead::readAt).min(Instant::compareTo).orElse(routeRead.readAt());
        Map<String, String> routeSources = routeRead.inventoryRunId().map(reads::routeSources).orElse(Map.of());
        return new TopologyInput.SwitchFacts(deviceId, name, evidenceAt, List.copyOf(contexts.values()), routeSources,
                hsrp, flags, stamp(TopologyInput.VENDOR_CISCO_NXOS, classes));
    }

    /**
     * A router's facts. Its VRRP master and backup are the holder of a virtual address and its standby, as HSRP active and
     * standby are. It reads no features, so nothing is said about NAT or policy routing.
     */
    private TopologyInput.SwitchFacts routerFacts(String deviceId, String vendor, Optional<String> name,
            Map<String, ClassRead> classes) {
        Map<String, Optional<InventoryRun>> runs = new HashMap<>();
        Function<String, Optional<InventoryRun>> findRun = id -> runs.computeIfAbsent(id, inventory::findRun);
        ClassRead interfaceRead = classes.get(INTERFACES);
        Map<String, InventoryContext> contexts = new LinkedHashMap<>();
        interfaceRead.inventoryRunId().flatMap(findRun).ifPresent(run -> run.contexts().forEach(c -> contexts.put(
                c.context(), new InventoryContext(c.context(), c.interfaces(), List.of()))));
        RouterReadClasses.routes(classes, findRun).forEach(c -> contexts.merge(c.context(), c,
                (held, added) -> new InventoryContext(held.context(), held.interfaces(), added.routes())));
        Map<String, String> routeSources = new LinkedHashMap<>();
        Stream.of(classes.get(ROUTES), classes.get(RouterReadClasses.OTHER_ROUTES))
                .flatMap(read -> read.inventoryRunId().stream()).distinct()
                .forEach(id -> routeSources.putAll(reads.routeSources(id)));
        List<TopologyInput.HsrpGroup> groups = reads.hsrpGroups(classes.get(HSRP).runId()).stream()
                .filter(g -> !g.ipv6() && g.virtualAddress().isPresent())
                .map(g -> new TopologyInput.HsrpGroup(g.interfaceName(), g.group(), gatewayState(g),
                        g.virtualAddress().get()))
                .toList();

        Set<TopologyGraph.NodeFlag> flags = EnumSet.noneOf(TopologyGraph.NodeFlag.class);
        if (classes.values().stream().anyMatch(read -> read.skippedCount() > 0)) {
            flags.add(TopologyGraph.NodeFlag.SWITCH_EVIDENCE_INCOMPLETE);
        }
        Instant evidenceAt = classes.values().stream().map(ClassRead::readAt).min(Instant::compareTo)
                .orElse(interfaceRead.readAt());
        return new TopologyInput.SwitchFacts(deviceId, name, evidenceAt, List.copyOf(contexts.values()), routeSources,
                groups, flags, stamp(vendor, classes), vendor);
    }

    private static String gatewayState(SwitchReadRepository.HsrpGroup group) {
        if (!SwitchReadRepository.HsrpGroup.VRRP.equals(group.protocol())) {
            return group.state();
        }
        return switch (group.state()) {
            case "master" -> TopologyInput.HSRP_ACTIVE;
            case "backup" -> TopologyInput.HSRP_STANDBY;
            default -> group.state();
        };
    }

    /** Switches and routers: the devices that may be a routing-only unit. */
    private List<DeviceSummaryRecord> listed() {
        return devices.listGeneric().stream()
                .filter(d -> TopologyInput.VENDOR_CISCO_NXOS.equals(d.vendorHint())
                        || TopologyInput.routerVendor(d.vendorHint()))
                .filter(d -> d.enrollmentState() != DeviceEnrollmentState.DRAFT)
                .limit(TopologyService.MAX_DEVICES)
                .toList();
    }

    /** Only switches whose routes were read, and only routers whose every class was read. */
    private Map<String, Map<String, ClassRead>> classReads(List<DeviceSummaryRecord> listed) {
        Map<String, Map<String, ClassRead>> out = new LinkedHashMap<>();
        List<String> switches = listed.stream().filter(d -> !TopologyInput.routerVendor(d.vendorHint()))
                .map(DeviceSummaryRecord::deviceId).toList();
        if (!switches.isEmpty()) {
            reads.latestClassReads(switches, CLASSES).forEach((id, classes) -> {
                if (classes.containsKey(ROUTES)) {
                    out.put(id, classes);
                }
            });
        }
        List<String> routers = listed.stream().filter(d -> TopologyInput.routerVendor(d.vendorHint()))
                .map(DeviceSummaryRecord::deviceId).toList();
        if (!routers.isEmpty()) {
            reads.latestClassReads(routers, RouterReadClasses.ALL).forEach((id, classes) -> {
                if (classes.keySet().containsAll(RouterReadClasses.ALL)) {
                    out.put(id, classes);
                }
            });
        }
        return out;
    }

    private static String stamp(String vendor, Map<String, ClassRead> classes) {
        return String.join("|", (TopologyInput.routerVendor(vendor) ? RouterReadClasses.ALL : CLASSES).stream()
                .map(row -> Optional.ofNullable(classes.get(row)).map(ClassRead::runId).orElse("")).toList());
    }
}
