package com.securityexpert.nexus.ui2.service.accesspath;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * Which devices of the estate hold an address, from stored data only: the management address and the interface addresses of
 * the newest inventory run. Every holder is named; an address several devices hold is not resolved to one of them.
 */
public final class NextHopKnowledge {

    private static final Pattern CODE = Pattern.compile("[A-Z0-9_]{1,80}");

    /**
     * @param notReadReason why its routes are not in the path topology, as far as the stored rows say
     * @param lastJobReason the terminal reason code of its newest job, when there is one
     */
    public record Holder(String deviceId, String vendor, String notReadReason, String lastJobReason) {
    }

    private final DeviceRepository devices;
    private final DeviceInventoryRepository inventory;

    public NextHopKnowledge(DeviceRepository devices, DeviceInventoryRepository inventory) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.inventory = Objects.requireNonNull(inventory, "inventory");
    }

    public Map<String, List<Holder>> holders(Set<String> addresses) {
        List<DeviceSummaryRecord> estate = devices.listAll();
        Map<String, InventoryRun> runs = inventory
                .findLatestRuns(estate.stream().map(DeviceSummaryRecord::deviceId).toList()).stream()
                .collect(Collectors.toMap(InventoryRun::deviceId, Function.identity(), (a, b) -> a));
        Map<String, List<Holder>> out = new LinkedHashMap<>();
        for (DeviceSummaryRecord device : estate) {
            InventoryRun run = runs.get(device.deviceId());
            List<String> own = new ArrayList<>();
            device.managementIp().ifPresent(own::add);
            if (run != null) {
                run.contexts().forEach(c -> c.interfaces()
                        .forEach(i -> i.addresses().forEach(a -> own.add(a.address()))));
            }
            own.stream().map(NextHopKnowledge::host).distinct().filter(addresses::contains).forEach(address -> out
                    .computeIfAbsent(address, k -> new ArrayList<>()).add(holder(device, run)));
        }
        return out;
    }

    private static Holder holder(DeviceSummaryRecord device, InventoryRun run) {
        String vendor = device.vendorHint();
        String reason = device.enrollmentState() == DeviceEnrollmentState.DRAFT ? "NOT_ENROLLED"
                : !(TopologyInput.supportedVendor(vendor) || TopologyInput.routerVendor(vendor)
                        || TopologyInput.VENDOR_CISCO_NXOS.equals(vendor) || TopologyInput.loadBalancerVendor(vendor))
                        ? "VENDOR_NOT_IN_PATH_TOPOLOGY"
                : run == null ? "NO_INVENTORY_READ" : "NO_ROUTES_IN_PATH_TOPOLOGY";
        return new Holder(device.deviceId(), vendor, reason,
                device.latestJobTerminalReason().filter(r -> CODE.matcher(r).matches()).orElse(null));
    }

    private static String host(String address) {
        int slash = address.indexOf('/');
        return slash < 0 ? address : address.substring(0, slash);
    }
}
