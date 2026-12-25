package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;

/**
 * A Check Point virtual system found by the exact name its gateways report for it ({@code Name (VSID n)} in the latest
 * inventory run). The one rule for the rule queries and Source reach: the name must be reported by the members of exactly
 * one cluster or standalone gateway, each with the same VSID. No pattern match and no guessed VSID. Lives for one run.
 */
public final class VirtualSystemLookup {

    /** One part of {@code device_inventory_run.virtual_systems}; a part without a name is no match. */
    private static final Pattern VIRTUAL_SYSTEM = Pattern.compile("([^,]+) \\(VSID ([0-9]{1,9})\\)");

    /** The virtual system's inventory context on one member, and when that member's run was collected. */
    public record Held(InventoryContext context, Instant collectedAt) {
    }

    /** A virtual system as one gateway reports it; {@code owner} is its cluster, or the gateway when it has none. */
    private record Reported(String owner, String vsid, InventoryRun run) {
    }

    private final Map<String, List<Reported>> reported = new HashMap<>();

    /** Reads every Check Point device's latest run once; other vendors' devices are left out. */
    public VirtualSystemLookup(List<DeviceSummaryRecord> devices, Function<String, Optional<InventoryRun>> latestRun) {
        for (DeviceSummaryRecord device : devices) {
            if (!checkPoint(device)) continue;
            InventoryRun run = latestRun.apply(device.deviceId()).orElse(null);
            if (run == null || run.virtualSystems().isEmpty()) continue;
            String owner = device.clusterMemberRef().map(c -> "cluster " + c).orElse("device " + device.deviceId());
            for (String part : run.virtualSystems().get().split(", ")) {
                Matcher m = VIRTUAL_SYSTEM.matcher(part);
                if (!m.matches()) continue;
                reported.computeIfAbsent(m.group(1), k -> new ArrayList<>()).add(new Reported(owner, m.group(2), run));
            }
        }
    }

    public static boolean checkPoint(DeviceSummaryRecord device) {
        String hint = device.vendorHint();
        return hint != null && hint.toLowerCase(Locale.ROOT).contains("check");
    }

    /** Empty: no such name, two unrelated owners or two VSIDs report it, or no reporting member's run holds the context. */
    public List<Held> find(String name) {
        List<Reported> found = reported.getOrDefault(name, List.of());
        if (found.stream().map(Reported::owner).distinct().count() != 1
                || found.stream().map(Reported::vsid).distinct().count() != 1) {
            return List.of();
        }
        List<Held> out = new ArrayList<>();
        for (Reported member : found) {
            for (InventoryContext context : member.run().contexts()) {
                if (member.vsid().equals(context.context())) out.add(new Held(context, member.run().collectedAt()));
            }
        }
        return out;
    }
}
