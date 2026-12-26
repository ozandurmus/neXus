package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;

/**
 * A Check Point virtual system found by the exact name its gateways report for it ({@code Name (VSID n)} in the latest
 * inventory run). The one rule for the rule queries, Source reach (its networks and its topology unit) and the path
 * analysis policy binding: the name must be
 * reported by the members of exactly one cluster or standalone gateway, each with the same VSID. No pattern match and no
 * guessed VSID. Lives for one run.
 */
public final class VirtualSystemLookup {

    /** One part of {@code device_inventory_run.virtual_systems}; a part without a name is no match. */
    private static final Pattern VIRTUAL_SYSTEM = Pattern.compile("([^,]+) \\(VSID ([0-9]{1,9})\\)");

    /** The virtual system's inventory context on one member, and when that member's run was collected. */
    public record Held(InventoryContext context, Instant collectedAt) {
    }

    /** A virtual system as one gateway reports it; {@code owner} is its cluster, or the gateway when it has none. */
    private record Reported(String owner, String deviceId, String vsid, InventoryRun run) {
    }

    /** One gateway that reports a name, with the VSID it reports for it. */
    public record Reporting(String deviceId, String vsid) {
    }

    /** The one virtual system of a name: its VSID and the gateways that report it. */
    public record Located(String vsid, List<String> deviceIds) {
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
                reported.computeIfAbsent(m.group(1), k -> new ArrayList<>())
                        .add(new Reported(owner, device.deviceId(), m.group(2), run));
            }
        }
    }

    public static boolean checkPoint(DeviceSummaryRecord device) {
        String hint = device.vendorHint();
        return hint != null && hint.toLowerCase(Locale.ROOT).contains("check");
    }

    /** Every gateway that reports this name; empty: no gateway does. */
    public List<Reporting> reports(String name) {
        return reported.getOrDefault(name, List.of()).stream().map(r -> new Reporting(r.deviceId(), r.vsid()))
                .toList();
    }

    /** The names these gateways report for this VSID; more than one means they do not agree on it. */
    public Set<String> namesReportedBy(Collection<String> deviceIds, String vsid) {
        Set<String> names = new LinkedHashSet<>();
        reported.forEach((name, found) -> {
            if (found.stream().anyMatch(r -> r.vsid().equals(vsid) && deviceIds.contains(r.deviceId()))) names.add(name);
        });
        return names;
    }

    /** Empty: no such name, or two unrelated owners or two VSIDs report it. */
    public Optional<Located> locate(String name) {
        List<Reported> found = reported.getOrDefault(name, List.of());
        if (found.stream().map(Reported::owner).distinct().count() != 1
                || found.stream().map(Reported::vsid).distinct().count() != 1) {
            return Optional.empty();
        }
        return Optional.of(new Located(found.get(0).vsid(),
                found.stream().map(Reported::deviceId).distinct().toList()));
    }

    /** Empty: {@link #locate} finds no one virtual system, or no reporting member's run holds its context. */
    public List<Held> find(String name) {
        if (locate(name).isEmpty()) return List.of();
        List<Held> out = new ArrayList<>();
        for (Reported member : reported.get(name)) {
            for (InventoryContext context : member.run().contexts()) {
                if (member.vsid().equals(context.context())) out.add(new Held(context, member.run().collectedAt()));
            }
        }
        return out;
    }
}
