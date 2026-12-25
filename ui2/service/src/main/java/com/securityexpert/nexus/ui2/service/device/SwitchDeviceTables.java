package com.securityexpert.nexus.ui2.service.device;

import static com.securityexpert.nexus.ui2.service.device.DeviceTable.col;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.row;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;

/** The tables of a Cisco Nexus switch: VRFs, interfaces, routes, HSRP groups and the features that are on. */
final class SwitchDeviceTables {

    /** What each command row of the switch read holds (contract section 3.1). */
    static final Map<String, String> PARTS = Map.of("N1", "software version", "N2", "chassis identity", "N10", "features",
            "N3", "virtual device contexts", "N4", "VRFs", "N5", "interfaces", "N6", "routes", "N7", "HSRP groups");

    private SwitchDeviceTables() {
    }

    static List<DeviceTable> tables(SwitchFactsReader.Facts facts, List<SwitchReadRepository.RowOutcome> lastRun,
            DeviceValues values) {
        facts.interfaces().forEach(i -> i.addresses().forEach(values::register));
        facts.routes().forEach(r -> values.register(r.destination()));
        return List.of(
                table(facts, lastRun, "vrfs", "VRFs", "N4",
                        List.of(col("name", "VRF"), col("state", "State")), facts.vrfs(),
                        v -> row("name", values.vrf(v.name()), "state", known(v.state()))),
                table(facts, lastRun, "interfaces", "Interfaces", "N5",
                        List.of(col("vrf", "VRF"), col("name", "Interface"), col("addresses", "Addresses"),
                                col("state", "State"), col("kind", "Kind")),
                        facts.interfaces(),
                        i -> row("vrf", values.vrf(i.vrf()), "name", values.iface(i.name()), "addresses",
                                i.addresses().isEmpty() ? null
                                        : String.join(", ", i.addresses().stream().map(values::address).toList()),
                                "state", known(i.state()), "kind", i.kind())),
                table(facts, lastRun, "routes", "Routes", "N6",
                        List.of(col("vrf", "VRF"), col("destination", "Destination"), col("next_hop", "Next hop"),
                                col("next_hop_kind", "Next-hop type"), col("interface", "Outgoing interface"),
                                col("source", "Source"), col("preference", "Preference"), col("metric", "Metric"),
                                col("next_hop_vrf", "Next-hop VRF"), col("ecmp", "ECMP")),
                        facts.routes(),
                        r -> row("vrf", values.vrf(r.vrf()), "destination", values.address(r.destination()),
                                "next_hop", values.address(r.nextHop()), "next_hop_kind", nextHopWords(r.nextHopKind()),
                                "interface", values.iface(r.outInterface()),
                                "source", r.source() == null ? "UNKNOWN" : r.source(), "preference", r.preference(),
                                "metric", r.metric(), "next_hop_vrf", values.vrf(r.nextHopVrf()),
                                "ecmp", r.ecmp() == null ? "UNKNOWN" : r.ecmp() ? "yes" : "no")),
                table(facts, lastRun, "hsrp", "HSRP groups", "N7",
                        List.of(col("interface", "Interface"), col("group", "Group"), col("family", "Family"),
                                col("state", "Own state"), col("priority", "Priority"), col("preempt", "Preempt"),
                                col("virtual_address", "Virtual address")),
                        facts.hsrpGroups(),
                        g -> row("interface", values.iface(g.interfaceName()), "group", g.group(),
                                "family", g.ipv6() ? "IPv6" : "IPv4", "state", known(g.state()),
                                "priority", g.priority().orElse(null), "preempt", g.preempt() ? "yes" : "no",
                                "virtual_address", g.virtualAddress().map(values::address).orElse(null))),
                // A feature that is off is left out; one whose state could not be read stays, as UNKNOWN.
                table(facts, lastRun, "features", "Features that are on", "N10",
                        List.of(col("feature", "Feature"), col("state", "State")),
                        facts.features().stream().filter(f -> !"disabled".equals(f.state())).toList(),
                        f -> row("feature", featureWords(f.feature()), "state", known(f.state()).replace('_', ' '))));
    }

    private static <T> DeviceTable table(SwitchFactsReader.Facts facts, List<SwitchReadRepository.RowOutcome> lastRun,
            String key, String title, String rowId, List<DeviceTable.Column> columns, List<T> items,
            Function<T, Map<String, Object>> toRow) {
        SwitchReadRepository.RowOutcome now = lastRun.stream().filter(r -> r.rowId().equals(rowId)).findFirst().orElse(null);
        boolean failedNow = now != null && !SwitchReadRepository.ROW_OK.equals(now.outcome())
                && !SwitchReadRepository.ROW_NOT_APPLICABLE.equals(now.outcome());
        String why = failedNow ? DeviceValues.words(now.reason().orElse(null)) : null;
        SwitchFactsReader.ClassRead read = facts.classes().get(rowId);
        // An earlier "not in use" does not stand once the command was sent again and failed: the feature was not off then.
        if (read == null || read.notApplicable() && failedNow && SwitchReadRepository.ROW_NOT_READ.equals(now.outcome())) {
            return DeviceTable.notRead(key, title, columns, why == null ? null : "Not read: " + why + ".");
        }
        Instant at = read.readAt();
        if (read.notApplicable()) {
            return DeviceTable.notApplicable(key, title, columns, at, "HSRP is not in use on this switch.");
        }
        String note = failedNow ? "Not read in the last run (" + why + "); these rows are from the earlier read." : null;
        List<Supplier<Map<String, Object>>> rows = items.stream()
                .<Supplier<Map<String, Object>>>map(item -> () -> toRow.apply(item)).toList();
        return DeviceTable.of(key, title, columns, at, read.skipped(), note, rows);
    }

    private static String known(String state) {
        return state == null || "unknown".equals(state) ? "UNKNOWN" : state;
    }

    private static String featureWords(String feature) {
        return switch (feature) {
            case "hsrp" -> "HSRP";
            case "vrrp" -> "VRRP";
            case "vpc" -> "vPC";
            case "interface_vlan" -> "interface VLAN";
            case "nat" -> "NAT";
            case "pbr" -> "PBR";
            default -> feature;
        };
    }

    private static String nextHopWords(String kind) {
        if (kind == null) return "UNKNOWN";
        return switch (kind) {
            case "IP" -> "address";
            case "CONNECTED" -> "interface";
            case "DISCARD" -> "discard";
            case "NEXT_VR" -> "other VRF";
            default -> "UNKNOWN";
        };
    }
}
