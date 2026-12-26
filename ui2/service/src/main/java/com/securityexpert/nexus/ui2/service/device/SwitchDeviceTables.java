package com.securityexpert.nexus.ui2.service.device;

import static com.securityexpert.nexus.ui2.service.device.DeviceTable.col;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.row;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;

/**
 * The tables of a Cisco Nexus switch (VRFs, interfaces, routes, HSRP groups and the features that are on) and of a Cisco
 * IOS XR or IOS router, which stores its read the same way (routing tables, interfaces, routes, HSRP and VRRP groups).
 */
final class SwitchDeviceTables {

    /** What each command row of the switch read holds (contract section 3.1). */
    static final Map<String, String> PARTS = Map.of("N1", "software version", "N2", "chassis identity", "N10", "features",
            "N3", "virtual device contexts", "N4", "VRFs", "N5", "interfaces", "N6", "routes", "N7", "HSRP groups");

    /** The classes of a router read; {@code N8} holds the routes outside the default table. */
    static final Map<String, String> ROUTER_PARTS = Map.of("N1", "software version", "N2", "chassis identity",
            "N4", "routing tables", "N5", "interfaces", "N6", "default table routes", "N7", "HSRP and VRRP groups",
            "N8", "other table routes");

    /** A router's reason names the command it belongs to ({@code XR8_COUNT_MISMATCH}). */
    private static final Pattern ROUTER_REASON = Pattern.compile("((?:XR|IO)[0-9]{1,2})_(.+)");

    private SwitchDeviceTables() {
    }

    /** A stored reason as words; a router's names the command. */
    static String why(String reason) {
        Matcher command = reason == null ? null : ROUTER_REASON.matcher(reason);
        if (command == null || !command.matches()) return DeviceValues.words(reason);
        return "`" + RouterCommandTrial.Row.valueOf(command.group(1)).literal() + "`: " + DeviceValues.words(command.group(2));
    }

    static List<DeviceTable> routerTables(SwitchFactsReader.Facts facts, List<SwitchReadRepository.RowOutcome> lastRun,
            DeviceValues values) {
        facts.interfaces().forEach(i -> i.addresses().forEach(values::register));
        facts.routes().forEach(r -> values.register(r.destination()));
        return List.of(
                table(facts, lastRun, "vrfs", "Routing tables", "N4", List.of(col("name", "Routing table")), facts.vrfs(),
                        v -> row("name", values.vrf(v.name()))),
                table(facts, lastRun, "interfaces", "Interfaces", "N5",
                        List.of(col("vrf", "Routing table"), col("name", "Interface"), col("addresses", "Addresses"),
                                col("state", "State"), col("kind", "Kind")),
                        facts.interfaces(), i -> interfaceRow(i, values)),
                routerRoutes(facts, lastRun, values),
                table(facts, lastRun, "hsrp", "HSRP and VRRP groups", "N7",
                        List.of(col("interface", "Interface"), col("protocol", "Protocol"), col("group", "Group"),
                                col("family", "Family"), col("state", "Own state"), col("virtual_address", "Virtual address")),
                        facts.hsrpGroups(),
                        g -> row("interface", values.iface(g.interfaceName()), "protocol",
                                g.protocol().toUpperCase(Locale.ROOT), "group", g.group(), "family", g.ipv6() ? "IPv6" : "IPv4",
                                "state", known(g.state()),
                                "virtual_address", g.virtualAddress().map(values::address).orElse(null))));
    }

    /**
     * One table over two classes, the default table's routes and the other tables'. Its age is the oldest of the two; a class
     * not read is named beside the rows, so the rows shown are never taken for all of them.
     */
    private static DeviceTable routerRoutes(SwitchFactsReader.Facts facts, List<SwitchReadRepository.RowOutcome> lastRun,
            DeviceValues values) {
        List<DeviceTable.Column> columns = List.of(col("vrf", "Routing table"), col("destination", "Destination"),
                col("next_hop", "Next hop"), col("next_hop_kind", "Next-hop type"), col("interface", "Outgoing interface"),
                col("source", "Source"), col("preference", "Preference"), col("metric", "Metric"),
                col("next_hop_vrf", "Next-hop table"), col("ecmp", "ECMP"));
        Instant oldest = null;
        int skipped = 0;
        List<String> notes = new ArrayList<>();
        for (String rowId : List.of("N6", "N8")) {
            SwitchFactsReader.ClassRead read = facts.classes().get(rowId);
            String failed = failedNow(lastRun, rowId);
            String part = rowId.equals("N6") ? "The default table's routes" : "The other tables' routes";
            if (read == null) {
                notes.add(part + " were not read" + (failed == null ? "." : " (" + failed + ")."));
                continue;
            }
            if (failed != null) {
                notes.add(part + " were not read in the last run (" + failed + "); those rows are from the earlier read.");
            }
            skipped += read.skipped();
            if (oldest == null || read.readAt().isBefore(oldest)) oldest = read.readAt();
        }
        String note = notes.isEmpty() ? null : String.join(" ", notes);
        if (oldest == null) return DeviceTable.notRead("routes", "Routes", columns, note);
        List<Supplier<Map<String, Object>>> rows = facts.routes().stream()
                .<Supplier<Map<String, Object>>>map(r -> () -> routeRow(r, values)).toList();
        return DeviceTable.of("routes", "Routes", columns, oldest, skipped, note, rows);
    }

    private static Map<String, Object> interfaceRow(SwitchFactsReader.Interface i, DeviceValues values) {
        return row("vrf", values.vrf(i.vrf()), "name", values.iface(i.name()), "addresses",
                i.addresses().isEmpty() ? null
                        : String.join(", ", i.addresses().stream().map(values::address).toList()),
                "state", known(i.state()), "kind", i.kind());
    }

    private static Map<String, Object> routeRow(SwitchFactsReader.Route r, DeviceValues values) {
        return row("vrf", values.vrf(r.vrf()), "destination", values.address(r.destination()),
                "next_hop", values.address(r.nextHop()), "next_hop_kind", nextHopWords(r.nextHopKind()),
                "interface", values.iface(r.outInterface()),
                "source", r.source() == null ? "UNKNOWN" : r.source(), "preference", r.preference(),
                "metric", r.metric(), "next_hop_vrf", values.vrf(r.nextHopVrf()),
                "ecmp", r.ecmp() == null ? "UNKNOWN" : r.ecmp() ? "yes" : "no");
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
                        facts.interfaces(), i -> interfaceRow(i, values)),
                table(facts, lastRun, "routes", "Routes", "N6",
                        List.of(col("vrf", "VRF"), col("destination", "Destination"), col("next_hop", "Next hop"),
                                col("next_hop_kind", "Next-hop type"), col("interface", "Outgoing interface"),
                                col("source", "Source"), col("preference", "Preference"), col("metric", "Metric"),
                                col("next_hop_vrf", "Next-hop VRF"), col("ecmp", "ECMP")),
                        facts.routes(), r -> routeRow(r, values)),
                table(facts, lastRun, "hsrp", "HSRP groups", "N7",
                        List.of(col("interface", "Interface"), col("group", "Group"), col("family", "Family"),
                                col("state", "Own state"), col("priority", "Priority"), col("preempt", "Preempt"),
                                col("virtual_address", "Virtual address")),
                        facts.hsrpGroups(),
                        g -> row("interface", values.iface(g.interfaceName()), "group", g.group(),
                                "family", g.ipv6() ? "IPv6" : "IPv4", "state", known(g.state()),
                                "priority", g.priority().orElse(null),
                                "preempt", g.preempt() == null ? "UNKNOWN" : g.preempt() ? "yes" : "no",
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
        String why = failedNow(lastRun, rowId);
        boolean failedNow = why != null;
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

    /** Why the newest run did not read this class; null when it did, or when there is no run. */
    private static String failedNow(List<SwitchReadRepository.RowOutcome> lastRun, String rowId) {
        return lastRun.stream().filter(r -> r.rowId().equals(rowId)).findFirst()
                .filter(r -> !SwitchReadRepository.ROW_OK.equals(r.outcome())
                        && !SwitchReadRepository.ROW_NOT_APPLICABLE.equals(r.outcome()))
                .map(r -> why(r.reason().orElse(null))).orElse(null);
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
