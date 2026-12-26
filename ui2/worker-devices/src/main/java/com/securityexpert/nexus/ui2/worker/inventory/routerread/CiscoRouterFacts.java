package com.securityexpert.nexus.ui2.worker.inventory.routerread;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterGatewayParsers;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterIdentityParsers;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterInterfaceParser;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterSizeCounts;

/**
 * What one router read has understood, command by command, and the classes it is stored as: {@code N1} version, {@code N2}
 * identity, {@code N4} routing tables, {@code N5} interfaces, {@code N6} the default table's routes, {@code N7} HSRP and VRRP
 * groups, {@code N8} the routes of the other tables. A class is stored whole or not at all: it is read only when every one of
 * its commands was. IOS XR's system tables ({@code **}) are checked against the size row and not stored.
 */
final class CiscoRouterFacts {

    /** The context of an interface or route whose table name could not be stored. */
    static final String UNKNOWN_CONTEXT = "(unknown)";
    private static final int MAX_CONTEXT = 128;
    static final String COUNT_MISMATCH = "COUNT_MISMATCH";

    private final String vendor;
    /** Commands answered and understood. */
    private final Set<Row> ok = new LinkedHashSet<>();
    /** Commands that did not give their class, with the closed reason. */
    private final Map<Row, String> failed = new LinkedHashMap<>();
    private final Map<Row, RouterSizeCounts.Counts> sizes = new LinkedHashMap<>();
    private final Map<Row, RouterInterfaceParser.Interfaces> interfaces = new LinkedHashMap<>();
    private final Map<Row, List<RouterRouteParser.Table>> routes = new LinkedHashMap<>();
    private final Map<Row, List<RouterGatewayParsers.Group>> groups = new LinkedHashMap<>();
    private long interfaceLinesSkipped;
    private long groupLinesSkipped;
    private RouterIdentityParsers.Version version;
    private String serial;

    CiscoRouterFacts(String vendor) {
        this.vendor = vendor;
    }

    private Row row(String id) {
        return Row.valueOf((RouterCommandTrial.VENDOR_IOSXR.equals(vendor) ? "XR" : "IO") + id);
    }

    Row versionRow() {
        return row("1");
    }

    Row identityRow() {
        return row("2");
    }

    private Row defaultRoutesRow() {
        return row(isXr() ? "8" : "6");
    }

    private Row otherRoutesRow() {
        return row(isXr() ? "9" : "7");
    }

    private List<Row> interfaceRows() {
        return isXr() ? List.of(Row.XR4, Row.XR5) : List.of(Row.IO4);
    }

    private List<Row> groupRows() {
        return isXr() ? List.of(Row.XR10, Row.XR11) : List.of(Row.IO8, Row.IO9);
    }

    private boolean isXr() {
        return RouterCommandTrial.VENDOR_IOSXR.equals(vendor);
    }

    void ok(Row row) {
        ok.add(row);
    }

    void failed(Row row, String reason) {
        failed.put(row, reason);
    }

    void version(Row row, RouterIdentityParsers.Version read) {
        version = read;
        ok(row);
    }

    void serial(Row row, String read) {
        serial = read;
        ok(row);
    }

    void size(Row row, RouterSizeCounts.Counts counts) {
        sizes.put(row, counts);
        ok(row);
    }

    void interfaces(Row row, RouterInterfaceParser.Interfaces read, long skippedLines) {
        interfaces.put(row, read);
        interfaceLinesSkipped += skippedLines;
        ok(row);
    }

    void routes(Row row, List<RouterRouteParser.Table> tables) {
        routes.put(row, tables);
        ok(row);
    }

    void groups(Row row, List<RouterGatewayParsers.Group> read, long skippedLines) {
        groups.put(row, read);
        groupLinesSkipped += skippedLines;
        ok(row);
    }

    Optional<RouterSizeCounts.Counts> sizeOf(Row row) {
        return Optional.ofNullable(sizes.get(row));
    }

    Optional<String> serial() {
        return Optional.ofNullable(serial);
    }

    Optional<String> model() {
        return version == null ? Optional.empty() : version.model();
    }

    Optional<String> softwareVersion() {
        return version == null ? Optional.empty() : version.softwareVersion();
    }

    /** What is written: the run's class rows, the inventory contexts and the switch-table facts. */
    record Stored(List<SwitchReadRepository.RowOutcome> rows, List<InventoryContext> contexts,
            List<SwitchReadRepository.Vrf> tables, List<SwitchReadRepository.HsrpGroup> groups,
            List<SwitchReadRepository.RouteDetail> routeDetails) {}

    /**
     * @param stopReason why the run stopped early, or null; a class none of whose commands was reached is {@code NOT_SENT}
     * @param refused    the strict identity posture refused the router: nothing it said is kept
     */
    Stored store(String stopReason, boolean refused, Instant at) {
        List<SwitchReadRepository.RowOutcome> rows = new ArrayList<>();
        Map<String, List<InventoryInterface>> contextInterfaces = new LinkedHashMap<>();
        Map<String, List<InventoryRoute>> contextRoutes = new LinkedHashMap<>();
        List<SwitchReadRepository.Vrf> tableNames = new ArrayList<>();
        List<SwitchReadRepository.HsrpGroup> gateways = new ArrayList<>();
        List<SwitchReadRepository.RouteDetail> details = new ArrayList<>();
        if (refused) {
            for (String id : List.of("N1", "N2", "N4", "N5", "N6", "N7", "N8")) {
                rows.add(new SwitchReadRepository.RowOutcome(id, SwitchReadRepository.ROW_NOT_READ,
                        Optional.ofNullable(stopReason), Optional.empty(), 0, at));
            }
            return new Stored(rows, List.of(), List.of(), List.of(), List.of());
        }
        rows.add(rowOf("N1", List.of(versionRow()), stopReason, at, () -> new int[] {1, 0}));
        rows.add(rowOf("N2", List.of(identityRow()), stopReason, at, () -> new int[] {1, 0}));
        List<Row> routeRows = List.of(defaultRoutesRow(), otherRoutesRow());
        rows.add(rowOf("N4", routeRows, stopReason, at, () -> {
            Set<String> names = new LinkedHashSet<>();
            for (Row row : routeRows) stored(row).forEach(table -> names.add(table.name()));
            names.forEach(name -> tableNames.add(new SwitchReadRepository.Vrf(name, "unknown")));
            return new int[] {names.size(), 0};
        }));
        rows.add(rowOf("N5", interfaceRows(), stopReason, at, () -> addInterfaces(contextInterfaces)));
        rows.add(rowOf("N6", List.of(defaultRoutesRow()), stopReason, at,
                () -> addRoutes(stored(defaultRoutesRow()), contextRoutes, details)));
        rows.add(rowOf("N7", groupRows(), stopReason, at, () -> addGroups(gateways)));
        rows.add(rowOf("N8", List.of(otherRoutesRow()), stopReason, at,
                () -> addRoutes(stored(otherRoutesRow()), contextRoutes, details)));
        List<String> names = new ArrayList<>(contextInterfaces.keySet());
        for (String name : contextRoutes.keySet()) if (!names.contains(name)) names.add(name);
        List<InventoryContext> contexts = names.stream().map(name -> new InventoryContext(name,
                contextInterfaces.getOrDefault(name, List.of()), contextRoutes.getOrDefault(name, List.of()))).toList();
        return new Stored(rows, contexts, tableNames, gateways, details);
    }

    /** The default row keeps the default table; the other row every other table that is not a system table. */
    private List<RouterRouteParser.Table> stored(Row row) {
        boolean wantDefault = row == defaultRoutesRow();
        return routes.getOrDefault(row, List.of()).stream()
                .filter(table -> wantDefault == RouterRouteParser.DEFAULT_TABLE.equals(table.name()))
                .filter(table -> !table.system()).toList();
    }

    /** {@code {items, skipped}} of a class whose every command was understood. */
    private SwitchReadRepository.RowOutcome rowOf(String id, List<Row> commands, String stopReason, Instant at,
            java.util.function.Supplier<int[]> counted) {
        if (ok.containsAll(commands)) {
            int[] counts = counted.get();
            return new SwitchReadRepository.RowOutcome(id, SwitchReadRepository.ROW_OK, Optional.empty(),
                    Optional.of(counts[0]), counts[1], at);
        }
        Optional<Row> broken = commands.stream().filter(failed::containsKey).findFirst();
        if (broken.isPresent()) {
            return new SwitchReadRepository.RowOutcome(id, SwitchReadRepository.ROW_NOT_READ,
                    Optional.of(broken.get().name() + "_" + failed.get(broken.get())), Optional.empty(), 0, at);
        }
        return new SwitchReadRepository.RowOutcome(id, SwitchReadRepository.ROW_NOT_SENT,
                Optional.of(stopReason == null ? "NOT_SENT" : stopReason), Optional.empty(), 0, at);
    }

    private int[] addInterfaces(Map<String, List<InventoryInterface>> out) {
        RouterInterfaceParser.Interfaces merged = null;
        for (Row row : interfaceRows()) {
            merged = merged == null ? interfaces.get(row) : merged.merge(interfaces.get(row));
        }
        int skipped = (int) interfaceLinesSkipped;
        for (RouterInterfaceParser.Interface item : merged.interfaces()) {
            List<InventoryAddress> addresses = new ArrayList<>();
            if (item.addresses().isPresent()) {
                for (RouterInterfaceParser.Address address : item.addresses().get()) {
                    addresses.add(new InventoryAddress(id(), address.address() + "/" + address.prefixLength(),
                            InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER));
                }
            } else {
                skipped++;
            }
            String name = item.name();
            out.computeIfAbsent(context(item.vrf()), k -> new ArrayList<>()).add(new InventoryInterface(id(), name,
                    parent(name), kind(name), state(item), addresses, vlanId(name), Optional.empty(), Optional.empty(),
                    item.vrf(), Optional.of(InventoryInterface.GRADE_RUNTIME)));
        }
        return new int[] {merged.interfaces().size(), skipped};
    }

    /** {@code items} counts prefixes; one stored route per path. */
    private static int[] addRoutes(List<RouterRouteParser.Table> tables, Map<String, List<InventoryRoute>> out,
            List<SwitchReadRepository.RouteDetail> details) {
        int prefixes = 0;
        for (RouterRouteParser.Table table : tables) {
            Optional<String> name = Optional.of(table.name());
            for (RouterRouteParser.Route route : table.routes()) {
                prefixes++;
                boolean ecmp = route.paths().stream().filter(path -> !path.backup()).count() > 1;
                for (RouterRouteParser.Path path : route.paths()) {
                    String routeId = id();
                    out.computeIfAbsent(context(name), k -> new ArrayList<>()).add(new InventoryRoute(routeId,
                            route.prefix(), path.nextHop(), path.outInterface(), protocol(route.source()), name,
                            Optional.of(!path.backup()), Optional.of(ecmp), path.metric(),
                            Optional.of(nextHopKind(path, table.name()))));
                    details.add(new SwitchReadRepository.RouteDetail(routeId, source(route.source()), path.preference(),
                            path.nextHopVrf(), Optional.empty()));
                }
            }
        }
        return new int[] {prefixes, 0};
    }

    private int[] addGroups(List<SwitchReadRepository.HsrpGroup> out) {
        for (Row row : groupRows()) {
            for (RouterGatewayParsers.Group group : groups.getOrDefault(row, List.of())) {
                out.add(new SwitchReadRepository.HsrpGroup(group.interfaceName(), group.group(), group.ipv6(),
                        Optional.empty(), null,
                        group.state().map(state -> state.name().toLowerCase(Locale.ROOT)).orElse("unknown"),
                        group.virtualAddress(), group.protocol().name().toLowerCase(Locale.ROOT)));
            }
        }
        return new int[] {out.size(), (int) groupLinesSkipped};
    }

    private static String id() {
        return UUID.randomUUID().toString();
    }

    private static String context(Optional<String> table) {
        return table.filter(name -> !name.isBlank() && name.length() <= MAX_CONTEXT).orElse(UNKNOWN_CONTEXT);
    }

    /** IOS and IOS XR interface names; anything else is {@code other}, never a guess. */
    static String kind(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vlan") || lower.startsWith("bvi")) return InventoryInterface.KIND_VLAN;
        if (lower.startsWith("lo")) return InventoryInterface.KIND_LOOPBACK;
        if (lower.startsWith("tunnel")) return InventoryInterface.KIND_TUNNEL;
        boolean bundle = lower.startsWith("bundle-ether") || lower.startsWith("port-channel");
        boolean ethernet = lower.contains("ethernet") || lower.startsWith("tengige") || lower.startsWith("hundredgige")
                || lower.startsWith("fortygige") || lower.startsWith("twentyfivegige") || lower.startsWith("mgmteth");
        if ((bundle || ethernet) && lower.indexOf('.') > 0) return InventoryInterface.KIND_SUBINTERFACE;
        if (bundle) return InventoryInterface.KIND_BOND;
        return ethernet ? InventoryInterface.KIND_PHYSICAL : InventoryInterface.KIND_OTHER;
    }

    private static Optional<String> parent(String name) {
        return InventoryInterface.KIND_SUBINTERFACE.equals(kind(name))
                ? Optional.of(name.substring(0, name.indexOf('.'))) : Optional.empty();
    }

    private static Optional<Integer> vlanId(String name) {
        if (!name.matches("(?i)vlan[0-9]{1,4}")) return Optional.empty();
        return Optional.of(Integer.parseInt(name.substring(4)));
    }

    /** Up only when link and protocol are both up; down when either is known down; else unknown. */
    private static String state(RouterInterfaceParser.Interface item) {
        var states = List.of(item.state(), item.protocolState());
        if (states.stream().anyMatch(s -> s.isPresent() && s.get() != RouterInterfaceParser.State.UP)) {
            return InventoryInterface.STATE_DOWN;
        }
        return states.stream().allMatch(Optional::isPresent) ? InventoryInterface.STATE_UP : InventoryInterface.STATE_UNKNOWN;
    }

    /** The inventory vocabulary has no word for local or IS-IS routes; the exact source is kept beside the route. */
    private static String protocol(RouterRouteParser.Source source) {
        return switch (source) {
            case CONNECTED -> InventoryRoute.PROTOCOL_CONNECTED;
            case STATIC -> InventoryRoute.PROTOCOL_STATIC;
            case OSPF -> InventoryRoute.PROTOCOL_OSPF;
            case BGP -> InventoryRoute.PROTOCOL_BGP;
            case EIGRP -> InventoryRoute.PROTOCOL_EIGRP;
            case RIP -> InventoryRoute.PROTOCOL_RIP;
            case LOCAL, ISIS, OTHER -> InventoryRoute.PROTOCOL_UNKNOWN;
        };
    }

    /** The words of {@code switch_route_detail.source}; an unrecognised code has none. */
    private static Optional<String> source(RouterRouteParser.Source source) {
        return switch (source) {
            case CONNECTED -> Optional.of("direct");
            case OTHER -> Optional.empty();
            default -> Optional.of(source.name().toLowerCase(Locale.ROOT));
        };
    }

    private static String nextHopKind(RouterRouteParser.Path path, String table) {
        return switch (path.kind()) {
            case CONNECTED -> InventoryRoute.NEXT_HOP_CONNECTED;
            case DISCARD -> InventoryRoute.NEXT_HOP_DISCARD;
            case ADDRESS -> path.nextHopVrf().filter(vrf -> !vrf.equals(table)).isPresent()
                    ? InventoryRoute.NEXT_HOP_NEXT_VR : InventoryRoute.NEXT_HOP_IP;
        };
    }
}
