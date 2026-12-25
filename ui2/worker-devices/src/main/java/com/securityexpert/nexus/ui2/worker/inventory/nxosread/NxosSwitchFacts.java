package com.securityexpert.nexus.ui2.worker.inventory.nxosread;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.StringJoiner;
import java.util.UUID;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosDeviceParsers;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosHsrpBriefParser;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRoutingParsers;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosValue;

/**
 * The parsed classes of one switch read, turned into what is stored: interfaces and routes for the inventory tables (context and
 * routing context = VRF, evidence grade RUNTIME) and the rest for the switch tables. An entry without a readable name or prefix
 * is not stored and is counted as skipped: UNKNOWN, never absent. An unread attribute stays empty or {@code unknown}.
 */
final class NxosSwitchFacts {

    /** The context of an interface or route whose VRF name could not be read. */
    static final String UNKNOWN_CONTEXT = "(unknown)";
    private static final int MAX_CONTEXT = 128;

    /** What one class holds: the entries read, the entries left out and, for routes, why ({@code null}: nothing to say). */
    record Counted(int items, int skipped, String reason) {
        Counted(int items, int skipped) {
            this(items, skipped, null);
        }
    }

    private final Map<String, List<InventoryInterface>> interfaces = new LinkedHashMap<>();
    private final Map<String, List<InventoryRoute>> routes = new LinkedHashMap<>();
    final List<SwitchReadRepository.Vrf> vrfs = new ArrayList<>();
    final List<SwitchReadRepository.Feature> features = new ArrayList<>();
    final List<SwitchReadRepository.Vdc> vdcs = new ArrayList<>();
    final List<SwitchReadRepository.HsrpGroup> hsrpGroups = new ArrayList<>();
    final List<SwitchReadRepository.RouteDetail> routeDetails = new ArrayList<>();

    List<InventoryContext> contexts() {
        List<String> names = new ArrayList<>(interfaces.keySet());
        for (String name : routes.keySet()) if (!names.contains(name)) names.add(name);
        return names.stream().map(name -> new InventoryContext(name, interfaces.getOrDefault(name, List.of()),
                routes.getOrDefault(name, List.of()))).toList();
    }

    Counted features(NxosDeviceParsers.Features read) {
        var sorted = new EnumMap<NxosDeviceParsers.Feature, NxosValue<NxosDeviceParsers.FeatureState>>(NxosDeviceParsers.Feature.class);
        sorted.putAll(read.states());
        int known = 0;
        int unread = 0;
        for (var entry : sorted.entrySet()) {
            NxosValue<NxosDeviceParsers.FeatureState> state = entry.getValue();
            features.add(new SwitchReadRepository.Feature(word(entry.getKey()), state.known() ? word(state.value()) : "unknown"));
            if (state.known()) known++;
            // A feature the answer does not list is not an unreadable one.
            else if (state.unknown() != NxosValue.Unknown.NOT_LISTED) unread++;
        }
        return new Counted(known, unread);
    }

    /** Only a read answer that says so: an unread or unlisted HSRP state is not "disabled". */
    boolean hsrpDisabled() {
        return features.contains(new SwitchReadRepository.Feature(word(NxosDeviceParsers.Feature.HSRP),
                word(NxosDeviceParsers.FeatureState.DISABLED)));
    }

    Counted vdcs(NxosDeviceParsers.Vdcs read) {
        for (var vdc : read.vdcs()) {
            vdcs.add(new SwitchReadRepository.Vdc(value(vdc.id()), vdc.state().known() ? word(vdc.state().value()) : "unknown"));
        }
        return new Counted(vdcs.size(), 0);
    }

    Counted vrfs(NxosRoutingParsers.Vrfs read) {
        int skipped = 0;
        for (var vrf : read.vrfs()) {
            if (!vrf.name().known()) {
                skipped++;
                continue;
            }
            vrfs.add(new SwitchReadRepository.Vrf(vrf.name().value(), vrf.state().known() ? word(vrf.state().value()) : "unknown"));
        }
        return new Counted(vrfs.size(), skipped);
    }

    Counted interfaces(NxosRoutingParsers.Interfaces read) {
        int stored = 0;
        int skipped = 0;
        for (var item : read.interfaces()) {
            if (!item.name().known()) {
                skipped++;
                continue;
            }
            String name = item.name().value();
            List<InventoryAddress> addresses = new ArrayList<>();
            if (item.address().known()) {
                String address = item.prefixLength().known()
                        ? item.address().value() + "/" + item.prefixLength().value() : item.address().value();
                addresses.add(new InventoryAddress(id(), address, InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER));
            }
            interfaces.computeIfAbsent(context(item.vrf()), k -> new ArrayList<>()).add(new InventoryInterface(id(), name,
                    parent(name), kind(name), state(item), addresses, vlanId(name), Optional.empty(), Optional.empty(),
                    value(item.vrf()), Optional.of(InventoryInterface.GRADE_RUNTIME)));
            stored++;
        }
        return new Counted(stored, skipped);
    }

    /**
     * {@code items} counts prefixes; a VRF without a readable route table is one skipped entry, not "no routes". The
     * reason counts what was skipped by case, and the stored paths whose source is not known; never the source word
     * itself, whose tag may name the environment.
     */
    Counted routes(NxosRoutingParsers.Routes read) {
        int prefixes = 0;
        int unreadTables = 0;
        int unreadPrefixes = 0;
        int noPath = 0;
        int unknownSources = 0;
        for (var table : read.vrfs()) {
            if (!table.routes().known()) {
                unreadTables++;
                continue;
            }
            Optional<String> vrf = value(table.vrf());
            for (var route : table.routes().value()) {
                if (!route.prefix().known()) {
                    unreadPrefixes++;
                    continue;
                }
                if (route.paths().isEmpty()) {
                    noPath++;
                    continue;
                }
                prefixes++;
                Optional<Boolean> ecmp = value(route.ecmp());
                for (var path : route.paths()) {
                    String routeId = id();
                    if (!path.source().known()) unknownSources++;
                    routes.computeIfAbsent(context(table.vrf()), k -> new ArrayList<>()).add(new InventoryRoute(routeId,
                            route.prefix().value(), value(path.nextHop()), value(path.outInterface()), protocol(path.source()),
                            vrf, value(path.best()), ecmp, value(path.metric()), nextHopKind(path.kind())));
                    routeDetails.add(new SwitchReadRepository.RouteDetail(routeId,
                            path.source().known() ? Optional.of(word(path.source().value())) : Optional.empty(),
                            value(path.preference()), value(path.nextHopVrf()), value(route.attached())));
                }
            }
        }
        return new Counted(prefixes, unreadTables + unreadPrefixes + noPath, routeReason(unreadTables, unreadPrefixes,
                noPath, unknownSources));
    }

    /** At most 60 characters of {@code [A-Z0-9_]} (the stored reason's shape) for any answer the parser accepts. */
    private static String routeReason(int unreadTables, int unreadPrefixes, int noPath, int unknownSources) {
        StringJoiner reason = new StringJoiner("_");
        reason.setEmptyValue("");
        if (unreadTables > 0) reason.add("VRF_UNREAD_" + unreadTables);
        if (unreadPrefixes > 0) reason.add("PREFIX_" + unreadPrefixes);
        if (noPath > 0) reason.add("NOPATH_" + noPath);
        if (unknownSources > 0) reason.add("SOURCE_" + unknownSources);
        return reason.length() == 0 ? null : reason.toString();
    }

    Counted hsrp(NxosHsrpBriefParser.Groups read) {
        for (var group : read.groups()) {
            hsrpGroups.add(new SwitchReadRepository.HsrpGroup(group.interfaceName(), group.group(), group.ipv6(),
                    value(group.priority()), group.preempt(), group.state().known() ? word(group.state().value()) : "unknown",
                    value(group.virtualAddress())));
        }
        return new Counted(hsrpGroups.size(), 0);
    }

    static SwitchReadRepository.RowOutcome outcome(String rowId, String outcome, String reason, Counted counted, Instant at) {
        return new SwitchReadRepository.RowOutcome(rowId, outcome, Optional.ofNullable(reason),
                counted == null ? Optional.empty() : Optional.of(counted.items()), counted == null ? 0 : counted.skipped(), at);
    }

    private static String id() {
        return UUID.randomUUID().toString();
    }

    private static <T> Optional<T> value(NxosValue<T> value) {
        return value.known() ? Optional.of(value.value()) : Optional.empty();
    }

    private static String word(Enum<?> value) {
        return value.name().toLowerCase(Locale.ROOT);
    }

    private static String context(NxosValue<String> vrf) {
        return vrf.known() && vrf.value().length() <= MAX_CONTEXT ? vrf.value() : UNKNOWN_CONTEXT;
    }

    /** NX-OS interface names; anything else is {@code other}, never a guess. */
    private static String kind(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vlan")) return InventoryInterface.KIND_VLAN;
        if (lower.startsWith("lo")) return InventoryInterface.KIND_LOOPBACK;
        if ((lower.startsWith("eth") || lower.startsWith("po")) && lower.indexOf('.') > 0) return InventoryInterface.KIND_SUBINTERFACE;
        if (lower.startsWith("po")) return InventoryInterface.KIND_BOND;
        if (lower.startsWith("eth")) return InventoryInterface.KIND_PHYSICAL;
        if (lower.startsWith("tunnel")) return InventoryInterface.KIND_TUNNEL;
        return InventoryInterface.KIND_OTHER;
    }

    private static Optional<String> parent(String name) {
        int dot = name.indexOf('.');
        return InventoryInterface.KIND_SUBINTERFACE.equals(kind(name)) ? Optional.of(name.substring(0, dot)) : Optional.empty();
    }

    /** Only an SVI's name carries its VLAN id. */
    private static Optional<Integer> vlanId(String name) {
        if (!name.matches("(?i)vlan[0-9]{1,4}")) return Optional.empty();
        return Optional.of(Integer.parseInt(name.substring(4)));
    }

    /** Up only when admin, link and protocol are all up; down when any is known down; else unknown. */
    private static String state(NxosRoutingParsers.Interface item) {
        var states = List.of(item.adminState(), item.linkState(), item.protocolState());
        if (states.stream().anyMatch(s -> s.known() && s.value() == NxosRoutingParsers.UpDown.DOWN)) {
            return InventoryInterface.STATE_DOWN;
        }
        return states.stream().allMatch(NxosValue::known) ? InventoryInterface.STATE_UP : InventoryInterface.STATE_UNKNOWN;
    }

    /** The inventory vocabulary has no word for local or HSRP host routes; the exact source is kept beside the route. */
    private static String protocol(NxosValue<NxosRoutingParsers.RouteSource> source) {
        if (!source.known()) return InventoryRoute.PROTOCOL_UNKNOWN;
        return switch (source.value()) {
            case DIRECT -> InventoryRoute.PROTOCOL_CONNECTED;
            case STATIC -> InventoryRoute.PROTOCOL_STATIC;
            case OSPF -> InventoryRoute.PROTOCOL_OSPF;
            case BGP -> InventoryRoute.PROTOCOL_BGP;
            case EIGRP -> InventoryRoute.PROTOCOL_EIGRP;
            case LOCAL, HSRP -> InventoryRoute.PROTOCOL_UNKNOWN;
        };
    }

    private static Optional<String> nextHopKind(NxosValue<NxosRoutingParsers.NextHopKind> kind) {
        if (!kind.known()) return Optional.empty();
        return Optional.of(switch (kind.value()) {
            case ADDRESS -> InventoryRoute.NEXT_HOP_IP;
            case INTERFACE -> InventoryRoute.NEXT_HOP_CONNECTED;
            case NULL -> InventoryRoute.NEXT_HOP_DISCARD;
            case NEXT_HOP_OTHER_CONTEXT -> InventoryRoute.NEXT_HOP_NEXT_VR;
        });
    }
}
