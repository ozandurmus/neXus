package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.fasterxml.jackson.databind.JsonNode;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/** N15 forwarding modes, N5 own addresses, N6 subnet to VLAN and N7 routes. Pure functions over one answer. */
public final class NitroNetworkParsers {
    private NitroNetworkParsers() {}

    /** The global modes a later source-translation and forwarding reading needs. */
    public record Modes(NitroValue<Boolean> useSourceIp, NitroValue<Boolean> useSubnetIp, NitroValue<Boolean> layer3,
            NitroValue<Boolean> layer2, NitroValue<Boolean> macBasedForwarding) {}

    public enum AddressType { SNIP, VIP, NSIP, GSLB_SITE_IP, HOST_IP, CLIP }

    /** One entry of N5. The list is in memory only: only {@link OwnAddresses#attached} may be stored. */
    public record Nsip(NitroValue<String> address, NitroValue<Integer> prefixLength, NitroValue<AddressType> type,
            NitroValue<Boolean> enabled, NitroValue<Integer> td) {}

    public record VlanBinding(NitroValue<Integer> vlanId, NitroValue<String> address, NitroValue<Integer> prefixLength,
            NitroValue<Integer> td) {}

    public enum Role { SNIP, VIP }

    public record OwnAddress(Role role, String address, NitroValue<Integer> prefixLength, NitroValue<Integer> td,
            NitroValue<Integer> vlanId) {}

    /**
     * The addresses that attach (enabled SNIP and VIP), whether the unit has a cluster address, and how many entries could not
     * be judged (unknown address, type or state). NSIP, HostIP and CLIP are management addresses and are not listed.
     */
    public record OwnAddresses(List<OwnAddress> attached, NitroValue<Boolean> clusterAddress, int notEvaluable) {}

    public enum NextHopKind { IP, DISCARD, INTERFACE, UNKNOWN }

    public enum RouteState { UP, DOWN }

    /** A configuration-derived route. {@code destination} is {@code network/length}. */
    public record Route(NitroValue<String> destination, NitroValue<Integer> td, NextHopKind nextHopKind,
            NitroValue<String> nextHop, NitroValue<Integer> vlanId, NitroValue<Integer> distance,
            NitroValue<RouteState> state) {}

    private static final Map<String, AddressType> ADDRESS_TYPES = Map.of("SNIP", AddressType.SNIP, "VIP", AddressType.VIP,
            "NSIP", AddressType.NSIP, "GSLBsiteIP", AddressType.GSLB_SITE_IP, "HostIP", AddressType.HOST_IP,
            "CLIP", AddressType.CLIP);
    private static final Map<String, Boolean> STATES = Map.of("ENABLED", true, "DISABLED", false);
    private static final Map<String, RouteState> ROUTE_STATES = Map.of("UP", RouteState.UP, "DOWN", RouteState.DOWN);
    private static final Set<AddressType> ATTACHED = Set.of(AddressType.SNIP, AddressType.VIP);

    public static NitroRead<Modes> modes(byte[] body) {
        NitroRead<List<JsonNode>> read = NitroAnswer.objects(body, "nsmode");
        if (!read.read()) return NitroRead.notRead(read.state());
        if (read.value().size() != 1) return NitroRead.notRead(NitroRead.State.MALFORMED);
        JsonNode row = read.value().get(0);
        return NitroRead.of(new Modes(NitroAnswer.flag(row, "usip"), NitroAnswer.flag(row, "usnip"),
                NitroAnswer.flag(row, "l3"), NitroAnswer.flag(row, "l2"), NitroAnswer.flag(row, "mbf")));
    }

    public static NitroRead<List<Nsip>> addresses(byte[] body) {
        return NitroAnswer.list(body, "nsip", row -> new Nsip(NitroAnswer.ipv4(row, "ipaddress"),
                NitroAnswer.prefixLength(row, "netmask"), NitroAnswer.word(row, "type", ADDRESS_TYPES),
                NitroAnswer.word(row, "state", STATES), td(row)));
    }

    public static NitroRead<List<VlanBinding>> vlanBindings(byte[] body) {
        return NitroAnswer.list(body, "vlan_nsip_binding", row -> new VlanBinding(NitroAnswer.number(row, "id", 1, 4094),
                NitroAnswer.ipv4(row, "ipaddress"), NitroAnswer.prefixLength(row, "netmask"), td(row)));
    }

    public static NitroRead<List<Route>> routes(byte[] body) {
        return NitroAnswer.list(body, "route", NitroNetworkParsers::route);
    }

    /**
     * Joins N5 with N6 (contract 5): a VLAN is attached only when exactly one N5 entry has that address and netmask and the
     * bindings name exactly one VLAN for it.
     */
    public static NitroRead<OwnAddresses> ownAddresses(NitroRead<List<Nsip>> nsips, NitroRead<List<VlanBinding>> bindings) {
        if (!nsips.read()) return NitroRead.notRead(nsips.state());
        Map<String, Long> entries = nsips.value().stream().filter(n -> subnet(n.address(), n.prefixLength()) != null)
                .collect(Collectors.groupingBy(n -> subnet(n.address(), n.prefixLength()), Collectors.counting()));
        Map<String, List<VlanBinding>> bound = new HashMap<>();
        if (bindings.read()) {
            for (VlanBinding binding : bindings.value()) {
                String subnet = subnet(binding.address(), binding.prefixLength());
                if (subnet != null) bound.computeIfAbsent(subnet, s -> new ArrayList<>()).add(binding);
            }
        }
        List<OwnAddress> attached = new ArrayList<>();
        boolean cluster = false;
        boolean typeUnknown = false;
        int notEvaluable = 0;
        for (Nsip nsip : nsips.value()) {
            if (!nsip.type().known()) {
                typeUnknown = true;
                notEvaluable++;
                continue;
            }
            cluster |= nsip.type().value() == AddressType.CLIP;
            if (!ATTACHED.contains(nsip.type().value())) continue;
            if (!nsip.enabled().known() || !nsip.address().known()) {
                notEvaluable++;
                continue;
            }
            if (!nsip.enabled().value()) continue;
            String subnet = subnet(nsip.address(), nsip.prefixLength());
            NitroValue<Integer> vlan;
            if (!bindings.read()) vlan = NitroValue.unknown(Unknown.NOT_READ);
            else if (subnet == null) vlan = NitroValue.unknown(Unknown.NOT_LISTED);
            else vlan = vlan(nsip, entries.get(subnet), bound.getOrDefault(subnet, List.of()));
            attached.add(new OwnAddress(nsip.type().value() == AddressType.SNIP ? Role.SNIP : Role.VIP,
                    nsip.address().value(), nsip.prefixLength(), nsip.td(), vlan));
        }
        NitroValue<Boolean> clusterAddress = cluster ? NitroValue.of(true)
                : typeUnknown ? NitroValue.unknown(Unknown.UNKNOWN_WORD) : NitroValue.of(false);
        return NitroRead.of(new OwnAddresses(List.copyOf(attached), clusterAddress, notEvaluable));
    }

    private static NitroValue<Integer> vlan(Nsip nsip, long entries, List<VlanBinding> bindings) {
        if (entries != 1) return NitroValue.unknown(Unknown.AMBIGUOUS);
        if (bindings.isEmpty()) return NitroValue.unknown(Unknown.NOT_LISTED);
        Set<NitroValue<Integer>> ids = bindings.stream().map(VlanBinding::vlanId).collect(Collectors.toSet());
        if (ids.size() != 1) return NitroValue.unknown(Unknown.AMBIGUOUS);
        for (VlanBinding binding : bindings) {
            if (binding.td().known() && nsip.td().known() && !binding.td().value().equals(nsip.td().value())) {
                return NitroValue.unknown(Unknown.CONFLICT);
            }
        }
        return ids.iterator().next();
    }

    private static String subnet(NitroValue<String> address, NitroValue<Integer> prefixLength) {
        return address.known() && prefixLength.known() ? address.value() + "/" + prefixLength.value() : null;
    }

    private static NitroValue<Integer> td(JsonNode row) {
        return NitroAnswer.number(row, "td", 0, 4094);
    }

    private static Route route(JsonNode row) {
        NitroValue<String> network = NitroAnswer.ipv4(row, "network");
        NitroValue<Integer> length = NitroAnswer.prefixLength(row, "netmask");
        NitroValue<String> destination = !network.known() ? NitroValue.unknown(network.reason())
                : !length.known() ? NitroValue.unknown(length.reason())
                : NitroValue.of(network.value() + "/" + length.value());
        NitroValue<Integer> vlan = NitroAnswer.number(row, "vlan", 0, 4094);
        NitroValue<String> gateway = NitroAnswer.text(row, "gateway");
        NextHopKind kind = NextHopKind.UNKNOWN;
        NitroValue<String> nextHop;
        if (gateway.known() && gateway.value().equals("null")) {
            // The reference: the gateway "can be null to specify a null interface route".
            kind = NextHopKind.DISCARD;
            nextHop = NitroValue.unknown(Unknown.NOT_LISTED);
        } else {
            nextHop = NitroAnswer.ipv4(row, "gateway");
            if (nextHop.known() && nextHop.value().equals("0.0.0.0")) {
                nextHop = NitroValue.unknown(Unknown.BAD_VALUE);
            } else if (nextHop.known()) {
                kind = NextHopKind.IP;
            } else if (nextHop.reason() == Unknown.MISSING && vlan.known() && vlan.value() > 0) {
                kind = NextHopKind.INTERFACE;
            }
        }
        return new Route(destination, td(row), kind, nextHop, vlan, NitroAnswer.number(row, "distance", 0, 255),
                NitroAnswer.word(row, "state", ROUTE_STATES));
    }
}
