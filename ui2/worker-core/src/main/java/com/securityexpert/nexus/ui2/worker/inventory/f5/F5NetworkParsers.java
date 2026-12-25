package com.securityexpert.nexus.ui2.worker.inventory.f5;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Answer.Entry;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAddresses;

/**
 * S4 self addresses, S5 configured routes and S6 the device's route table. Pure functions over one answer and the
 * {@link F5Scope}. A {@code %} route domain suffix is not measured: a value that carries one is UNKNOWN, and so is what
 * depends on it.
 */
public final class F5NetworkParsers {
    private F5NetworkParsers() {}

    public record SelfAddress(NitroValue<String> address, NitroValue<Integer> prefixLength, NitroValue<Integer> routeDomain,
            NitroValue<Boolean> floating, NitroValue<NitroName> vlan, NitroValue<NitroName> trafficGroup) {}

    /** The contract's closed set; only a gateway route is measured, so only IP and UNKNOWN are produced. */
    public enum NextHopKind { IP, DISCARD, INTERFACE, POOL, UNKNOWN }

    /** S5 is configured routes, S6 the device's own static and dynamic table. Both are kept and never merged. */
    public enum Grade { CONFIGURED, DEVICE_TABLE }

    /** {@code destination} is {@code network/length}, as written; {@code default} is {@code 0.0.0.0/0}. */
    public record Route(NitroValue<String> destination, NitroValue<Integer> routeDomain, NextHopKind nextHopKind,
            NitroValue<String> nextHop, Grade grade) {}

    private static final Map<String, Boolean> FLOATING = Map.of("enabled", true, "disabled", false);
    private static final Pattern LENGTH = Pattern.compile("[0-9]{1,3}");

    public static F5Read<List<SelfAddress>> selfAddresses(String answer, F5Scope scope) {
        return list(F5Answer.objects(answer, "net", "self"), object -> self(object, scope));
    }

    public static F5Read<List<Route>> configuredRoutes(String answer, F5Scope scope) {
        return list(F5Answer.objects(answer, "net", "route"), object -> route(object, scope, Grade.CONFIGURED));
    }

    public static F5Read<List<Route>> deviceRoutes(String answer, F5Scope scope) {
        return list(F5Answer.objects(answer), object -> route(object, scope, Grade.DEVICE_TABLE));
    }

    private static <T> F5Read<List<T>> list(F5Read<List<Entry>> read, Function<Entry, T> map) {
        return read.read() ? F5Read.of(read.value().stream().map(map).toList()) : F5Read.notRead(read.state());
    }

    private static SelfAddress self(Entry object, F5Scope scope) {
        NitroValue<String> written = F5Answer.text(object, "address");
        NitroValue<String> address;
        NitroValue<Integer> length;
        NitroValue<Integer> domain = scope.routeDomain();
        if (!written.known()) {
            address = NitroValue.unknown(written.reason());
            length = NitroValue.unknown(written.reason());
        } else if (suffixed(written)) {
            address = NitroValue.unknown(Unknown.BAD_VALUE);
            length = NitroValue.unknown(Unknown.BAD_VALUE);
            domain = NitroValue.unknown(Unknown.BAD_VALUE);
        } else {
            int slash = written.value().indexOf('/');
            String host = slash < 0 ? written.value() : written.value().substring(0, slash);
            boolean known = NxosAddresses.ipv4(host) || NxosAddresses.ipv6(host);
            address = known ? NitroValue.of(host) : NitroValue.unknown(Unknown.BAD_VALUE);
            length = slash < 0 ? NitroValue.unknown(Unknown.MISSING)
                    : length(host, written.value().substring(slash + 1));
        }
        return new SelfAddress(address, length, domain, F5Answer.word(object, "floating", FLOATING),
                F5Answer.reference(object, "vlan"), F5Answer.reference(object, "traffic-group"));
    }

    private static Route route(Entry object, F5Scope scope, Grade grade) {
        NitroValue<String> network = F5Answer.text(object, "network");
        NitroValue<String> gateway = F5Answer.text(object, "gw");
        if (suffixed(network) || suffixed(gateway)) {
            NitroValue<String> unproven = NitroValue.unknown(Unknown.BAD_VALUE);
            return new Route(unproven, NitroValue.unknown(Unknown.BAD_VALUE), NextHopKind.UNKNOWN, unproven, grade);
        }
        NitroValue<String> nextHop = gateway.known() && !hop(gateway.value())
                ? NitroValue.unknown(Unknown.BAD_VALUE) : gateway;
        return new Route(destination(network, nextHop), scope.routeDomain(),
                nextHop.known() ? NextHopKind.IP : NextHopKind.UNKNOWN, nextHop, grade);
    }

    private static NitroValue<String> destination(NitroValue<String> network, NitroValue<String> nextHop) {
        if (!network.known()) return network;
        String written = network.value();
        if (written.equals("default")) {
            return nextHop.known() && nextHop.value().indexOf(':') >= 0
                    ? NitroValue.unknown(Unknown.CONFLICT) : NitroValue.of("0.0.0.0/0");
        }
        return prefix(written) ? network : NitroValue.unknown(Unknown.BAD_VALUE);
    }

    /** {@code address/length} of either family, as written. */
    static boolean prefix(String written) {
        int slash = written.indexOf('/');
        if (slash <= 0) return false;
        String host = written.substring(0, slash);
        return (NxosAddresses.ipv4(host) || NxosAddresses.ipv6(host)) && length(host, written.substring(slash + 1)).known();
    }

    /** An address a packet can be sent to; the unspecified address is not one. */
    private static boolean hop(String value) {
        if (NxosAddresses.ipv4(value)) return !value.equals("0.0.0.0");
        return NxosAddresses.ipv6(value) && !value.equals("::");
    }

    static boolean suffixed(NitroValue<String> value) {
        return value.known() && value.value().indexOf('%') >= 0;
    }

    private static NitroValue<Integer> length(String host, String written) {
        if (!LENGTH.matcher(written).matches()) return NitroValue.unknown(Unknown.BAD_VALUE);
        int length = Integer.parseInt(written);
        return length <= (host.indexOf(':') >= 0 ? 128 : 32) ? NitroValue.of(length) : NitroValue.unknown(Unknown.BAD_VALUE);
    }
}
