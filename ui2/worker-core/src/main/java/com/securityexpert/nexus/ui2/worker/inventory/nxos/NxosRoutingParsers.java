package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRead.NotRead;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosValue.Unknown;

/**
 * Parsers of `show vrf`, `show ip interface vrf all` and `show ip route vrf all`, each with `| json`. Pure functions over
 * the answer text. Secondary interface addresses are not read (no measured or documented shape): they are UNKNOWN, not
 * absent. Descriptions, counters, route age and tags are not read.
 */
public final class NxosRoutingParsers {
    private NxosRoutingParsers() {}

    static final int MAX_VRFS = 4096;
    static final int MAX_INTERFACES = 16_384;
    static final int MAX_ROUTES = 200_000;
    static final int MAX_PATHS_PER_ROUTE = 64;

    public enum UpDown { UP, DOWN }

    public record Vrf(NxosValue<String> name, NxosValue<String> id, NxosValue<UpDown> state) {}

    public record Vrfs(List<Vrf> vrfs) {}

    public record Interface(NxosValue<String> name, NxosValue<String> vrf, NxosValue<String> address,
            NxosValue<Long> prefixLength, NxosValue<UpDown> adminState, NxosValue<UpDown> linkState,
            NxosValue<UpDown> protocolState) {}

    public record Interfaces(List<Interface> interfaces) {}

    public enum RouteSource { DIRECT, LOCAL, STATIC, HSRP, OSPF, BGP, EIGRP }

    public enum NextHopKind { ADDRESS, INTERFACE, NULL, NEXT_HOP_OTHER_CONTEXT }

    /**
     * One path. {@code nextHop} is set for ADDRESS and NEXT_HOP_OTHER_CONTEXT; {@code nextHopVrf} only for the latter.
     */
    public record Path(NxosValue<NextHopKind> kind, NxosValue<String> nextHop, NxosValue<String> nextHopVrf,
            NxosValue<String> outInterface, NxosValue<RouteSource> source, NxosValue<Long> preference,
            NxosValue<Long> metric, NxosValue<Boolean> best) {}

    public record Route(NxosValue<String> prefix, NxosValue<Boolean> attached, List<Path> paths) {

        /** More than one best path; UNKNOWN when a path's best flag is not read. */
        public NxosValue<Boolean> ecmp() {
            long best = 0;
            for (Path path : paths) {
                if (!path.best().known()) return NxosValue.unknown(path.best().unknown());
                if (path.best().value()) best++;
            }
            return NxosValue.of(best > 1);
        }
    }

    /** {@code routes} is UNKNOWN when the answer holds no prefix table for the VRF: that is not "no routes". */
    public record VrfRoutes(NxosValue<String> vrf, NxosValue<List<Route>> routes) {}

    public record Routes(List<VrfRoutes> vrfs) {}

    private static final Map<String, UpDown> VRF_STATES = Map.of("Up", UpDown.UP, "Down", UpDown.DOWN);
    private static final Map<String, UpDown> INTERFACE_STATES = Map.of("up", UpDown.UP, "down", UpDown.DOWN);
    private static final Map<String, Boolean> FLAGS = Map.of("TRUE", true, "true", true, "FALSE", false, "false", false);
    private static final Map<String, RouteSource> SOURCES = Map.of("direct", RouteSource.DIRECT, "local", RouteSource.LOCAL,
            "static", RouteSource.STATIC, "hsrp", RouteSource.HSRP);
    /**
     * A routing process is named {@code <protocol>-<tag>}. EIGRP's spelling ({@code eigrp-19}, with "internal" at
     * preference 90 and "external" at 170) is in Cisco's "Configure Route Redistribution on Nexus Switches" (document
     * 220615). The word alone decides, never the preference.
     */
    private static final Pattern TAGGED_SOURCE = Pattern.compile("(ospf|bgp|eigrp)-[A-Za-z0-9_.:-]{1,64}");
    private static final long MAX_U32 = 0xFFFF_FFFFL;

    public static NxosRead<Vrfs> vrfs(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        List<JsonNode> rows = NxosJsonAnswer.rows(answer.value(), "vrf");
        if (rows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
        if (rows.size() > MAX_VRFS) return NxosRead.notRead(NotRead.TOO_MANY);
        List<Vrf> vrfs = new ArrayList<>();
        for (JsonNode row : rows) {
            vrfs.add(new Vrf(NxosJsonAnswer.text(row, "vrf_name"), NxosJsonAnswer.identifier(row, "vrf_id"),
                    NxosJsonAnswer.word(row, "vrf_state", VRF_STATES)));
        }
        return NxosRead.of(new Vrfs(List.copyOf(vrfs)));
    }

    public static NxosRead<Interfaces> interfaces(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        List<JsonNode> rows = NxosJsonAnswer.rows(answer.value(), "intf");
        if (rows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
        if (rows.size() > MAX_INTERFACES) return NxosRead.notRead(NotRead.TOO_MANY);
        List<Interface> interfaces = new ArrayList<>();
        for (JsonNode row : rows) {
            interfaces.add(new Interface(NxosJsonAnswer.text(row, "intf-name"), NxosJsonAnswer.text(row, "vrf-name-out"),
                    shaped(NxosJsonAnswer.text(row, "prefix"), NxosAddresses::ipv4),
                    NxosJsonAnswer.number(row, "masklen", 32),
                    NxosJsonAnswer.word(row, "admin-state", INTERFACE_STATES),
                    NxosJsonAnswer.word(row, "link-state", INTERFACE_STATES),
                    NxosJsonAnswer.word(row, "proto-state", INTERFACE_STATES)));
        }
        return NxosRead.of(new Interfaces(List.copyOf(interfaces)));
    }

    public static NxosRead<Routes> routes(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        List<JsonNode> vrfRows = NxosJsonAnswer.rows(answer.value(), "vrf");
        if (vrfRows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
        if (vrfRows.size() > MAX_VRFS) return NxosRead.notRead(NotRead.TOO_MANY);
        List<VrfRoutes> vrfs = new ArrayList<>();
        int total = 0;
        for (JsonNode vrfRow : vrfRows) {
            NxosValue<String> vrf = NxosJsonAnswer.text(vrfRow, "vrf-name-out");
            List<JsonNode> families = NxosJsonAnswer.rows(vrfRow, "addrf");
            List<Route> routes = new ArrayList<>();
            Unknown unread = families == null || families.isEmpty() ? Unknown.MISSING : null;
            for (JsonNode family : families == null ? List.<JsonNode>of() : families) {
                NxosValue<String> addrf = NxosJsonAnswer.word(family, "addrf", Map.of("ipv4", "ipv4"));
                List<JsonNode> prefixes = NxosJsonAnswer.rows(family, "prefix");
                if (!addrf.known() || prefixes == null) {
                    unread = addrf.known() ? Unknown.MISSING : addrf.unknown();
                    continue;
                }
                total += prefixes.size();
                if (total > MAX_ROUTES) return NxosRead.notRead(NotRead.TOO_MANY);
                for (JsonNode prefix : prefixes) {
                    List<JsonNode> pathRows = NxosJsonAnswer.rows(prefix, "path");
                    // A prefix without a path table is not a route without a next hop: the class is not read.
                    if (pathRows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
                    if (pathRows.size() > MAX_PATHS_PER_ROUTE) return NxosRead.notRead(NotRead.TOO_MANY);
                    routes.add(new Route(shaped(NxosJsonAnswer.text(prefix, "ipprefix"), NxosAddresses::ipv4Prefix),
                            NxosJsonAnswer.word(prefix, "attached", FLAGS),
                            pathRows.stream().map(row -> path(row, vrf)).toList()));
                }
            }
            vrfs.add(new VrfRoutes(vrf, unread == null ? NxosValue.of(List.copyOf(routes)) : NxosValue.unknown(unread)));
        }
        return NxosRead.of(new Routes(List.copyOf(vrfs)));
    }

    private static Path path(JsonNode row, NxosValue<String> vrf) {
        NxosValue<String> outInterface = NxosJsonAnswer.text(row, "ifname");
        NxosValue<String> raw = NxosJsonAnswer.text(row, "ipnexthop");
        NxosValue<NextHopKind> kind;
        NxosValue<String> nextHop = NxosValue.unknown(Unknown.MISSING);
        NxosValue<String> nextHopVrf = NxosValue.unknown(Unknown.MISSING);
        if (raw.known()) {
            // "address%vrf" is read as a next hop resolved in another VRF. This form and "Null0" are not yet verified
            // against a real JSON answer.
            int percent = raw.value().indexOf('%');
            String address = percent < 0 ? raw.value() : raw.value().substring(0, percent);
            String context = percent < 0 ? null : raw.value().substring(percent + 1);
            if (!NxosAddresses.ipv4(address) || (context != null && context.isEmpty())) {
                nextHop = NxosValue.unknown(Unknown.BAD_VALUE);
                kind = NxosValue.unknown(Unknown.BAD_VALUE);
            } else {
                nextHop = NxosValue.of(address);
                if (context == null || context.equals(vrf.value())) {
                    kind = NxosValue.of(NextHopKind.ADDRESS);
                } else {
                    nextHopVrf = NxosValue.of(context);
                    kind = NxosValue.of(NextHopKind.NEXT_HOP_OTHER_CONTEXT);
                }
            }
        } else if (raw.unknown() != Unknown.MISSING || !outInterface.known()) {
            nextHop = raw;
            kind = NxosValue.unknown(raw.unknown());
        } else {
            kind = NxosValue.of(NextHopKind.INTERFACE);
        }
        // The null interface discards, whatever else the path names.
        if (outInterface.known() && outInterface.value().equals("Null0")) {
            kind = NxosValue.of(NextHopKind.NULL);
            nextHop = NxosValue.unknown(Unknown.MISSING);
            nextHopVrf = NxosValue.unknown(Unknown.MISSING);
        }
        return new Path(kind, nextHop, nextHopVrf, outInterface, source(row), NxosJsonAnswer.number(row, "pref", MAX_U32),
                NxosJsonAnswer.number(row, "metric", MAX_U32), NxosJsonAnswer.word(row, "ubest", FLAGS));
    }

    private static NxosValue<RouteSource> source(JsonNode row) {
        NxosValue<String> name = NxosJsonAnswer.text(row, "clientname");
        if (!name.known()) return NxosValue.unknown(name.unknown());
        RouteSource exact = SOURCES.get(name.value());
        if (exact != null) return NxosValue.of(exact);
        var tagged = TAGGED_SOURCE.matcher(name.value());
        if (!tagged.matches()) return NxosValue.unknown(Unknown.UNKNOWN_WORD);
        return NxosValue.of(RouteSource.valueOf(tagged.group(1).toUpperCase(Locale.ROOT)));
    }

    private static NxosValue<String> shaped(NxosValue<String> value, Predicate<String> shape) {
        return !value.known() || shape.test(value.value()) ? value : NxosValue.unknown(Unknown.BAD_VALUE);
    }
}
