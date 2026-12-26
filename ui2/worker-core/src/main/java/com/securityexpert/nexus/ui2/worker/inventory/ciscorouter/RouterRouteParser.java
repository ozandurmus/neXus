package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAddresses;

/**
 * Parser of `show route [vrf all] ipv4 unicast` (XR8, XR9) and `show ip route [vrf *]` (IO6, IO7). A line that starts
 * {@code [} or {@code is directly connected} belongs to the prefix above it. A prefix printed without a mask takes it from
 * an `is subnetted` header of its classful network, and only when that header holds one mask.
 */
public final class RouterRouteParser {
    private RouterRouteParser() {}

    /** The name the switch read uses for the default routing table. */
    public static final String DEFAULT_TABLE = "default";
    static final String NO_ROUTES = "% No matching routes found";

    public enum Source { LOCAL, CONNECTED, STATIC, BGP, EIGRP, OSPF, RIP, ISIS, OTHER }

    /** DISCARD: the null interface, whatever else the path names. */
    public enum NextHopKind { ADDRESS, CONNECTED, DISCARD }

    /** {@code nextHopVrf} is set only when the router printed it; empty is unknown. */
    public record Path(NextHopKind kind, Optional<String> nextHop, Optional<String> nextHopVrf, Optional<String> outInterface,
            Optional<Long> preference, Optional<Long> metric, boolean backup) {}

    /** {@code complete} is false when a line of this prefix was not readable. */
    public record Route(String prefix, Source source, boolean candidateDefault, List<Path> paths, boolean complete) {}

    /**
     * {@code system}: an IOS XR table whose name starts {@code **}. {@code complete} is false when nothing shows the table
     * was printed: no gateway line, no route and no "no matching routes".
     */
    public record Table(String name, boolean system, List<Route> routes, boolean complete) {}

    /**
     * {@code networkHeaders} counts the `subnetted` header lines: on the measured IOS router the route summary's total was
     * the prefixes plus these. {@code complete} is false when more than 1% of the lines were not readable, the answer ends in
     * an unreadable line or a prefix without a path, or a table is not complete.
     */
    public record Routes(List<Table> tables, long networkHeaders, boolean complete) {

        public long routeCount() {
            return tables.stream().mapToLong(table -> table.routes().size()).sum();
        }

        /**
         * One table per name of both reads (the default table may be in both): an equal table is stored once; of two different
         * ones the first wins unless only the second is complete.
         */
        public List<Table> mergeTables(Routes other) {
            Map<String, Table> byName = new LinkedHashMap<>();
            for (Table table : tables) byName.put(table.name(), table);
            for (Table table : other.tables) {
                byName.merge(table.name(), table, (kept, next) -> !kept.complete() && next.complete() ? next : kept);
            }
            return List.copyOf(byName.values());
        }
    }

    private static final Pattern TABLE = Pattern.compile("(?:VRF|Routing Table): (\\S+)");
    private static final Pattern LEGEND = Pattern.compile("[A-Za-z0-9+&%*()!>]{1,4} - [A-Za-z].*");
    private static final Pattern GATEWAY = Pattern.compile("Gateway of last resort is (?:not set|\\S+ to network \\S+)");
    private static final Pattern SUBNETTED = Pattern.compile("(?<ip>[0-9.]+)/(?<length>3[0-2]|[12]?[0-9]) is "
            + "(?<variably>variably )?subnetted, \\d+ subnets(?:, (?<masks>\\d+) masks)?");
    private static final Pattern ROUTE = Pattern.compile("(?<code>[A-Za-z][A-Za-z0-9]?(?:\\*(?:[A-Za-z0-9]{1,2})?)?[+%&]*"
            + "(?:\\s*\\([!>]\\))?(?:\\s+(?:EX|IA|E1|E2|N1|N2|L1|L2|ia|su)[*+%&]*)?)"
            + "\\s+(?<ip>[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)(?:/(?<length>3[0-2]|[12]?[0-9]))?(?:\\s+(?<rest>.+))?");
    private static final Pattern MARKER = Pattern.compile("\\s*\\(([!>])\\)$");
    private static final Pattern VIA = Pattern.compile("\\[(?<preference>\\d{1,10})/(?<metric>\\d{1,10})\\] via "
            + "(?<hop>[0-9.]+)(?: \\((?:nexthop in vrf )?(?<vrf>[^()\\s]+)\\))?(?<tail>(?:, [^,]+)*)");
    private static final Pattern CONNECTED =
            Pattern.compile("is (?:directly connected|a summary)(?<tail>(?:, [^,]+)*)");
    private static final Pattern AGE = Pattern.compile("\\d{1,2}:\\d{2}:\\d{2}|(?:\\d+[ywdhms])+|never");
    /** A name with a digit, a slash or a hyphen; a lone word such as a route flag is not an interface. */
    private static final Pattern INTERFACE = Pattern.compile("(?=.*[0-9/-])[A-Za-z][A-Za-z0-9/.:_-]{0,63}");
    private static final Map<String, Source> SOURCES = Map.of("L", Source.LOCAL, "C", Source.CONNECTED, "S", Source.STATIC,
            "U", Source.STATIC, "B", Source.BGP, "D", Source.EIGRP, "O", Source.OSPF, "R", Source.RIP, "i", Source.ISIS);

    public static RouterAnswer<Routes> parse(String text) {
        return RouterText.read(text, NO_ROUTES, lines -> {
            if (lines.size() == 1 && lines.get(0).strip().equals(NO_ROUTES)) return RouterAnswer.empty(1);
            State state = new State();
            for (String line : lines) state.take(line.strip());
            return state.answer();
        });
    }

    /** The walk over one answer. */
    private static final class State {
        private final List<Table> tables = new ArrayList<>();
        private String tableName = DEFAULT_TABLE;
        private boolean named;
        private boolean stated;
        private List<Route> routes = new ArrayList<>();
        private boolean legend;
        private String headerNetwork;
        private Integer headerLength;
        private long networkHeaders;
        private long read;
        private long unreadable;
        private boolean lastUnreadable;

        private String prefix;
        private Source source;
        private boolean candidate;
        private boolean routeComplete;
        private List<Path> paths;

        void take(String line) {
            Matcher matcher;
            lastUnreadable = false;
            if ((matcher = TABLE.matcher(line)).matches()) {
                endTable();
                tableName = matcher.group(1);
                named = true;
                read++;
            } else if (line.startsWith("Codes:")) {
                endRoute();
                legend = true;
                read++;
            } else if (legend && LEGEND.matcher(line).matches()) {
                read++;
            } else if (GATEWAY.matcher(line).matches() || line.equals(NO_ROUTES)) {
                endRoute();
                legend = false;
                stated = true;
                read++;
            } else if ((matcher = SUBNETTED.matcher(line)).matches()) {
                header(matcher);
            } else if (line.startsWith("[") || line.startsWith("is ")) {
                Optional<Path> path = prefix == null ? Optional.empty() : path(line);
                if (path.isPresent()) {
                    paths.add(path.get());
                    read++;
                } else {
                    routeComplete = false;
                    unread();
                }
            } else if ((matcher = ROUTE.matcher(line)).matches()) {
                route(matcher);
            } else {
                endRoute();
                unread();
            }
        }

        private void header(Matcher matcher) {
            endRoute();
            legend = false;
            String ip = matcher.group("ip");
            if (!NxosAddresses.ipv4(ip)) {
                headerNetwork = null;
                unread();
                return;
            }
            boolean oneMask = matcher.group("variably") == null || "1".equals(matcher.group("masks"));
            headerNetwork = classful(ip);
            headerLength = oneMask ? Integer.valueOf(matcher.group("length")) : null;
            networkHeaders++;
            read++;
        }

        private void route(Matcher matcher) {
            endRoute();
            legend = false;
            String ip = matcher.group("ip");
            String length = matcher.group("length");
            if (!NxosAddresses.ipv4(ip)) {
                unread();
                return;
            }
            if (length == null && headerLength != null && classful(ip).equals(headerNetwork)) {
                length = headerLength.toString();
            }
            if (length == null) {
                unread();
                return;
            }
            String code = matcher.group("code");
            List<Path> first = new ArrayList<>();
            String rest = matcher.group("rest");
            if (rest != null) {
                Optional<Path> path = path(rest);
                if (path.isEmpty()) {
                    unread();
                    return;
                }
                first.add(path.get());
            }
            prefix = ip + "/" + length;
            source = SOURCES.getOrDefault(code.split("[^A-Za-z0-9]", 2)[0], Source.OTHER);
            candidate = code.indexOf('*') >= 0;
            routeComplete = true;
            paths = first;
            read++;
        }

        private void unread() {
            unreadable++;
            lastUnreadable = true;
        }

        private void endRoute() {
            if (prefix == null) return;
            if (paths.isEmpty()) {
                // The prefix line was counted as read; without a path it is not.
                read--;
                unreadable++;
            } else {
                routes.add(new Route(prefix, source, candidate, List.copyOf(paths), routeComplete));
            }
            prefix = null;
        }

        private void endTable() {
            endRoute();
            boolean shown = stated || !routes.isEmpty();
            if (named || shown) {
                tables.add(new Table(tableName, tableName.startsWith("**"), List.copyOf(routes), shown));
            }
            routes = new ArrayList<>();
            stated = false;
            legend = false;
            headerNetwork = null;
            headerLength = null;
        }

        RouterAnswer<Routes> answer() {
            boolean dangling = prefix != null && paths.isEmpty();
            boolean cut = dangling || lastUnreadable;
            endTable();
            if (tables.isEmpty()) return RouterAnswer.notReadable(read + unreadable);
            boolean complete = !cut && unreadable * 100 <= read + unreadable && tables.stream().allMatch(Table::complete);
            return RouterAnswer.read(new Routes(List.copyOf(tables), networkHeaders, complete), read, unreadable);
        }
    }

    private static Optional<Path> path(String text) {
        boolean backup = false;
        Matcher marker = MARKER.matcher(text);
        if (marker.find()) {
            backup = marker.group(1).equals("!");
            text = text.substring(0, marker.start());
        }
        Matcher via = VIA.matcher(text);
        Matcher connected = CONNECTED.matcher(text);
        boolean isVia = via.matches();
        if (!isVia && !connected.matches()) return Optional.empty();
        if (isVia && !NxosAddresses.ipv4(via.group("hop"))) return Optional.empty();
        String outInterface = null;
        String tail = (isVia ? via : connected).group("tail");
        for (String part : tail.split(",")) {
            String word = part.strip();
            if (word.isEmpty() || AGE.matcher(word).matches()) continue;
            if (outInterface != null || !INTERFACE.matcher(word).matches()) return Optional.empty();
            outInterface = word;
        }
        Optional<Long> preference = isVia ? Optional.of(Long.parseLong(via.group("preference"))) : Optional.empty();
        Optional<Long> metric = isVia ? Optional.of(Long.parseLong(via.group("metric"))) : Optional.empty();
        if ("Null0".equals(outInterface)) {
            return Optional.of(new Path(NextHopKind.DISCARD, Optional.empty(), Optional.empty(), Optional.of(outInterface),
                    preference, metric, backup));
        }
        return Optional.of(new Path(isVia ? NextHopKind.ADDRESS : NextHopKind.CONNECTED,
                isVia ? Optional.of(via.group("hop")) : Optional.empty(),
                isVia ? Optional.ofNullable(via.group("vrf")) : Optional.empty(), Optional.ofNullable(outInterface),
                preference, metric, backup));
    }

    /** The class A, B or C network of a checked IPv4 address, as text. */
    private static String classful(String ip) {
        String[] octets = ip.split("\\.");
        int first = Integer.parseInt(octets[0]);
        if (first < 128) return octets[0];
        return first < 192 ? octets[0] + "." + octets[1] : octets[0] + "." + octets[1] + "." + octets[2];
    }
}
