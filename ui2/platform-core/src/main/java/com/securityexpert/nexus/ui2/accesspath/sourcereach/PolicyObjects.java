package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PortExpression;

/**
 * The address and service cells of one stored snapshot as sets, read the way the policy lookup's resolver reads them. Every
 * side has a lower bound (what it certainly holds) and an upper bound (what it could hold): an object that cannot be read
 * widens the upper bound only, so negation stays exact and nothing is guessed.
 */
final class PolicyObjects {

    static final String UNRESOLVED_OBJECT = "unresolved object";
    static final String DYNAMIC_OBJECT = "dynamic or unsupported object type";
    static final String USER = "user or category constraint";
    static final String APPLICATION = "application constraint";
    static final String APP_DEFAULT_PORTS_NOT_STORED = "APP_DEFAULT_PORTS_NOT_STORED";
    static final String SERVICE_UNREADABLE = "unsupported service constraint";

    private static final Intervals EMPTY = Intervals.none(Intervals.ADDRESS_MAX);
    private static final Intervals FULL = Intervals.all(Intervals.ADDRESS_MAX);
    private static final Set<String> ADDRESS_TYPES = Set.of("address", "host", "network", "address-range");
    private static final Set<String> ADDRESS_GROUPS = Set.of("group", "address-group");
    private static final Set<String> SERVICE_TYPES = Set.of("service", "service-tcp", "service-udp");
    private static final int MAX_DEPTH = 32;

    /** {@code membersRead}: the oldest day of a member-read cluster bound the set rests on; {@code null}: none. */
    record Addresses(Intervals lower, Intervals upper, Set<String> problems, LocalDate membersRead) {
        Addresses(Intervals lower, Intervals upper, Set<String> problems) {
            this(lower, upper, problems, null);
        }

        static Addresses exact(Intervals set) {
            return new Addresses(set, set, Set.of());
        }

        static Addresses unread(String problem) {
            return new Addresses(EMPTY, FULL, Set.of(problem));
        }

        Addresses negated() {
            return new Addresses(upper.complement(), lower.complement(), problems, membersRead);
        }
    }

    /** {@code enumerable}: {@code upper} names the ports the side is about; false when they cannot be told. */
    record Services(PortSet lower, PortSet upper, boolean enumerable, Set<String> problems) {
        static Services exact(PortSet set) {
            return new Services(set, set, true, Set.of());
        }

        static Services unread(String problem) {
            return new Services(PortSet.NONE, PortSet.ALL, false, Set.of(problem));
        }
    }

    /** One destination of a rule as the row names it. */
    record Leaf(String name, Addresses addresses) {
    }

    private final PolicySnapshot snapshot;
    private final Map<String, SourceReachInput.MemberBound> memberBounds;
    /** The same objects without the member-read bounds; {@code this} where there is none. */
    private final PolicyObjects unbounded;
    private final Map<String, Addresses> addresses = new HashMap<>();
    private final Map<String, Services> services = new HashMap<>();

    PolicyObjects(PolicySnapshot snapshot) {
        this(snapshot, Map.of());
    }

    PolicyObjects(PolicySnapshot snapshot, Map<String, SourceReachInput.MemberBound> memberBounds) {
        this.snapshot = snapshot;
        this.memberBounds = memberBounds;
        this.unbounded = memberBounds.isEmpty() ? this : new PolicyObjects(snapshot);
    }

    PolicyObjects unbounded() {
        return unbounded;
    }

    private PolicyObject object(String id) {
        return snapshot.objects().get(id);
    }

    // ------------------------------------------------------------------ addresses

    Addresses addresses(Cell cell) {
        if (cell.refs().isEmpty()) return Addresses.unread("missing selector");
        // A negated cell would turn a member-read upper bound into a certain match, which it never is.
        if (cell.negated() && unbounded != this) return unbounded.addresses(cell);
        Addresses out = union(cell.refs(), new HashSet<>());
        return cell.negated() ? out.negated() : out;
    }

    private Addresses union(List<String> ids, Set<String> path) {
        List<Intervals> lower = new ArrayList<>();
        List<Intervals> upper = new ArrayList<>();
        Set<String> problems = new LinkedHashSet<>();
        LocalDate membersRead = null;
        for (String id : ids) {
            Addresses a = address(id, path);
            lower.add(a.lower());
            upper.add(a.upper());
            problems.addAll(a.problems());
            membersRead = older(membersRead, a.membersRead());
        }
        return new Addresses(Intervals.union(Intervals.ADDRESS_MAX, lower), Intervals.union(Intervals.ADDRESS_MAX, upper),
                problems, membersRead);
    }

    static LocalDate older(LocalDate a, LocalDate b) {
        return a == null || b != null && b.isBefore(a) ? b : a;
    }

    private Addresses address(String id, Set<String> path) {
        Addresses known = addresses.get(id);
        if (known != null) return known;
        if (!path.add(id) || path.size() > MAX_DEPTH) return Addresses.unread("group cycle or depth limit");
        Addresses out = read(id, path);
        path.remove(id);
        // A result that met a cycle depends on where the walk came from.
        if (!out.problems().contains("group cycle or depth limit")) addresses.put(id, out);
        return out;
    }

    private Addresses read(String id, Set<String> path) {
        PolicyObject o = object(id);
        if (o == null) return Addresses.unread(UNRESOLVED_OBJECT);
        switch (o.type()) {
            case "access-role" -> {
                return accessRole(o, path);
            }
            case "dynamic-user-group" -> {
                return Addresses.unread(USER);
            }
            case "gateway" -> {
                return gateway(id, o);
            }
            default -> {
            }
        }
        if (!o.status().equals("RESOLVED")) {
            return Addresses.unread(o.status().equals("DYNAMIC") ? DYNAMIC_OBJECT : UNRESOLVED_OBJECT);
        }
        if (o.type().equals("any")) return Addresses.exact(FULL);
        if (ADDRESS_GROUPS.contains(o.type())) {
            return o.members().isEmpty() || !o.values().isEmpty() ? Addresses.unread("empty or dynamic group")
                    : union(o.members(), path);
        }
        if (!ADDRESS_TYPES.contains(o.type()) || !o.members().isEmpty()) return Addresses.unread(DYNAMIC_OBJECT);
        return leafValues(o);
    }

    /** The role's networks bound what it matches; who the user is is never known from the rules. */
    private Addresses accessRole(PolicyObject o, Set<String> path) {
        if (!o.status().equals("DYNAMIC") || !o.members().isEmpty() || o.values().isEmpty()) return Addresses.unread(USER);
        List<Intervals> upper = new ArrayList<>();
        LocalDate membersRead = null;
        for (String value : o.values()) {
            if (!value.startsWith("networks: ")) return Addresses.unread(USER);
            String network = value.substring("networks: ".length());
            Addresses a = network.equals("any") ? Addresses.exact(FULL) : address(network, path);
            upper.add(a.upper());
            membersRead = older(membersRead, a.membersRead());
        }
        return new Addresses(EMPTY, Intervals.union(Intervals.ADDRESS_MAX, upper), Set.of(USER), membersRead);
    }

    /**
     * A gateway object's listed addresses bound what it matches (PO decision D-1); they never prove a match. An object whose
     * list is not complete is bounded by the addresses read from its members, where the caller has them.
     */
    private Addresses gateway(String id, PolicyObject o) {
        if (!o.status().equals("RESOLVED") || !o.members().isEmpty() || o.values().stream()
                .anyMatch(v -> v.startsWith("gateway-addresses: ") && !v.equals("gateway-addresses: complete"))) {
            return Addresses.unread(DYNAMIC_OBJECT);
        }
        boolean complete = o.values().contains("gateway-addresses: complete");
        SourceReachInput.MemberBound members = complete ? null : memberBounds.get(id);
        if (!complete && members == null) return Addresses.unread(DYNAMIC_OBJECT);
        List<String> listed = new ArrayList<>();
        for (String value : o.values()) {
            if (value.startsWith("gateway-ipv4: ") || value.startsWith("ipv4-address: ")) {
                listed.add(value.substring(value.indexOf(": ") + 2));
            }
        }
        if (members != null) listed.addAll(members.addresses());
        List<Intervals> upper = new ArrayList<>();
        for (String value : listed) {
            var address = Intervals.address(value);
            if (address.isEmpty()) return Addresses.unread(DYNAMIC_OBJECT);
            upper.add(Intervals.of(Intervals.ADDRESS_MAX, address.get(), address.get()));
        }
        if (upper.isEmpty()) return Addresses.unread(DYNAMIC_OBJECT);
        return new Addresses(EMPTY, Intervals.union(Intervals.ADDRESS_MAX, upper), Set.of(DYNAMIC_OBJECT),
                members == null ? null : members.readOn());
    }

    private static Addresses leafValues(PolicyObject o) {
        Map<String, String> fields = fields(o);
        if (fields == null) return Addresses.unread("ambiguous object values");
        Set<String> known = Set.of("ipv4-address", "ip-netmask", "ip-range", "literal", "subnet4", "mask-length4",
                "ip-address-first", "ip-address-last", "ipv4-address-first", "ipv4-address-last");
        if (!known.containsAll(fields.keySet())) return Addresses.unread("unsupported address representation");
        List<Intervals> out = new ArrayList<>();
        boolean readable = true;
        for (String key : List.of("ipv4-address", "ip-netmask", "ip-range", "literal")) {
            if (fields.containsKey(key)) readable &= add(out, fields.get(key));
        }
        if (fields.containsKey("subnet4") || fields.containsKey("mask-length4")) {
            readable &= add(out, fields.get("subnet4") + "/" + fields.get("mask-length4"));
        }
        for (String prefix : List.of("ip-address-", "ipv4-address-")) {
            if (fields.containsKey(prefix + "first") || fields.containsKey(prefix + "last")) {
                readable &= add(out, fields.get(prefix + "first") + "-" + fields.get(prefix + "last"));
            }
        }
        if (!readable || out.isEmpty()) return Addresses.unread("unsupported address representation");
        return Addresses.exact(Intervals.union(Intervals.ADDRESS_MAX, out));
    }

    /** {@code a.b.c.d}, {@code a.b.c.d/len} or {@code a.b.c.d-e.f.g.h}; false for anything else. */
    private static boolean add(List<Intervals> out, String value) {
        int dash = value.indexOf('-');
        if (dash < 0) {
            var network = Intervals.network(value);
            network.ifPresent(out::add);
            return network.isPresent();
        }
        var first = Intervals.address(value.substring(0, dash));
        var last = Intervals.address(value.substring(dash + 1));
        if (first.isEmpty() || last.isEmpty() || first.get() > last.get()) return false;
        out.add(Intervals.of(Intervals.ADDRESS_MAX, first.get(), last.get()));
        return true;
    }

    /** The {@code key: value} texts of an object; {@code null} when one key is given twice. */
    private static Map<String, String> fields(PolicyObject o) {
        Map<String, String> fields = new HashMap<>();
        for (String value : o.values()) {
            int split = value.indexOf(": ");
            if (fields.put(split < 0 ? "literal" : value.substring(0, split),
                    split < 0 ? value : value.substring(split + 2)) != null) {
                return null;
            }
        }
        return fields;
    }

    // ------------------------------------------------------------------ destinations of a row

    /** The destinations of a cell, one per named leaf object; a negated cell is one destination. */
    List<Leaf> leaves(Cell cell) {
        if (cell.negated() || cell.refs().isEmpty()) {
            String names = String.join(", ", cell.refs().stream().map(this::name).toList());
            return List.of(new Leaf(cell.refs().isEmpty() ? "" : "not " + names, addresses(cell)));
        }
        Map<String, Leaf> out = new java.util.LinkedHashMap<>();
        for (String id : cell.refs()) leaves(id, new HashSet<>(), out);
        return List.copyOf(out.values());
    }

    private void leaves(String id, Set<String> path, Map<String, Leaf> out) {
        PolicyObject o = object(id);
        if (o != null && ADDRESS_GROUPS.contains(o.type()) && o.status().equals("RESOLVED") && !o.members().isEmpty()
                && o.values().isEmpty() && path.size() < MAX_DEPTH) {
            if (!path.add(id)) return;
            for (String member : o.members()) leaves(member, path, out);
            path.remove(id);
            return;
        }
        out.computeIfAbsent(id, k -> new Leaf(name(k), address(k, new HashSet<>())));
    }

    private String name(String id) {
        PolicyObject o = object(id);
        return o == null ? "unresolved object" : o.name();
    }

    // ------------------------------------------------------------------ services

    /** The service cell; {@code applications} is read only for Palo Alto {@code application-default}. */
    Services services(Cell cell, Cell applications) {
        if (cell.refs().isEmpty()) return Services.unread("missing selector");
        Services out;
        if (applicationDefault(cell)) {
            out = defaultPorts(applications);
        } else {
            out = serviceUnion(cell.refs(), new HashSet<>());
        }
        if (!cell.negated()) return out;
        if (!out.enumerable()) return out;
        return new Services(out.upper().complement(), out.lower().complement(), true, out.problems());
    }

    private Services serviceUnion(List<String> ids, Set<String> path) {
        PortSet lower = PortSet.NONE;
        PortSet upper = PortSet.NONE;
        boolean enumerable = true;
        Set<String> problems = new LinkedHashSet<>();
        for (String id : ids) {
            Services s = service(id, path);
            lower = lower.union(s.lower());
            upper = upper.union(s.upper());
            enumerable &= s.enumerable();
            problems.addAll(s.problems());
        }
        return new Services(lower, upper, enumerable, problems);
    }

    private Services service(String id, Set<String> path) {
        Services known = services.get(id);
        if (known != null) return known;
        if (!path.add(id) || path.size() > MAX_DEPTH) return Services.unread("group cycle or depth limit");
        Services out = readService(object(id), path);
        path.remove(id);
        if (!out.problems().contains("group cycle or depth limit")) services.put(id, out);
        return out;
    }

    private Services readService(PolicyObject o, Set<String> path) {
        if (o == null) return Services.unread(UNRESOLVED_OBJECT);
        if (Set.of("application", "application-group").contains(o.type())) return Services.unread(APPLICATION);
        if (!o.status().equals("RESOLVED")) return Services.unread(UNRESOLVED_OBJECT);
        if (o.type().equals("any")) return Services.exact(PortSet.ALL);
        if (o.type().equals("service-group")) {
            return o.members().isEmpty() || !o.values().isEmpty() ? Services.unread("empty or dynamic group")
                    : serviceUnion(o.members(), path);
        }
        if (!SERVICE_TYPES.contains(o.type()) || !o.members().isEmpty()) return Services.unread(DYNAMIC_OBJECT);
        return servicePorts(o);
    }

    private Services servicePorts(PolicyObject o) {
        Map<String, String> fields = fields(o);
        if (fields == null) return Services.unread("ambiguous object values");
        String protocol = fields.get("protocol");
        // ICMP types and other IP protocol numbers are not compared: such a service never proves a match.
        if ("icmp".equals(protocol) || "icmp6".equals(protocol)) {
            return new Services(PortSet.NONE, PortSet.ICMP, true, Set.of(SERVICE_UNREADABLE));
        }
        if ("sctp".equals(protocol)) {
            return new Services(PortSet.NONE, PortSet.OTHER_PROTOCOL, true, Set.of(SERVICE_UNREADABLE));
        }
        PortSet ports = PortSet.NONE;
        boolean sourceLimited = false;
        for (var field : fields.entrySet()) {
            String key = field.getKey();
            if (key.equals("protocol")) continue;
            if (key.equals("protocol/tcp/source-port") || key.equals("protocol/udp/source-port")) {
                sourceLimited = true;
                continue;
            }
            String proto = key.equals("port") ? protocol : key.equals("protocol/tcp/port") ? "tcp"
                    : key.equals("protocol/udp/port") ? "udp" : null;
            if (!"tcp".equals(proto) && !"udp".equals(proto)) return Services.unread(SERVICE_UNREADABLE);
            PortSet read = portList(proto, field.getValue(),
                    PortExpression.readsComparisons(snapshot.metadata().vendor(), proto));
            if (read == null) return Services.unread("unsupported port expression");
            ports = ports.union(read);
        }
        if (ports.opensNothing()) return Services.unread("missing service values");
        // A source-port limit only narrows: the ports are named, the match is never certain.
        return sourceLimited ? new Services(PortSet.NONE, ports, true, Set.of(SERVICE_UNREADABLE)) : Services.exact(ports);
    }

    /** A comma list of {@link PortExpression} parts; {@code null} when a part is not read or names no port range. */
    private static PortSet portList(String protocol, String text, boolean comparisons) {
        PortSet out = PortSet.NONE;
        for (String part : text.split(",", -1)) {
            PortExpression.Range range;
            try {
                range = PortExpression.read(part, comparisons);
            } catch (NumberFormatException invalid) {
                return null;
            }
            if (range == null) return null;
            out = out.union(protocol.equals("tcp") ? PortSet.tcp(range.first(), range.last()) : PortSet.udp(range.first(), range.last()));
        }
        return out;
    }

    /** The service cell is exactly the mapper's built-in Palo Alto {@code application-default}. */
    private boolean applicationDefault(Cell cell) {
        if (!"PAN".equals(snapshot.metadata().vendor()) || cell.refs().size() != 1) return false;
        String id = cell.refs().get(0);
        PolicyObject o = object(id);
        return id.equals(PolicySnapshot.ref(snapshot.metadata().id(), "service", "application-default")) && o != null
                && o.type().equals("service") && o.values().isEmpty() && o.members().isEmpty();
    }

    /** The stored default ports of the named applications; App-ID itself is judged by the application criterion. */
    private Services defaultPorts(Cell applications) {
        if (applications.negated() || applications.refs().isEmpty()) return Services.unread(APP_DEFAULT_PORTS_NOT_STORED);
        PortSet ports = PortSet.NONE;
        for (String id : applications.refs()) {
            PortSet read = applicationPorts(id, 0);
            if (read == null) return Services.unread(APP_DEFAULT_PORTS_NOT_STORED);
            ports = ports.union(read);
        }
        return Services.exact(ports);
    }

    private PortSet applicationPorts(String id, int depth) {
        PolicyObject o = object(id);
        if (o == null || depth > MAX_DEPTH || !o.status().equals("RESOLVED")) return null;
        PortSet out = PortSet.NONE;
        if (o.type().equals("application-group")) {
            for (String member : o.members()) {
                PortSet read = applicationPorts(member, depth + 1);
                if (read == null) return null;
                out = out.union(read);
            }
            return o.members().isEmpty() ? null : out;
        }
        if (!o.type().equals("application") || !o.members().isEmpty()) return null;
        return defaultPortSet(o.values());
    }

    /** The {@code default/port} values of one application as a port set; {@code null} when none is readable. */
    static PortSet defaultPortSet(List<String> values) {
        PortSet out = PortSet.NONE;
        for (String value : values) {
            if (!value.startsWith("default/port: ")) continue;
            String spec = value.substring("default/port: ".length()).strip();
            int slash = spec.indexOf('/');
            String protocol = slash < 0 ? "" : spec.substring(0, slash);
            PortSet read = protocol.equals("tcp") || protocol.equals("udp") ? portList(protocol, spec.substring(slash + 1), false) : null;
            if (read == null) return null;
            out = out.union(read);
        }
        return out.opensNothing() ? null : out;
    }
}
