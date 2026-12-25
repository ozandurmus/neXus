package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.accesspath.RuleDetails;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.NetworkObject;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Ref;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.ServiceObject;

/**
 * The network and service objects of one policy holder, and what a rule side made of them holds.
 *
 * <p>A reference is resolved by id, then uid, then exact name; one name with different content is ambiguous. Every side has a
 * lower bound (what it certainly holds) and an upper bound (what it could hold): an object that cannot be read widens the
 * upper bound only, so negation and a group with exclusion stay exact and nothing is guessed.</p>
 */
final class ObjectBook {

    private static final Set<String> ROLE_CLASSES = Set.of("identity_role", "access_role", "user", "user_group", "user-group");
    private static final Set<String> ROLE_TYPES = Set.of("user", "user-group", "user_group", "identity_awareness");
    private static final Set<String> ICMP_CLASSES = Set.of("icmp_service", "icmpv6_service", "icmp_v6_service");
    private static final Pattern RANGE_FULL = Pattern.compile("Range_([0-9.]{7,15})_([0-9.]{7,15})");
    /** An access list entry for users, as Cisco writes it where an address stands. */
    private static final Pattern CISCO_USER = Pattern.compile("(?:user-group|user) \"[^\"]+\" any(?=\\s|$)");
    private static final Pattern RANGE_SHORT = Pattern.compile("R_([0-9.]{7,15})-([0-9]{1,3})");
    static final String APPLICATION_DEFAULT = "application-default";

    record Address(Intervals lower, Intervals upper, boolean user, Set<String> problems) {
        boolean any() {
            return lower.isFull();
        }

        Address negated() {
            return new Address(upper.complement(), lower.complement(), user, problems);
        }
    }

    record Service(PortSet lower, PortSet upper, boolean applicationDefault, Set<String> problems) {
        Service negated() {
            return new Service(upper.complement(), lower.complement(), applicationDefault, problems);
        }
    }

    private static final Intervals EMPTY = Intervals.none(Intervals.ADDRESS_MAX);
    private static final Intervals FULL = Intervals.all(Intervals.ADDRESS_MAX);

    private final Index<NetworkObject> networks;
    private final Index<ServiceObject> services;
    /** What an "Internet" object certainly holds: every internet address. */
    private final Intervals external;
    private final boolean cisco;
    private final Map<NetworkObject, Address> addresses = new IdentityHashMap<>();
    private final Map<ServiceObject, Service> ports = new IdentityHashMap<>();

    ObjectBook(List<NetworkObject> networkObjects, List<ServiceObject> serviceObjects, Intervals external, boolean cisco) {
        this.networks = new Index<>(networkObjects, NetworkObject::id, NetworkObject::uid, NetworkObject::name,
                NetworkObject::displayName, o -> Objects.hash(low(o.type()), low(o.className()), o.ip(), o.netmask(), o.firstIp(),
                        o.lastIp(), names(o.members()), names(o.exclusions())));
        this.services = new Index<>(serviceObjects, ServiceObject::id, ServiceObject::uid, ServiceObject::name,
                ServiceObject::displayName, o -> Objects.hash(low(o.type()), low(o.className()), o.protocol(), o.min(), o.max(),
                        o.negated(), names(o.members())));
        this.external = external;
        this.cisco = cisco;
    }

    /** Cisco only, and only the two forms at the start of the name. */
    private boolean ciscoUser(String name) {
        return cisco && name != null && CISCO_USER.matcher(name).lookingAt();
    }

    private static Address users() {
        return new Address(EMPTY, FULL, true, Set.of("USER_OBJECT"));
    }

    private static List<String> names(List<Ref> refs) {
        return refs.stream().map(Ref::name).sorted(java.util.Comparator.nullsFirst(java.util.Comparator.naturalOrder())).toList();
    }

    private static String low(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    /** The vendors' own word for every address or service; a user's object of another name is looked up. */
    static boolean isAnything(String name) {
        return name != null && ("any".equalsIgnoreCase(name) || "any (ipv4)".equalsIgnoreCase(name));
    }

    // ------------------------------------------------------------------ lookup

    private record Found<T>(T object, String problem) {
    }

    private static final class Index<T> {
        private final Map<String, T> byId = new HashMap<>();
        private final Map<String, List<T>> byUid = new HashMap<>();
        private final Map<String, List<T>> byName = new HashMap<>();
        private final Function<T, Integer> content;

        Index(List<T> objects, Function<T, String> id, Function<T, String> uid, Function<T, String> name,
                Function<T, String> displayName, Function<T, Integer> content) {
            this.content = content;
            for (T object : objects) {
                if (id.apply(object) != null) byId.putIfAbsent(id.apply(object), object);
                String u = uid(uid.apply(object));
                if (!u.isEmpty()) byUid.computeIfAbsent(u, k -> new ArrayList<>()).add(object);
                Set<String> written = new LinkedHashSet<>();
                if (name.apply(object) != null) written.add(name.apply(object));
                if (displayName.apply(object) != null) written.add(displayName.apply(object));
                for (String n : written) byName.computeIfAbsent(n, k -> new ArrayList<>()).add(object);
            }
        }

        /** By id, then uid only: for application objects, whose names are not service names. */
        T byReference(Ref ref) {
            if (ref.id() != null && byId.containsKey(ref.id())) return byId.get(ref.id());
            List<T> same = byUid.get(uid(ref.uid()));
            return same == null || distinct(same) > 1 ? null : same.get(0);
        }

        private long distinct(List<T> found) {
            return found.stream().map(content).distinct().count();
        }

        Found<T> find(Ref ref) {
            if (ref.id() != null && byId.containsKey(ref.id())) return new Found<>(byId.get(ref.id()), null);
            List<T> found = uid(ref.uid()).isEmpty() ? null : byUid.get(uid(ref.uid()));
            if (found == null) found = ref.name() == null ? null : byName.get(ref.name());
            if (found == null) return new Found<>(null, "OBJECT_NOT_FOUND");
            if (distinct(found) > 1) return new Found<>(null, "OBJECT_AMBIGUOUS");
            return new Found<>(found.get(0), null);
        }

        private static String uid(String uid) {
            if (uid == null) return "";
            String out = uid.strip();
            if (out.startsWith("{")) out = out.substring(1);
            if (out.endsWith("}")) out = out.substring(0, out.length() - 1);
            return out.toLowerCase(Locale.ROOT);
        }
    }

    // ------------------------------------------------------------------ addresses

    /** A rule side; {@code null} or an empty list is a side the source did not give. */
    Address address(List<Ref> refs, boolean negated) {
        if (refs == null || refs.isEmpty()) return new Address(EMPTY, FULL, false, Set.of("SIDE_NOT_GIVEN"));
        Set<NetworkObject> open = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        Address out = union(refs, open, new boolean[1]);
        return negated ? out.negated() : out;
    }

    private Address union(List<Ref> refs, Set<NetworkObject> open, boolean[] cyclic) {
        List<Intervals> lower = new ArrayList<>();
        List<Intervals> upper = new ArrayList<>();
        boolean user = false;
        Set<String> problems = new LinkedHashSet<>();
        for (Ref ref : refs) {
            Address a = address(ref, open, cyclic);
            lower.add(a.lower());
            upper.add(a.upper());
            user |= a.user();
            problems.addAll(a.problems());
        }
        return new Address(Intervals.union(Intervals.ADDRESS_MAX, lower), Intervals.union(Intervals.ADDRESS_MAX, upper), user,
                problems);
    }

    private static Address exact(Intervals set) {
        return new Address(set, set, false, Set.of());
    }

    private static Address unread(String problem) {
        return new Address(EMPTY, FULL, false, Set.of(problem));
    }

    private Address address(Ref ref, Set<NetworkObject> open, boolean[] cyclic) {
        if (isAnything(ref.name())) return exact(FULL);
        // Every IPv6 address is no IPv4 address.
        if ("any6".equalsIgnoreCase(ref.name()) || "any (ipv6)".equalsIgnoreCase(ref.name())) return exact(EMPTY);
        if (ciscoUser(ref.name())) return users();
        Found<NetworkObject> found = networks.find(ref);
        if (found.object() == null) {
            return range(ref.name()).map(ObjectBook::exact).orElseGet(() -> unread(found.problem()));
        }
        NetworkObject object = found.object();
        Address known = addresses.get(object);
        if (known != null) return known;
        // A group inside itself adds nothing the outer walk does not already hold.
        if (!open.add(object)) {
            cyclic[0] = true;
            return exact(EMPTY);
        }
        boolean[] below = new boolean[1];
        Address out = evaluate(object, open, below);
        open.remove(object);
        if (below[0]) cyclic[0] = true;
        else addresses.put(object, out);
        return out;
    }

    private static boolean isExclusion(NetworkObject o) {
        String cls = low(o.className());
        return !o.exclusions().isEmpty() || cls.contains("exception") || cls.contains("exclusion")
                || low(o.type()).contains("exclusion");
    }

    private static boolean isGroup(NetworkObject o) {
        return !o.members().isEmpty() || "group".equals(low(o.type())) || low(o.className()).endsWith("group");
    }

    private Address evaluate(NetworkObject o, Set<NetworkObject> open, boolean[] cyclic) {
        String type = low(o.type());
        String cls = low(o.className());
        if (cls.equals("any_object") || type.equals("any") || isAnything(o.name())) return exact(FULL);
        if (ROLE_CLASSES.contains(cls) || ROLE_TYPES.contains(type) || ciscoUser(o.name()) || ciscoUser(o.displayName())) {
            return users();
        }
        if (type.equals("internet")) return new Address(external, FULL, false, Set.of("INTERNET_OBJECT"));
        if (isExclusion(o)) {
            if (o.exclusions().isEmpty() || o.members().isEmpty()) return unread("EXCLUSION_NOT_READ");
            Address include = union(o.members(), open, cyclic);
            Address except = union(o.exclusions(), open, cyclic);
            Set<String> problems = new LinkedHashSet<>(include.problems());
            problems.addAll(except.problems());
            return new Address(include.lower().minus(except.upper()), include.upper().minus(except.lower()),
                    include.user() || except.user(), problems);
        }
        if (isGroup(o)) return o.members().isEmpty() ? unread("GROUP_WITHOUT_MEMBERS") : union(o.members(), open, cyclic);
        return leaf(o).map(ObjectBook::exact).orElseGet(() -> unread(o.ip() != null && o.ip().indexOf(':') >= 0
                ? "IPV6_OBJECT" : "OBJECT_TYPE_NOT_READABLE"));
    }

    /** A host, network or range; also a Cisco range that carries its addresses in its name only. */
    private static java.util.Optional<Intervals> leaf(NetworkObject o) {
        String type = low(o.type());
        String cls = low(o.className());
        if (type.equals("subnet") || cls.equals("network")) {
            Integer length = prefixLength(o.netmask());
            return length == null ? java.util.Optional.empty()
                    : Intervals.address(o.ip()).map(a -> Intervals.prefix(a, length));
        }
        if (type.equals("host") || type.equals("hostwithifaces") || cls.equals("host_plain")) {
            return Intervals.address(o.ip()).map(a -> Intervals.of(Intervals.ADDRESS_MAX, a, a));
        }
        if (type.equals("range") || cls.equals("address_range")) {
            java.util.Optional<Long> first = Intervals.address(o.firstIp());
            java.util.Optional<Long> last = Intervals.address(o.lastIp());
            return first.isPresent() && last.isPresent() && first.get() <= last.get()
                    ? java.util.Optional.of(Intervals.of(Intervals.ADDRESS_MAX, first.get(), last.get()))
                    : range(o.name());
        }
        return range(o.name()).or(() -> range(o.displayName()));
    }

    /** The forms {@code Range_a.b.c.d_a.b.c.e} and {@code R_a.b.c.d-e}. */
    static java.util.Optional<Intervals> range(String name) {
        if (name == null) return java.util.Optional.empty();
        Matcher full = RANGE_FULL.matcher(name);
        Long first;
        Long last;
        if (full.matches()) {
            first = Intervals.address(full.group(1)).orElse(null);
            last = Intervals.address(full.group(2)).orElse(null);
        } else {
            Matcher shortForm = RANGE_SHORT.matcher(name);
            if (!shortForm.matches()) return java.util.Optional.empty();
            first = Intervals.address(shortForm.group(1)).orElse(null);
            int end = Integer.parseInt(shortForm.group(2));
            last = first == null || end > 255 ? null : first - (first % 256) + end;
        }
        return first == null || last == null || first > last ? java.util.Optional.empty()
                : java.util.Optional.of(Intervals.of(Intervals.ADDRESS_MAX, first, last));
    }

    private static Integer prefixLength(String netmask) {
        if (netmask == null) return null;
        if (netmask.matches("[0-9]{1,2}")) {
            int length = Integer.parseInt(netmask);
            return length <= 32 ? length : null;
        }
        java.util.Optional<Long> mask = Intervals.address(netmask);
        if (mask.isEmpty()) return null;
        int bits = Long.bitCount(mask.get());
        // A mask with holes is no prefix.
        return mask.get() == (bits == 0 ? 0 : (Intervals.ADDRESS_MAX << (32 - bits)) & Intervals.ADDRESS_MAX) ? bits : null;
    }

    // ------------------------------------------------------------------ services

    Service service(List<Ref> refs, boolean negated) {
        if (refs == null || refs.isEmpty()) return new Service(PortSet.NONE, PortSet.ALL, false, Set.of("SIDE_NOT_GIVEN"));
        Set<ServiceObject> open = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        Service out = services(refs, open, new boolean[1]);
        return negated ? out.negated() : out;
    }

    private Service services(List<Ref> refs, Set<ServiceObject> open, boolean[] cyclic) {
        PortSet lower = PortSet.NONE;
        PortSet upper = PortSet.NONE;
        boolean applicationDefault = false;
        Set<String> problems = new LinkedHashSet<>();
        for (Ref ref : refs) {
            Service s = service(ref, open, cyclic);
            lower = lower.union(s.lower());
            upper = upper.union(s.upper());
            applicationDefault |= s.applicationDefault();
            problems.addAll(s.problems());
        }
        return new Service(lower, upper, applicationDefault, problems);
    }

    private static Service exact(PortSet set) {
        return new Service(set, set, false, Set.of());
    }

    private static Service unreadService(String problem) {
        return new Service(PortSet.NONE, PortSet.ALL, false, Set.of(problem));
    }

    private Service service(Ref ref, Set<ServiceObject> open, boolean[] cyclic) {
        if (isAnything(ref.name())) return exact(PortSet.ALL);
        if (APPLICATION_DEFAULT.equalsIgnoreCase(ref.name())) return new Service(PortSet.NONE, PortSet.NONE, true, Set.of());
        Found<ServiceObject> found = services.find(ref);
        if (found.object() == null) return unreadService(found.problem());
        ServiceObject object = found.object();
        Service known = ports.get(object);
        if (known != null) return known;
        if (!open.add(object)) {
            cyclic[0] = true;
            return exact(PortSet.NONE);
        }
        boolean[] below = new boolean[1];
        Service out = evaluate(object, open, below);
        open.remove(object);
        if (below[0]) cyclic[0] = true;
        else ports.put(object, out);
        return out;
    }

    private static boolean isGroup(ServiceObject o) {
        return !o.members().isEmpty() || "group".equals(low(o.type())) || "service_group".equals(low(o.className()));
    }

    private Service evaluate(ServiceObject o, Set<ServiceObject> open, boolean[] cyclic) {
        String type = low(o.type());
        String cls = low(o.className());
        if (o.negated()) return unreadService("NEGATED_SERVICE_OBJECT");
        if (cls.equals("any_object") || isAnything(o.name())) return exact(PortSet.ALL);
        if (isGroup(o)) {
            return o.members().isEmpty() ? unreadService("GROUP_WITHOUT_MEMBERS") : services(o.members(), open, cyclic);
        }
        PortSet set = portSet(o, type, cls);
        return set == null ? unreadService("SERVICE_TYPE_NOT_READABLE") : exact(set);
    }

    private static PortSet portSet(ServiceObject o, String type, String cls) {
        if (type.equals("icmp_service") || ICMP_CLASSES.contains(cls)) return PortSet.ICMP;
        String protocol = o.protocol() == null ? "" : o.protocol().strip();
        boolean tcp = type.equals("tcp_service") || cls.equals("tcp_service");
        boolean udp = type.equals("udp_service") || cls.equals("udp_service");
        if (type.equals("ip_service") || cls.equals("ip_service")) {
            if (protocol.equals("1") || protocol.equals("58")) return PortSet.ICMP;
            tcp = protocol.equals("6");
            udp = protocol.equals("17");
            if (!tcp && !udp) return protocol.matches("[0-9]{1,3}") ? PortSet.OTHER_PROTOCOL : null;
            if (o.min() == null) return tcp ? PortSet.tcp(0, Intervals.PORT_MAX) : PortSet.udp(0, Intervals.PORT_MAX);
        }
        if (!tcp && !udp) return null;
        Integer min = number(o.min());
        Integer max = o.max() == null ? min : number(o.max());
        if (min == null || max == null || min > max) return null;
        return tcp ? PortSet.tcp(min, max) : PortSet.udp(min, max);
    }

    private static Integer number(String text) {
        if (text == null || !text.matches("[0-9]{1,5}")) return null;
        int value = Integer.parseInt(text);
        return value <= Intervals.PORT_MAX ? value : null;
    }

    /** The ports an application object carries itself, found by id or uid only; {@code null} when the source gives none. */
    PortSet applicationPorts(Ref application) {
        ServiceObject object = services.byReference(application);
        if (object == null) return null;
        Set<ServiceObject> open = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        open.add(object);
        Service s = evaluate(object, open, new boolean[1]);
        return s.problems().isEmpty() && !s.applicationDefault() ? s.lower() : null;
    }

    /** Whether the object an application reference points to, by id or uid, is a group. */
    boolean applicationGroup(Ref application) {
        ServiceObject object = services.byReference(application);
        return object != null && isGroup(object);
    }

    // ------------------------------------------------------------------ members

    /** Collects the leaves of one side, keeping at most {@code budget} of them; all are counted. */
    static final class Leaves {
        private final List<RuleDetails.Member> members = new ArrayList<>();
        private int total;
        private int budget;

        Leaves(int budget) {
            this.budget = budget;
        }

        int remaining() {
            return budget;
        }

        private void add(String group, String member, String value, List<String> path) {
            total++;
            if (budget > 0) {
                budget--;
                members.add(new RuleDetails.Member(group, member, value, path));
            }
        }

        RuleDetails.Members result() {
            return new RuleDetails.Members(total, members);
        }
    }

    Leaves addressMembers(List<Ref> refs, int budget) {
        Leaves out = new Leaves(budget);
        if (refs == null) return out;
        Set<NetworkObject> opened = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (Ref ref : refs) {
            opened.clear();
            Found<NetworkObject> found = networks.find(ref);
            boolean group = found.object() != null && (isGroup(found.object()) || isExclusion(found.object()));
            walk(out, ref, group ? shown(ref, found.object().name()) : "", List.of(), opened);
        }
        return out;
    }

    private static String shown(Ref ref, String name) {
        return ref.name() == null || ref.name().isEmpty() ? String.valueOf(name) : ref.name();
    }

    private void walk(Leaves out, Ref ref, String group, List<String> path, Set<NetworkObject> opened) {
        if (isAnything(ref.name())) {
            out.add(group, ref.name(), "", path);
            return;
        }
        NetworkObject o = networks.find(ref).object();
        if (o == null) {
            // A user entry has no address to read.
            out.add(group, shown(ref, ""), ciscoUser(ref.name()) ? "" : range(ref.name()).map(r -> text(r)).orElse(null), path);
            return;
        }
        String name = shown(ref, o.name());
        if (!isGroup(o) && !isExclusion(o)) {
            out.add(group, name, ROLE_CLASSES.contains(low(o.className())) || ROLE_TYPES.contains(low(o.type()))
                    || ciscoUser(name) ? "" : leaf(o).map(ObjectBook::text).orElse(null), path);
            return;
        }
        // A group is opened once below each name of the rule, so a cycle ends and a shared group is not counted twice.
        if (!opened.add(o)) return;
        List<String> below = new ArrayList<>(path);
        below.add(name);
        for (Ref member : o.members()) walk(out, member, group, below, opened);
        if (!o.exclusions().isEmpty()) {
            List<String> except = new ArrayList<>(below);
            except.add("except");
            for (Ref member : o.exclusions()) walk(out, member, group, except, opened);
        }
    }

    static String text(Intervals set) {
        return set.text();
    }

    Leaves serviceMembers(List<Ref> refs, int budget) {
        Leaves out = new Leaves(budget);
        if (refs == null) return out;
        Set<ServiceObject> opened = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (Ref ref : refs) {
            opened.clear();
            ServiceObject found = services.find(ref).object();
            walkService(out, ref, found != null && isGroup(found) ? shown(ref, found.name()) : "", List.of(), opened);
        }
        return out;
    }

    private void walkService(Leaves out, Ref ref, String group, List<String> path, Set<ServiceObject> opened) {
        if (isAnything(ref.name()) || APPLICATION_DEFAULT.equalsIgnoreCase(ref.name())) {
            out.add(group, ref.name(), "", path);
            return;
        }
        ServiceObject o = services.find(ref).object();
        if (o == null) {
            out.add(group, shown(ref, ""), null, path);
            return;
        }
        String name = shown(ref, o.name());
        if (!isGroup(o)) {
            PortSet set = portSet(o, low(o.type()), low(o.className()));
            out.add(group, name, set == null ? null : set.icmp() && set.opensNothing() ? "icmp"
                    : set.other() ? "ip protocol " + o.protocol() : String.join(", ", set.texts()), path);
            return;
        }
        if (!opened.add(o)) return;
        List<String> below = new ArrayList<>(path);
        below.add(name);
        for (Ref member : o.members()) walkService(out, member, group, below, opened);
    }
}
