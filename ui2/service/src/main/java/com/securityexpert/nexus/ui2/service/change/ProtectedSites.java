package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * The networks of protected sites and the question whether a rule touches one
 * (docs/design/RULE_CHANGE_PROTECTED_SITES_2026_12_29.md). A rule of a standby site has no hits while the site is passive
 * and is still needed.
 *
 * <p>A rule touches a protected site when one of its source or destination address objects lies wholly inside one protected
 * network. "any", a wider network and a negated cell do not count. An object whose content is not known counts only when its
 * name contains an IPv4 address inside a protected network.</p>
 */
final class ProtectedSites {

    /** A protected network; {@code location} null: an extra network of the settings. */
    record Network(long first, long last, String cidr, String location) {
    }

    /**
     * {@code cell}: {@code SOURCE} or {@code DESTINATION}. {@code object}: the name of the object that matched.
     * {@code location} null: the network is an extra network of the settings.
     */
    record Match(String cell, String object, String network, String location) {
    }

    static final ProtectedSites NONE = new ProtectedSites(List.of());
    static final int MATCHES_PER_RULE = 20;
    private static final Set<String> ADDRESS_TYPES = Set.of("address", "host", "network", "address-range");
    private static final Set<String> GROUP_TYPES = Set.of("group", "address-group");
    private static final int MAX_DEPTH = 32;
    private static final Pattern IN_NAME =
            Pattern.compile("(?<![0-9])(?<![0-9]\\.)([0-9]{1,3}(?:\\.[0-9]{1,3}){3})(?![0-9])(?!\\.[0-9])");

    /** By prefix length, then by first address. */
    private final Map<Integer, Map<Long, Network>> byPrefix = new HashMap<>();

    private ProtectedSites(List<Network> networks) {
        for (Network network : networks) {
            int length = Long.numberOfLeadingZeros(network.last() - network.first()) - 32;
            byPrefix.computeIfAbsent(length, l -> new LinkedHashMap<>()).putIfAbsent(network.first(), network);
        }
    }

    /**
     * @param locations IPAM location names, matched without case and outer white space
     * @param extras    IPv4 networks ({@code a.b.c.d/len}) protected in addition
     * @param ipam      every IPAM row; only active rows of a listed location count
     */
    static ProtectedSites of(List<String> locations, List<String> extras, List<IpamNetworkRepository.Network> ipam) {
        Set<String> wanted = new HashSet<>();
        locations.forEach(l -> wanted.add(fold(l)));
        wanted.remove("");
        List<Network> networks = new ArrayList<>();
        if (!wanted.isEmpty()) {
            for (IpamNetworkRepository.Network row : ipam) {
                String location = row.row().attributes().location();
                if (!IpamNetworkRepository.ACTIVE.equals(row.state()) || location == null
                        || !wanted.contains(fold(location))) {
                    continue;
                }
                add(networks, row.row().block(), location.strip());
            }
        }
        extras.forEach(extra -> add(networks, extra, null));
        return networks.isEmpty() ? NONE : new ProtectedSites(networks);
    }

    private static String fold(String location) {
        return location.strip().toLowerCase(Locale.ROOT);
    }

    /** A block that is not IPv4, or that is the whole address space, protects nothing. */
    private static void add(List<Network> networks, String cidr, String location) {
        Intervals.network(cidr).ifPresent(set -> {
            long[] range = set.ranges().get(0);
            if (set.isFull()) return;
            networks.add(new Network(range[0], range[1], set.text(), location));
        });
    }

    boolean isEmpty() {
        return byPrefix.isEmpty();
    }

    /** The narrowest protected network that holds the whole of {@code first..last}. */
    private Optional<Network> holding(long first, long last) {
        for (int length = 32; length >= 1; length--) {
            var networks = byPrefix.get(length);
            if (networks == null) continue;
            long size = 1L << (32 - length);
            Network network = networks.get(first - first % size);
            if (network != null && last <= network.last()) return Optional.of(network);
        }
        return Optional.empty();
    }

    /** One policy's view: each object is judged once, however many rules hold it. */
    final class OfPolicy {
        private final Map<String, PolicySnapshot.PolicyObject> objects;
        private final Map<String, List<Match>> judged = new HashMap<>();

        OfPolicy(PolicySnapshot snapshot) {
            this.objects = snapshot.objects();
        }

        List<Match> matches(PolicySnapshot.Rule rule) {
            if (isEmpty()) return List.of();
            List<Match> found = new ArrayList<>();
            cell("SOURCE", rule.source(), found);
            cell("DESTINATION", rule.destination(), found);
            return List.copyOf(found.subList(0, Math.min(found.size(), MATCHES_PER_RULE)));
        }

        private void cell(String cell, PolicySnapshot.Cell refs, List<Match> found) {
            // A negated cell lists what the rule does not match.
            if (refs == null || refs.negated()) return;
            for (String ref : refs.refs()) {
                for (Match match : object(ref, new HashSet<>())) {
                    Match placed = new Match(cell, match.object(), match.network(), match.location());
                    if (!found.contains(placed)) found.add(placed);
                }
            }
        }

        private List<Match> object(String id, Set<String> path) {
            List<Match> known = judged.get(id);
            if (known != null) return known;
            PolicySnapshot.PolicyObject object = objects.get(id);
            if (object == null || "any".equals(object.type()) || path.size() >= MAX_DEPTH || !path.add(id)) return List.of();
            List<Match> out = new ArrayList<>();
            if (GROUP_TYPES.contains(object.type()) && !object.members().isEmpty()) {
                object.members().forEach(member -> out.addAll(object(member, path)));
                if (!object.values().isEmpty()) byName(object.name(), out);
            } else {
                Optional<Intervals> content = content(object);
                if (content.isEmpty()) {
                    byName(object.name(), out);
                } else {
                    var ranges = content.get().ranges();
                    holding(ranges.get(0)[0], ranges.get(ranges.size() - 1)[1])
                            .ifPresent(n -> out.add(match(object.name(), n)));
                }
            }
            path.remove(id);
            judged.put(id, List.copyOf(out));
            return out;
        }

        private void byName(String name, List<Match> out) {
            if (name == null) return;
            Matcher inName = IN_NAME.matcher(name);
            while (inName.find()) {
                var address = Intervals.address(inName.group(1));
                if (address.isEmpty()) continue;
                var network = holding(address.get(), address.get());
                if (network.isPresent()) {
                    out.add(match(name, network.get()));
                    return;
                }
            }
        }

        private Match match(String object, Network network) {
            return new Match(null, object, network.cidr(), network.location());
        }
    }

    /** The IPv4 addresses an object certainly is, or empty when its content is not known. */
    private static Optional<Intervals> content(PolicySnapshot.PolicyObject object) {
        if (!"RESOLVED".equals(object.status()) || !object.members().isEmpty()) return Optional.empty();
        Map<String, String> values = new HashMap<>();
        List<String> gateway = new ArrayList<>();
        for (String value : object.values()) {
            int split = value.indexOf(": ");
            String key = split < 0 ? "literal" : value.substring(0, split);
            String text = split < 0 ? value : value.substring(split + 2);
            values.put(key, text);
            if (key.equals("gateway-ipv4") || key.equals("ipv4-address")) gateway.add(text);
        }
        List<String> parts = new ArrayList<>();
        if ("gateway".equals(object.type())) {
            if (!object.values().contains("gateway-addresses: complete")) return Optional.empty();
            parts.addAll(gateway);
        } else if (ADDRESS_TYPES.contains(object.type())) {
            for (String key : List.of("ipv4-address", "ip-netmask", "ip-range", "literal")) {
                if (values.containsKey(key)) parts.add(values.get(key));
            }
            if (values.containsKey("subnet4")) {
                String length = values.containsKey("mask-length4") ? values.get("mask-length4")
                        : length(values.get("subnet-mask"));
                parts.add(values.get("subnet4") + "/" + length);
            }
            for (String prefix : List.of("ip-address-", "ipv4-address-")) {
                if (values.containsKey(prefix + "first")) {
                    parts.add(values.get(prefix + "first") + "-" + values.get(prefix + "last"));
                }
            }
        }
        List<Intervals> sets = new ArrayList<>();
        for (String part : parts) {
            Optional<Intervals> set = range(part);
            if (set.isEmpty()) return Optional.empty();
            sets.add(set.get());
        }
        return sets.isEmpty() ? Optional.empty() : Optional.of(Intervals.union(Intervals.ADDRESS_MAX, sets));
    }

    /** {@code a.b.c.d}, {@code a.b.c.d/len} or {@code a.b.c.d-e.f.g.h}; empty for anything else. */
    private static Optional<Intervals> range(String value) {
        int dash = value.indexOf('-');
        if (dash < 0) return Intervals.network(value);
        var first = Intervals.address(value.substring(0, dash));
        var last = Intervals.address(value.substring(dash + 1));
        if (first.isEmpty() || last.isEmpty() || first.get() > last.get()) return Optional.empty();
        return Optional.of(Intervals.of(Intervals.ADDRESS_MAX, first.get(), last.get()));
    }

    /** A dotted mask as a prefix length, or a text no network has. */
    private static String length(String mask) {
        var address = Intervals.address(mask);
        if (address.isEmpty()) return "?";
        int bits = Long.bitCount(address.get());
        long expected = bits == 0 ? 0 : 0xFFFF_FFFFL << (32 - bits) & 0xFFFF_FFFFL;
        return expected == address.get() ? Integer.toString(bits) : "?";
    }
}
