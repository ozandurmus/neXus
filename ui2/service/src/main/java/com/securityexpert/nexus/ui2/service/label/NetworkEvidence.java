package com.securityexpert.nexus.ui2.service.label;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Field;
import com.securityexpert.nexus.ui2.persistence.label.ConnectedNetworkRepository.ConnectedAddress;
import com.securityexpert.nexus.ui2.persistence.label.ConnectedNetworkRepository.NetworkMatch;
import com.securityexpert.nexus.ui2.service.ipam.IpamRules;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.DeviceTarget;
import com.securityexpert.nexus.ui2.service.report.Freshness;

/**
 * What the networks a firewall is directly connected to say about its labels (PO 2026-12-23). Pure. A cluster and its
 * members are one unit. An address gives nothing, and is counted, when it is a loopback or link-local address, sits on a
 * cluster sync or a management interface, matches no network, matches network views that disagree, or matches a network that
 * only links devices. Routes are not used. Only a member's fresh inventory ({@link Freshness#STALE_AFTER}) can give a new
 * suggestion; older inventory is still described, and says that it is old.
 */
final class NetworkEvidence {

    /** IPAM roles of networks that only link devices: connected to one, a firewall protects nothing there. */
    private static final Set<String> LINK_ROLES = Set.of("interface net", "node", "nat");
    private static final Pattern MANAGEMENT_INTERFACE = Pattern.compile("(?i)^(management|mgmt|mgt)\\d*(\\..*)?$");
    private static final Pattern SYNC_INTERFACE = Pattern.compile("(?i)^(.*sync.*|ha[12]?([-_](a|b|backup))?)$");
    private static final String PHYSICAL = "physical";

    enum State {
        /** Every member's inventory is fresh. */
        FRESH,
        /** Some are; suggestions can be added from those but none is withdrawn. */
        PARTIAL,
        STALE,
        MISSING
    }

    /** A network value that led to a label. */
    record Word(Field attribute, String value) {
    }

    /** {@code stale}: only inventory older than the freshness limit says so. {@code collectedAt}: the oldest run used. */
    record Label(boolean stale, Instant collectedAt, int interfaces, int virtualSystems, List<Word> words) {
    }

    /** {@code collectedAt}: the oldest run of the members, null without any. */
    record Unit(State state, Instant collectedAt, Map<String, Label> labels) {
        static final Unit NONE = new Unit(State.MISSING, null, Map.of());
    }

    /** Devices by inventory age, and the addresses of the fresh ones by what became of each. */
    static final class Counts {
        int devicesFresh;
        int devicesStale;
        int devicesMissing;
        int addresses;
        int suggesting;
        int noNetwork;
        int linkNetwork;
        int management;
        int sync;
        int loopback;
        int linkLocal;
        int viewsDisagree;
        int noValue;

        Map<String, Object> body() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("devicesFresh", devicesFresh);
            out.put("devicesStale", devicesStale);
            out.put("devicesMissing", devicesMissing);
            out.put("addresses", addresses);
            out.put("suggesting", suggesting);
            out.put("noNetwork", noNetwork);
            out.put("linkNetwork", linkNetwork);
            out.put("management", management);
            out.put("sync", sync);
            out.put("loopback", loopback);
            out.put("linkLocal", linkLocal);
            out.put("viewsDisagree", viewsDisagree);
            out.put("noValue", noValue);
            return out;
        }
    }

    record Result(Map<String, Unit> units, Counts counts) {
    }

    private record Interface(String context, String name) {
    }

    private NetworkEvidence() {
    }

    /** {@code units}: unit key to its members; {@code addresses}: the stored addresses of those members. */
    static Result derive(Map<String, List<DeviceTarget>> units, List<ConnectedAddress> addresses, IpamRules rules,
            Instant now) {
        Map<String, List<ConnectedAddress>> byDevice = addresses.stream()
                .collect(Collectors.groupingBy(ConnectedAddress::deviceId));
        Counts counts = new Counts();
        Map<String, Unit> out = new LinkedHashMap<>();
        units.forEach((key, members) -> out.put(key, unit(members, byDevice, rules, now, counts)));
        return new Result(out, counts);
    }

    private static Unit unit(List<DeviceTarget> members, Map<String, List<ConnectedAddress>> byDevice, IpamRules rules,
            Instant now, Counts counts) {
        Set<String> managementAddresses = members.stream().map(member -> host(member.managementAddress()))
                .filter(address -> address != null).collect(Collectors.toSet());
        List<ConnectedAddress> all = members.stream()
                .flatMap(member -> byDevice.getOrDefault(member.id(), List.of()).stream()).toList();
        // A management interface of one member is that interface on every member.
        Set<Interface> management = all.stream()
                .filter(a -> MANAGEMENT_INTERFACE.matcher(a.interfaceName()).matches()
                        || a.address() != null && managementAddresses.contains(a.address().toLowerCase(Locale.ROOT)))
                .map(a -> new Interface(a.context(), a.interfaceName())).collect(Collectors.toSet());

        Map<String, Found> fresh = new LinkedHashMap<>();
        Map<String, Found> old = new LinkedHashMap<>();
        int freshMembers = 0;
        int staleMembers = 0;
        Instant oldest = null;
        for (DeviceTarget member : members) {
            List<ConnectedAddress> own = byDevice.getOrDefault(member.id(), List.of());
            if (own.isEmpty()) {
                counts.devicesMissing++;
                continue;
            }
            Instant at = own.get(0).collectedAt();
            boolean stale = Freshness.stale(at, now);
            if (stale) {
                staleMembers++;
                counts.devicesStale++;
            } else {
                freshMembers++;
                counts.devicesFresh++;
            }
            if (oldest == null || at.isBefore(oldest)) {
                oldest = at;
            }
            // Only addresses that can give a new suggestion are counted.
            Counts tally = stale ? new Counts() : counts;
            for (ConnectedAddress address : own) {
                read(address, management, rules, tally, stale ? old : fresh);
            }
        }
        Map<String, Label> labels = new LinkedHashMap<>();
        fresh.forEach((label, found) -> labels.put(label, found.label(false)));
        old.forEach((label, found) -> labels.putIfAbsent(label, found.label(true)));
        State state = freshMembers == members.size() ? State.FRESH
                : freshMembers > 0 ? State.PARTIAL : staleMembers > 0 ? State.STALE : State.MISSING;
        return new Unit(state, oldest, labels);
    }

    private static void read(ConnectedAddress address, Set<Interface> management, IpamRules rules, Counts counts,
            Map<String, Found> found) {
        counts.addresses++;
        String ip = address.address() == null ? "" : address.address().toLowerCase(Locale.ROOT);
        Interface port = new Interface(address.context(), address.interfaceName());
        if ("loopback".equals(address.kind()) || ip.startsWith("127.") || ip.equals("::1")) {
            counts.loopback++;
        } else if (ip.startsWith("169.254.") || ip.matches("fe[89ab][0-9a-f]:.*")) {
            counts.linkLocal++;
        } else if (SYNC_INTERFACE.matcher(address.interfaceName()).matches()) {
            counts.sync++;
        } else if (management.contains(port)) {
            counts.management++;
        } else if (address.matches().isEmpty()) {
            counts.noNetwork++;
        } else if (address.matches().stream().map(match -> meaning(match, rules)).distinct().count() > 1) {
            counts.viewsDisagree++;
        } else if (link(address.matches().get(0))) {
            counts.linkNetwork++;
        } else {
            Map<String, List<Word>> labels = labels(address.matches().get(0), rules);
            if (labels.isEmpty()) {
                counts.noValue++;
                return;
            }
            counts.suggesting++;
            labels.forEach((label, words) -> found.computeIfAbsent(label, key -> new Found())
                    .add(port, address.collectedAt(), words));
        }
    }

    private static boolean link(NetworkMatch match) {
        return match.role() != null && LINK_ROLES.contains(match.role().strip().toLowerCase(Locale.ROOT));
    }

    /** What two views of one block must agree on. */
    private static String meaning(NetworkMatch match, IpamRules rules) {
        return link(match) + " " + new java.util.TreeSet<>(labels(match, rules).keySet());
    }

    /** Label to the values that give it; a label a person rejected for the network is not taken from that network. */
    private static Map<String, List<Word>> labels(NetworkMatch match, IpamRules rules) {
        Map<String, List<Word>> out = new LinkedHashMap<>();
        for (Field field : List.of(Field.ROLE, Field.ZONE, Field.ENVIRONMENT)) {
            String value = switch (field) {
                case ZONE -> match.zone();
                case ROLE -> match.role();
                case ENVIRONMENT -> match.environment();
            };
            rules.label(field, value).filter(label -> !match.rejectedLabelIds().contains(label))
                    .ifPresent(label -> out.computeIfAbsent(label, key -> new ArrayList<>()).add(new Word(field, value)));
        }
        return out;
    }

    private static String host(String address) {
        if (address == null || address.isBlank()) {
            return null;
        }
        String host = address.strip().toLowerCase(Locale.ROOT);
        int slash = host.indexOf('/');
        host = slash < 0 ? host : host.substring(0, slash);
        // "192.0.2.10:443"; a bare IPv6 address has more than one colon.
        int colon = host.indexOf(':');
        return colon >= 0 && colon == host.lastIndexOf(':') ? host.substring(0, colon) : host;
    }

    private static final class Found {
        private final Set<Interface> interfaces = new LinkedHashSet<>();
        private final Set<Word> words = new LinkedHashSet<>();
        private Instant oldest;

        void add(Interface port, Instant at, List<Word> more) {
            interfaces.add(port);
            words.addAll(more);
            if (oldest == null || at.isBefore(oldest)) {
                oldest = at;
            }
        }

        Label label(boolean stale) {
            int virtualSystems = (int) interfaces.stream().map(Interface::context)
                    .filter(context -> !PHYSICAL.equals(context)).distinct().count();
            return new Label(stale, oldest, interfaces.size(), virtualSystems, List.copyOf(words));
        }
    }
}
