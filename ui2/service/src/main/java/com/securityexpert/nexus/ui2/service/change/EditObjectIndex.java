package com.securityexpert.nexus.ui2.service.change;

import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * The Check Point objects of one stored policy's domain, by value and by name. An existing object's UID is known only from
 * the stored object lists (the policy snapshot keeps none), and the snapshot holds only the objects its rules use. So "no
 * object has this value" is said only when the domain's list of that type was read completely and is recent enough.
 *
 * <p>Values are compared as the manager wrote them; nothing is converted except a network's dotted mask. An object with a
 * second address family, or a service with a source port, is not equal to a new object and is never chosen. A service with
 * a protocol handler and no source port is not equal either, but it is chosen before a second service is made on its port
 * (Product Owner 2026-12-30).</p>
 */
final class EditObjectIndex {

    /** The same bound as the policy collector's: an older list does not prove that a value has no object. */
    static final Duration MAX_AGE = Duration.ofHours(48);
    private static final String GLOBAL = "Global";
    /** The manager's own services that stand for a port in daily use; they come first among several with a handler. */
    private static final Map<Key, String> USUAL = usual();
    static final Comparator<String> ALPHABETICAL = String.CASE_INSENSITIVE_ORDER.thenComparing(Comparator.naturalOrder());

    /** The object types a term can stand for, with the word the manager uses and the name of its stored list. */
    enum Kind {
        HOST("host", "hosts"), NETWORK("network", "networks"), RANGE("address-range", "address-ranges"),
        TCP("service-tcp", "services-tcp"), UDP("service-udp", "services-udp");

        final String type;
        private final String list;

        Kind(String type, String list) {
            this.type = type;
            this.list = list;
        }

        boolean service() {
            return this == TCP || this == UDP;
        }
    }

    record Key(Kind kind, String value) {
    }

    /**
     * {@code uid} is null for an object only the snapshot holds. {@code handler} is the protocol handler of a service that
     * has one and no source port, else null.
     */
    record Known(String uid, String name, Key key, String handler) {
    }

    private final Map<Key, List<Known>> listed = new HashMap<>();
    private final Map<Key, List<Known>> policyOnly = new HashMap<>();
    /** Services on exactly a wanted port that have a protocol handler and no source port. */
    private final Map<Key, List<Known>> handled = new HashMap<>();
    /** Services on a wanted port that hold for some source ports only. */
    private final Map<Key, List<Known>> limited = new HashMap<>();
    private final Map<String, List<Key>> names = new HashMap<>();
    private final Map<String, Key> snapshotKeys = new HashMap<>();
    private final Map<String, CpObjectInventory.Item> byUid = new HashMap<>();
    /** The UID of a listed object by the reference a stored rule names it with. */
    private final Map<String, String> uids = new HashMap<>();
    private final Set<Kind> complete = EnumSet.noneOf(Kind.class);
    private final String collectedAt;

    private EditObjectIndex(String collectedAt) {
        this.collectedAt = collectedAt;
    }

    /**
     * @param inventories stored object lists; those of the policy's own domain and of the same manager's Global domain are
     *                    read, a list may come in several parts
     */
    static EditObjectIndex of(PolicySnapshot snapshot, List<CpObjectInventory> inventories) {
        var metadata = snapshot.metadata();
        Instant policyAt = instant(metadata.collectedAt());
        Map<Kind, Boolean> whole = new HashMap<>();
        String oldest = null;
        Instant oldestAt = null;
        List<CpObjectInventory> read = new ArrayList<>();
        for (CpObjectInventory inventory : inventories) {
            if (!inventory.sourceId().equals(metadata.sourceId())) continue;
            boolean own = inventory.containerId().equals(metadata.containerId());
            if (!own && !GLOBAL.equalsIgnoreCase(inventory.containerId())) continue;
            read.add(inventory);
            if (!own) continue;
            for (Kind kind : Kind.values()) {
                if (!kind.list.equals(inventory.type())) continue;
                Instant at = instant(inventory.collectedAt());
                boolean recent = at != null && policyAt != null && !at.isBefore(policyAt.minus(MAX_AGE));
                whole.merge(kind, "RESOLVED".equals(inventory.status()) && recent, Boolean::logicalAnd);
                if (at != null && (oldestAt == null || at.isBefore(oldestAt))) {
                    oldestAt = at;
                    oldest = inventory.collectedAt();
                }
            }
        }
        var index = new EditObjectIndex(oldest);
        whole.forEach((kind, isWhole) -> {
            if (isWhole) index.complete.add(kind);
        });
        Set<String> inSnapshot = new HashSet<>();
        Set<String> seen = new HashSet<>();
        for (CpObjectInventory inventory : read) {
            for (CpObjectInventory.Item item : inventory.objects()) {
                if (!seen.add(item.uid())) continue;
                String reference = PolicySnapshot.ref(metadata.id(), "object", item.uid());
                inSnapshot.add(reference);
                index.uids.put(reference, item.uid());
                index.byUid.put(item.uid(), item);
                index.addListed(item);
            }
        }
        for (PolicySnapshot.PolicyObject object : snapshot.objects().values()) {
            Key key = snapshotKey(object);
            if (key != null) index.snapshotKeys.put(object.id(), key);
            if (inSnapshot.contains(object.id()) || "unresolved".equals(object.type())) continue;
            index.names.computeIfAbsent(object.name(), name -> new ArrayList<>()).add(key);
            if (key != null) {
                index.policyOnly.computeIfAbsent(key, k -> new ArrayList<>()).add(new Known(null, object.name(), key, null));
            }
        }
        return index;
    }

    private void addListed(CpObjectInventory.Item item) {
        Map<String, String> values = values(item.values());
        Kind kind = null;
        for (Kind candidate : Kind.values()) {
            if (candidate.type.equals(item.type())) kind = candidate;
        }
        Key key = kind == null ? null : key(kind, values);
        boolean sourcePort = kind != null && kind.service() && !blank(values.get("source-port"));
        String handler = sourcePort ? null : handler(item);
        boolean plain = !sourcePort && handler == null;
        names.computeIfAbsent(item.name(), name -> new ArrayList<>()).add(plain ? key : null);
        if (key != null) {
            (plain ? listed : sourcePort ? limited : handled).computeIfAbsent(key, k -> new ArrayList<>())
                    .add(new Known(item.uid(), item.name(), key, handler));
        }
    }

    /** The protocol handler of a tcp or udp service that has one and no source port, else null. */
    static String handler(CpObjectInventory.Item item) {
        if (!Kind.TCP.type.equals(item.type()) && !Kind.UDP.type.equals(item.type())) return null;
        Map<String, String> values = values(item.values());
        return blank(values.get("source-port")) && !blank(values.get("protocol")) ? values.get("protocol") : null;
    }

    private static Map<Key, String> usual() {
        Map<Key, String> usual = new HashMap<>();
        Map.ofEntries(Map.entry("21", "ftp"), Map.entry("22", "ssh"), Map.entry("23", "telnet"), Map.entry("25", "smtp"),
                Map.entry("53", "domain-tcp"), Map.entry("80", "http"), Map.entry("110", "pop-3"),
                Map.entry("143", "imap"), Map.entry("389", "ldap"), Map.entry("443", "https"),
                Map.entry("445", "microsoft-ds")).forEach((port, name) -> usual.put(new Key(Kind.TCP, port), name));
        Map.of("53", "domain-udp", "69", "tftp", "123", "ntp-udp", "161", "snmp", "162", "snmp-trap", "500", "IKE",
                "514", "syslog").forEach((port, name) -> usual.put(new Key(Kind.UDP, port), name));
        return Map.copyOf(usual);
    }

    /** The snapshot keeps the viewer's class, not the manager's type: the type is read from which values it holds. */
    static Key snapshotKey(PolicySnapshot.PolicyObject object) {
        if (!"RESOLVED".equals(object.status())) return null;
        Map<String, String> values = values(object.values());
        if ("address".equals(object.type())) {
            if (values.containsKey("subnet4") || values.containsKey("subnet6")) return key(Kind.NETWORK, values);
            boolean range = values.containsKey("ipv4-address-first") || values.containsKey("ip-address-first")
                    || values.containsKey("ipv6-address-first");
            return key(range ? Kind.RANGE : Kind.HOST, values);
        }
        if ("service".equals(object.type()) && blank(values.get("source-port"))) {
            String protocol = values.get("protocol");
            return "tcp".equals(protocol) ? key(Kind.TCP, values) : "udp".equals(protocol) ? key(Kind.UDP, values) : null;
        }
        return null;
    }

    static Key key(Kind kind, Map<String, String> values) {
        String value = switch (kind) {
            case HOST -> blank(values.get("ipv6-address")) ? values.get("ipv4-address") : null;
            case NETWORK -> network(values);
            case RANGE -> range(values);
            case TCP, UDP -> values.get("port");
        };
        return blank(value) ? null : new Key(kind, value);
    }

    private static String network(Map<String, String> values) {
        String subnet = values.get("subnet4"), length = values.get("mask-length4"), dotted = values.get("subnet-mask");
        if (blank(subnet) || !blank(values.get("subnet6"))) return null;
        if (!blank(dotted)) {
            String fromDotted = null;
            for (int bits = 1; bits <= 32 && fromDotted == null; bits++) {
                if (dotted(bits).equals(dotted)) fromDotted = Integer.toString(bits);
            }
            if (fromDotted == null || !blank(length) && !length.equals(fromDotted)) return null;
            length = fromDotted;
        }
        return blank(length) ? null : subnet + "/" + length;
    }

    private static String dotted(int bits) {
        long mask = 0xFFFFFFFFL << (32 - bits) & 0xFFFFFFFFL;
        return (mask >>> 24) + "." + (mask >>> 16 & 255) + "." + (mask >>> 8 & 255) + "." + (mask & 255);
    }

    private static String range(Map<String, String> values) {
        if (!blank(values.get("ipv6-address-first")) || !blank(values.get("ipv6-address-last"))) return null;
        String first = values.getOrDefault("ipv4-address-first", values.get("ip-address-first"));
        String last = values.getOrDefault("ipv4-address-last", values.get("ip-address-last"));
        return blank(first) || blank(last) ? null : first + "-" + last;
    }

    static Map<String, String> values(List<String> entries) {
        Map<String, String> values = new HashMap<>();
        for (String entry : entries) {
            int colon = entry.indexOf(": ");
            if (colon > 0) values.put(entry.substring(0, colon), entry.substring(colon + 2));
        }
        return values;
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    private static Instant instant(String text) {
        if (text == null) return null;
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }

    static Key keyOf(CellTerm term) {
        return switch (term) {
            case CellTerm.Address address -> new Key(Kind.HOST, address.address());
            case CellTerm.Network network -> new Key(Kind.NETWORK, network.network() + "/" + network.prefix());
            case CellTerm.Range range -> new Key(Kind.RANGE, range.first() + "-" + range.last());
            case CellTerm.Port port -> new Key(port.protocol() == CellTerm.Protocol.TCP ? Kind.TCP : Kind.UDP,
                    port.port() == port.portEnd() ? Integer.toString(port.port()) : port.port() + "-" + port.portEnd());
            case CellTerm.Same same -> throw new IllegalArgumentException("SAME has no value");
        };
    }

    /** Listed objects with this value: the wanted name first, then alphabetically. */
    List<Known> withValue(Key key, String wantedName) {
        return listed.getOrDefault(key, List.of()).stream()
                .sorted(Comparator.comparing((Known known) -> !known.name().equals(wantedName))
                        .thenComparing(Known::name, ALPHABETICAL).thenComparing(Known::uid))
                .toList();
    }

    /** Objects with this value that the policy uses and no stored list holds. */
    List<Known> onlyInPolicy(Key key) {
        return policyOnly.getOrDefault(key, List.of()).stream().sorted(Comparator.comparing(Known::name, ALPHABETICAL))
                .toList();
    }

    /** Services on exactly this port with a protocol handler and no source port: the usual one first, then by name. */
    List<Known> withHandler(Key key) {
        String usual = USUAL.get(key);
        return handled.getOrDefault(key, List.of()).stream()
                .sorted(Comparator.comparing((Known known) -> !known.name().equals(usual))
                        .thenComparing(Known::name, ALPHABETICAL).thenComparing(Known::uid))
                .toList();
    }

    /** Services on this port that hold for some source ports only; never chosen. */
    List<Known> withSourcePort(Key key) {
        return limited.getOrDefault(key, List.of()).stream().sorted(Comparator.comparing(Known::name, ALPHABETICAL))
                .toList();
    }

    /** Whether an object that is not this value already has the name. */
    boolean takenByAnother(String name, Key key) {
        return names.getOrDefault(name, List.of()).stream().anyMatch(other -> !key.equals(other));
    }

    boolean complete(Kind kind) {
        return complete.contains(kind);
    }

    /** The value of an object a stored rule refers to; null when the snapshot does not say it. */
    Key keyOfReference(String reference) {
        return snapshotKeys.get(reference);
    }

    /** The UID of an object a stored rule refers to; null when no stored list holds the object. */
    String uidOfReference(String reference) {
        return uids.get(reference);
    }

    /** The object of the stored lists with this UID, or null. */
    CpObjectInventory.Item stored(String uid) {
        return byUid.get(uid);
    }

    String collectedAt() {
        return collectedAt;
    }
}
