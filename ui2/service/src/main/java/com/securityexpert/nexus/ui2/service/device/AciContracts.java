package com.securityexpert.nexus.ui2.service.device;

import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A1;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A10;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A11;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A12;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A13;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A14;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A2;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A3;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A4;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A5;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A8;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A9;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.col;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.row;

import java.time.Instant;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;

/**
 * Who may talk to whom, as the APIC's contracts say it: one row per consumer, provider and contract, or the groups without
 * any contract relation. Each class is the newest complete answer of that class (V439). It is APIC intent: nothing here
 * decides whether a packet passes. Names are the stored pseudonym labels; an address search matches only what the viewer
 * sees, so the replay viewer searches masked addresses against masked networks.
 */
final class AciContracts {

    private static final String UNKNOWN = "UNKNOWN";
    private static final int SHOWN = 6;
    private static final int SHOWN_PORTS = 8;
    private static final int SHOWN_FOUND = 20;
    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?:/(\\d{1,2}))?");
    private static final List<Request> PAIR_CLASSES = List.of(A8, A3, A5, A10, A1, A2, A4, A9, A11, A12, A13, A14);
    private static final List<Request> GROUP_CLASSES = List.of(A3, A5, A10, A1, A2, A4);

    private static final List<DeviceTable.Column> PAIR_COLUMNS = List.of(col("consumer", "Consumer"),
            col("provider", "Provider"), col("contract", "Contract"), col("networks", "Networks of both"),
            col("ports", "Ports"), col("firewall", "Goes through a firewall"), col("scope", "Scope"));
    private static final List<DeviceTable.Column> LONE_COLUMNS = List.of(col("group", "Group"), col("vrf", "VRF"),
            col("networks", "Networks"), col("relation", "Contract"), col("vrf_wide", "Contracts for the whole VRF"),
            col("enforcement", "VRF enforcement"));

    /** An EPG, an external EPG or the VRF-wide group; {@code networks} is null when they were not read. */
    private record Group(String key, boolean vrfWide, String name, String vrfKey, String tenantKey, List<String> networks) {
    }

    /** The rows of one contract: every consumer with every provider. A null member is a side without a group. */
    private record Block(Map<String, String> contract, List<Group> consumers, List<Group> providers) {
        long size() {
            return (long) consumers.size() * providers.size();
        }
    }

    private final Snapshot snapshot;
    private final Map<Request, Outcome> lastOutcomes;
    private final DeviceValues values;
    private final Map<String, Map<String, String>> objects = new HashMap<>();
    private final Map<String, Group> groups = new LinkedHashMap<>();
    private final Map<String, List<Map<String, String>>> clauses;
    private final Map<String, List<Map<String, String>>> entries;
    private final Map<String, List<Map<String, String>>> nodes;
    private final Map<String, String> portWords = new HashMap<>();
    private final Map<String, String> firewallWords = new HashMap<>();

    private AciContracts(Snapshot snapshot, Map<Request, Outcome> lastOutcomes, DeviceValues values) {
        this.snapshot = snapshot;
        this.lastOutcomes = lastOutcomes;
        this.values = values;
        snapshot.rows("ts_aci_subnet").forEach(r -> values.register(r.get("network")));
        snapshot.rows("ts_address_set").forEach(r -> values.register(r.get("address")));
        snapshot.rows("ts_aci_object").forEach(r -> objects.put(r.get("object_key"), r));
        this.clauses = grouped(snapshot.rows("ts_contract_clause"), "contract_key");
        this.entries = grouped(snapshot.rows("ts_filter_entry"), "filter_key");
        this.nodes = grouped(snapshot.rows("ts_graph_node").stream()
                .filter(r -> A11.name().equals(r.get("request_id"))).toList(), "graph_key");
        readGroups();
    }

    /**
     * @param loneGroups the groups without any contract relation instead of the contract rows
     * @param address    an IPv4 address: only rows of a group whose network holds it; null or blank is every row
     */
    static Map<String, Object> view(Snapshot snapshot, Map<Request, Outcome> lastOutcomes, DeviceValues values,
            boolean loneGroups, String address, int offset, int limit) {
        return new AciContracts(snapshot, lastOutcomes, values).view(loneGroups, address, offset, limit);
    }

    private Map<String, Object> view(boolean loneGroups, String address, int offset, int limit) {
        String typed = address == null ? "" : address.strip();
        Matcher host = ipv4(typed);
        Set<String> found = host == null ? null : holding(bits(host));

        Map<String, Object> table = loneGroups ? loneTable(found, offset, limit) : pairTable(found, offset, limit);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("limit", limit);
        out.put("table", table);
        List<String> names = found == null ? List.of()
                : found.stream().map(k -> groups.get(k).name()).sorted().toList();
        out.put("found_groups", names.stream().limit(SHOWN_FOUND).toList());
        out.put("found_more", Math.max(names.size() - SHOWN_FOUND, 0));
        out.put("address_note", addressNote(typed, found));
        return out;
    }

    private String addressNote(String typed, Set<String> found) {
        if (typed.isEmpty()) return null;
        if (found == null) return "Not an IPv4 address: the search is not applied.";
        String partial = read(A2) && read(A3) && read(A5) ? "" : " Not all networks were read.";
        if (found.isEmpty()) return "No read group's network holds this address." + partial;
        return partial.isEmpty() ? null : partial.strip();
    }

    // ---- groups --------------------------------------------------------------------------------------------------------

    private void readGroups() {
        Map<String, List<Map<String, String>>> subnets = grouped(snapshot.rows("ts_aci_subnet"), "owner_key");
        for (Map<String, String> r : snapshot.rows("ts_aci_object")) {
            String kind = r.get("kind");
            String key = r.get("object_key");
            String vrfKey;
            List<String> networks = null;
            if ("EPG".equals(kind)) {
                String bd = r.get("parent_key");
                Map<String, String> domain = bd == null ? null : objects.get(bd);
                vrfKey = domain == null ? null : domain.get("parent_key");
                if (domain != null) networks = networks(subnets.get(bd), subnets.get(key));
            } else if ("EXTERNAL_EPG".equals(kind)) {
                Map<String, String> l3out = r.get("parent_key") == null ? null : objects.get(r.get("parent_key"));
                vrfKey = l3out == null ? null : l3out.get("parent_key");
                networks = networks(classifying(subnets.get(key)), null);
            } else if ("VZANY".equals(kind)) {
                vrfKey = r.get("parent_key");
                networks = List.of();
            } else {
                continue;
            }
            boolean wide = "VZANY".equals(kind);
            String name = wide ? "all groups of " + vrfName(vrfKey) : known(r.get("label"));
            groups.put(key, new Group(key, wide, name, vrfKey, r.get("tenant_key"), networks));
        }
    }

    /**
     * An external group holds the prefixes that classify traffic into it; an export-only prefix says nothing about who is
     * behind the L3Out. A prefix with an unread scope is kept.
     */
    private static List<Map<String, String>> classifying(List<Map<String, String>> prefixes) {
        if (prefixes == null) return null;
        return prefixes.stream().filter(p -> Arrays.stream(String.valueOf(p.get("scope_flags")).split("[\\[\\]{}\", ]+"))
                .anyMatch(flag -> "import-security".equals(flag) || "shared-security".equals(flag) || UNKNOWN.equals(flag)))
                .toList();
    }

    private static List<String> networks(List<Map<String, String>> first, List<Map<String, String>> second) {
        Set<String> out = new LinkedHashSet<>();
        for (List<Map<String, String>> rows : Arrays.asList(first, second)) {
            if (rows != null) rows.forEach(r -> out.add(r.get("network")));
        }
        out.remove(null);
        return List.copyOf(out);
    }

    /** The groups whose network holds the address, and the VRF-wide group of their VRFs. Compared as the viewer sees them. */
    private Set<String> holding(long host) {
        Set<String> found = new LinkedHashSet<>();
        Set<String> vrfs = new LinkedHashSet<>();
        for (Group group : groups.values()) {
            if (group.networks() == null || group.vrfWide()) continue;
            boolean holds = group.networks().stream().anyMatch(n -> holds(values.address(n), host));
            if (holds) {
                found.add(group.key());
                if (group.vrfKey() != null) vrfs.add(group.vrfKey());
            }
        }
        groups.values().stream().filter(g -> g.vrfWide() && g.vrfKey() != null && vrfs.contains(g.vrfKey()))
                .forEach(g -> found.add(g.key()));
        return found;
    }

    /** A dotted quad with an optional prefix length, or null; a leading zero is ambiguous and not read. IPv4 only. */
    private static Matcher ipv4(String text) {
        Matcher m = IPV4.matcher(text);
        if (!m.matches()) return null;
        for (int i = 1; i <= 4; i++) {
            if (Integer.parseInt(m.group(i)) > 255 || m.group(i).length() > 1 && m.group(i).startsWith("0")) return null;
        }
        return m.group(5) == null || Integer.parseInt(m.group(5)) <= 32 ? m : null;
    }

    private static long bits(Matcher address) {
        long value = 0;
        for (int i = 1; i <= 4; i++) value = value << 8 | Integer.parseInt(address.group(i));
        return value;
    }

    private static boolean holds(String network, long host) {
        Matcher m = ipv4(network);
        if (m == null) return false;
        int length = m.group(5) == null ? 32 : Integer.parseInt(m.group(5));
        return bits(m) >>> (32 - length) == host >>> (32 - length);
    }

    private String vrfName(String vrfKey) {
        Map<String, String> vrf = vrfKey == null ? null : objects.get(vrfKey);
        return vrf == null ? "an unknown VRF" : known(vrf.get("label"));
    }

    private String networkWords(Group group) {
        if (group.vrfWide()) return "all networks of " + vrfName(group.vrfKey());
        if (group.networks() == null) return UNKNOWN;
        if (group.networks().isEmpty()) return "none read";
        return capped(group.networks().stream().map(values::address).toList(), SHOWN);
    }

    // ---- contract rows -------------------------------------------------------------------------------------------------

    private Map<String, Object> pairTable(Set<String> found, int offset, int limit) {
        List<Block> all = blocks();
        List<Block> shown = all;
        if (found != null) {
            shown = new ArrayList<>();
            for (Block block : all) {
                // Rows whose consumer holds the address, then the rows of the others whose provider does.
                List<Group> holds = block.consumers().stream().filter(g -> g != null && found.contains(g.key())).toList();
                List<Group> rest = block.consumers().stream().filter(g -> g == null || !found.contains(g.key())).toList();
                List<Group> providers = block.providers().stream().filter(g -> g != null && found.contains(g.key())).toList();
                if (!holds.isEmpty()) shown.add(new Block(block.contract(), holds, block.providers()));
                if (!rest.isEmpty() && !providers.isEmpty()) shown.add(new Block(block.contract(), rest, providers));
            }
        }
        return page("aci_contract_rows", "Contracts", PAIR_COLUMNS, A8, PAIR_CLASSES, rows(shown), count(all), offset, limit);
    }

    private List<Block> blocks() {
        Map<String, Set<Group>> consumers = new HashMap<>();
        Map<String, Set<Group>> providers = new HashMap<>();
        List<Block> unreadTargets = new ArrayList<>();
        Map<String, Map<String, String>> contracts = new HashMap<>();
        snapshot.rows("ts_contract").forEach(r -> contracts.put(r.get("contract_key"), r));
        for (Map<String, String> relation : snapshot.rows("ts_contract_relation")) {
            Group group = groups.get(relation.get("group_key"));
            if (group == null) continue;
            boolean provides = "PROVIDES".equals(relation.get("relation"));
            String contract = relation.get("contract_key");
            if (contract == null || !contracts.containsKey(contract)) {
                unreadTargets.add(new Block(null, provides ? Arrays.asList((Group) null) : List.of(group),
                        provides ? List.of(group) : Arrays.asList((Group) null)));
                continue;
            }
            (provides ? providers : consumers).computeIfAbsent(contract, k -> new LinkedHashSet<>()).add(group);
        }
        List<Block> blocks = new ArrayList<>();
        snapshot.rows("ts_contract").stream()
                .sorted(Comparator.comparing((Map<String, String> r) -> known(r.get("label"))))
                .forEach(r -> blocks.add(new Block(r, side(consumers.get(r.get("contract_key"))),
                        side(providers.get(r.get("contract_key"))))));
        blocks.addAll(unreadTargets);
        return blocks;
    }

    private static List<Group> side(Set<Group> members) {
        if (members == null) return Arrays.asList((Group) null);
        return members.stream().sorted(Comparator.comparing(Group::name)).toList();
    }

    private static int count(List<Block> blocks) {
        return (int) Math.min(blocks.stream().mapToLong(Block::size).sum(), Integer.MAX_VALUE);
    }

    /** The rows are made when asked for: a contract of a thousand consumers and providers is a million rows. */
    private List<Supplier<Map<String, Object>>> rows(List<Block> blocks) {
        long[] ends = new long[blocks.size()];
        long end = 0;
        for (int i = 0; i < ends.length; i++) {
            end += blocks.get(i).size();
            ends[i] = end;
        }
        int size = count(blocks);
        return new AbstractList<>() {
            @Override
            public Supplier<Map<String, Object>> get(int index) {
                Objects.checkIndex(index, size);
                int at = Arrays.binarySearch(ends, index + 1L);
                int block = at >= 0 ? at : -at - 1;
                Block found = blocks.get(block);
                long within = index - (block == 0 ? 0 : ends[block - 1]);
                int width = found.providers().size();
                return () -> pairRow(found.contract(), found.consumers().get((int) (within / width)),
                        found.providers().get((int) (within % width)));
            }

            @Override
            public int size() {
                return size;
            }
        };
    }

    private Map<String, Object> pairRow(Map<String, String> contract, Group consumer, Group provider) {
        boolean allRead = read(A3) && read(A5) && read(A10);
        String noConsumer = contract != null && allRead ? "no consumer read" : UNKNOWN;
        String noProvider = contract != null && allRead ? "no provider read" : UNKNOWN;
        String key = contract == null ? null : contract.get("contract_key");
        return row("consumer", consumer == null ? noConsumer : consumer.name(),
                "provider", provider == null ? noProvider : provider.name(),
                "contract", contract == null ? UNKNOWN : known(contract.get("label")),
                "networks", "consumer: " + (consumer == null ? "—" : networkWords(consumer))
                        + " · provider: " + (provider == null ? "—" : networkWords(provider)),
                "ports", contract == null ? UNKNOWN : portWords.computeIfAbsent(key, this::ports),
                "firewall", contract == null ? UNKNOWN
                        : firewallWords.computeIfAbsent(key, k -> firewall(k, contract.get("name_key"))),
                "scope", contract == null ? UNKNOWN : scope(contract.get("scope"), consumer, provider));
    }

    /** The scope in words, with a warning where the two groups lie outside it. */
    private static String scope(String scope, Group consumer, Group provider) {
        boolean both = consumer != null && provider != null;
        return switch (scope == null ? "" : scope) {
            case "context" -> both && differ(consumer.vrfKey(), provider.vrfKey())
                    ? "VRF (these two are in different VRFs)" : "VRF";
            case "tenant" -> both && differ(consumer.tenantKey(), provider.tenantKey())
                    ? "tenant (these two are in different tenants)" : "tenant";
            case "global" -> "global";
            case "application-profile" -> "application profile";
            default -> UNKNOWN;
        };
    }

    private static boolean differ(String first, String second) {
        return first != null && second != null && !first.equals(second);
    }

    // ---- ports ---------------------------------------------------------------------------------------------------------

    private String ports(String contract) {
        Set<String> words = new LinkedHashSet<>();
        for (Map<String, String> clause : clauses.getOrDefault(contract, List.of())) {
            if (!"FILTER".equals(clause.get("kind"))) continue;
            String direction = switch (String.valueOf(clause.get("direction"))) {
                case "BOTH" -> "";
                case "IN" -> "consumer to provider: ";
                case "OUT" -> "provider to consumer: ";
                default -> "direction UNKNOWN: ";
            };
            String action = known(clause.get("action"));
            String before = "permit".equals(action) || UNKNOWN.equals(action) ? "" : action + " ";
            String after = UNKNOWN.equals(action) ? " (action UNKNOWN)" : "";
            List<Map<String, String>> found = entries.getOrDefault(clause.get("filter_key"), List.of());
            if (found.isEmpty()) {
                words.add(direction + before + (read(A9) ? "filter entries UNKNOWN" : "filter not read") + after);
            }
            for (Map<String, String> entry : found) words.add(direction + before + entryWords(entry) + after);
        }
        return words.isEmpty() ? "no filter read" : capped(List.copyOf(words), SHOWN_PORTS);
    }

    private static String entryWords(Map<String, String> entry) {
        String ether = known(entry.get("ether_type"));
        String protocol = known(entry.get("protocol"));
        if ("unspecified".equals(ether) && "unspecified".equals(protocol)) return "any traffic";
        if (!List.of("unspecified", "ip", "ipv4", "ipv6", UNKNOWN).contains(ether)) return ether;
        String name = switch (protocol) {
            case "1" -> "icmp";
            case "6" -> "tcp";
            case "17" -> "udp";
            case "unspecified" -> "any IP protocol";
            case UNKNOWN -> "protocol UNKNOWN";
            default -> protocol.chars().allMatch(Character::isDigit) ? "protocol " + protocol : protocol;
        };
        if ("ipv4".equals(ether) || "ipv6".equals(ether)) name = ether + " " + name;
        if (UNKNOWN.equals(ether)) name = name + " (ether type UNKNOWN)";
        boolean ported = "6".equals(protocol) || "17".equals(protocol) || "tcp".equals(protocol) || "udp".equals(protocol);
        if (!ported) return name;
        String destination = range(entry.get("destination_from"), entry.get("destination_to"));
        String source = range(entry.get("source_from"), entry.get("source_to"));
        return name + " " + (destination == null ? "any port" : destination)
                + (source == null ? "" : " (source port " + source + ")");
    }

    /** Null is any port. */
    private static String range(String from, String to) {
        String first = known(from);
        String last = known(to);
        if ("unspecified".equals(first) && "unspecified".equals(last)) return null;
        return first.equals(last) ? first : first + "-" + last;
    }

    // ---- firewall ------------------------------------------------------------------------------------------------------

    private String firewall(String contract, String contractName) {
        List<Map<String, String>> own = clauses.getOrDefault(contract, List.of());
        List<String> graphs = own.stream().filter(c -> "GRAPH".equals(c.get("kind"))).map(c -> c.get("graph_key"))
                .distinct().toList();
        if (graphs.isEmpty()) return "no service graph";
        Set<String> words = new LinkedHashSet<>();
        for (String graph : graphs) words.add(graph(contract, contractName, graph));
        Set<String> withGraph = new LinkedHashSet<>();
        own.stream().filter(c -> "GRAPH".equals(c.get("kind"))).forEach(c -> withGraph.add(c.get("subject_key")));
        boolean part = own.stream().anyMatch(c -> !withGraph.contains(c.get("subject_key")));
        return (part ? "only part of the contract: " : "") + String.join("; ", words);
    }

    private String graph(String contract, String contractName, String graph) {
        List<Map<String, String>> template = graph == null ? List.of() : nodes.getOrDefault(graph, List.of());
        if (template.isEmpty()) return "service graph, redirect UNKNOWN";
        if (template.stream().noneMatch(n -> "Redirect".equals(n.get("routing_mode")))) {
            return template.stream().allMatch(n -> "unspecified".equals(n.get("routing_mode")))
                    ? "service graph without redirect" : "service graph, redirect UNKNOWN";
        }
        String applied = !read(A14) ? " (applied state not read)" : snapshot.rows("ts_graph_node").stream()
                .anyMatch(n -> A14.name().equals(n.get("request_id")) && graph.equals(n.get("graph_key"))
                        && contract.equals(n.get("contract_key")) && "applied".equals(n.get("rendered_state")))
                        ? "" : " (not reported as applied)";
        String graphName = template.get(0).get("graph_name_key");
        Set<String> consumer = new LinkedHashSet<>();
        Set<String> provider = new LinkedHashSet<>();
        for (Map<String, String> selection : snapshot.rows("ts_device_selection")) {
            // Exact names only: a selector that is unknown or a wildcard gives no address.
            if (contractName == null || graphName == null || !contractName.equals(selection.get("contract_name_key"))
                    || !graphName.equals(selection.get("graph_name_key")) || selection.get("redirect_policy_key") == null) {
                continue;
            }
            Set<String> side = "consumer".equals(selection.get("connector")) ? consumer
                    : "provider".equals(selection.get("connector")) ? provider : null;
            if (side == null) continue;
            snapshot.rows("ts_address_set").stream()
                    .filter(a -> "PBR_DESTINATION".equals(a.get("set_kind"))
                            && !TopologyRow.RedirectDestination.unspecified(a.get("address"))
                            && selection.get("redirect_policy_key").equals(a.get("set_key")))
                    .forEach(a -> side.add(values.address(a.get("address"))));
        }
        if (consumer.isEmpty() && provider.isEmpty()) return "yes, redirected; address UNKNOWN" + applied;
        String where = consumer.equals(provider) ? "to " + capped(List.copyOf(consumer), SHOWN)
                : "consumer side to " + sideWords(consumer) + ", provider side to " + sideWords(provider);
        return "yes, redirected " + where + applied;
    }

    private static String sideWords(Set<String> addresses) {
        return addresses.isEmpty() ? "UNKNOWN" : capped(List.copyOf(addresses), SHOWN);
    }

    // ---- groups without a contract -------------------------------------------------------------------------------------

    private Map<String, Object> loneTable(Set<String> found, int offset, int limit) {
        Set<String> related = new LinkedHashSet<>();
        snapshot.rows("ts_contract_relation").forEach(r -> related.add(r.get("group_key")));
        Set<String> wideVrfs = new LinkedHashSet<>();
        groups.values().stream().filter(g -> g.vrfWide() && related.contains(g.key())).forEach(g -> wideVrfs.add(g.vrfKey()));
        List<Group> lone = groups.values().stream().filter(g -> !g.vrfWide() && !related.contains(g.key()))
                .sorted(Comparator.comparing(Group::name)).toList();
        List<Supplier<Map<String, Object>>> rows = lone.stream()
                .filter(g -> found == null || found.contains(g.key()))
                .<Supplier<Map<String, Object>>>map(g -> () -> loneRow(g, wideVrfs)).toList();
        Request own = read(A3) || !read(A5) ? A3 : A5;
        return page("aci_groups_without_contract", "Groups with no contract read", LONE_COLUMNS, own, GROUP_CLASSES, rows,
                lone.size(), offset, limit);
    }

    private Map<String, Object> loneRow(Group group, Set<String> wideVrfs) {
        Map<String, String> vrf = group.vrfKey() == null ? null : objects.get(group.vrfKey());
        String wide = group.vrfKey() != null && wideVrfs.contains(group.vrfKey()) ? "yes, its VRF has contracts (vzAny)"
                : group.vrfKey() == null || !read(A10) ? UNKNOWN : "none read";
        return row("group", group.name(), "vrf", vrf == null ? UNKNOWN : known(vrf.get("label")),
                "networks", networkWords(group), "relation", "no contract read", "vrf_wide", wide,
                "enforcement", vrf == null ? UNKNOWN : known(vrf.get("enforcement")));
    }

    // ---- shared --------------------------------------------------------------------------------------------------------

    /** The same shape as a device table; {@code total} counts the rows before the address search. */
    private Map<String, Object> page(String key, String title, List<DeviceTable.Column> columns, Request needed,
            List<Request> shown, List<Supplier<Map<String, Object>>> rows, int total, int offset, int limit) {
        String note = String.join(" ", shown.stream()
                .map(r -> TopologyDeviceTables.note(snapshot, lastOutcomes, r)).filter(Objects::nonNull).toList());
        note = note.isEmpty() ? null : note;
        if (!read(needed)) return DeviceTable.notRead(key, title, columns, note).page(null, 0, limit);
        Instant oldest = shown.stream().map(r -> snapshot.classes().get(r)).filter(Objects::nonNull).map(ClassRead::readAt)
                .min(Instant::compareTo).orElseThrow();
        Map<String, Object> view = DeviceTable.of(key, title, columns, oldest, 0, note, rows).page(null, offset, limit);
        view.put("total", total);
        return view;
    }

    private boolean read(Request request) {
        return snapshot.classes().containsKey(request);
    }

    private static Map<String, List<Map<String, String>>> grouped(List<Map<String, String>> rows, String column) {
        Map<String, List<Map<String, String>>> out = new HashMap<>();
        for (Map<String, String> r : rows) out.computeIfAbsent(r.get(column), k -> new ArrayList<>()).add(r);
        return out;
    }

    private static String capped(List<String> words, int shown) {
        if (words.size() <= shown) return String.join(", ", words);
        return String.join(", ", words.subList(0, shown)) + " +" + (words.size() - shown) + " more";
    }

    private static String known(String value) {
        return value == null || "unknown".equals(value) ? UNKNOWN : value;
    }
}
