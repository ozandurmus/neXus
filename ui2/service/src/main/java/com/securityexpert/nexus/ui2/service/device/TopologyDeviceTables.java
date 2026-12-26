package com.securityexpert.nexus.ui2.service.device;

import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A1;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A10;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A13;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A2;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A3;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A4;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A5;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A7;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A8;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.A9;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N11a;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N11b;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N12a;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N12b;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N12c;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N12d;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N13a;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N13b;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N5;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N6;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N7;
import static com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.N9;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.col;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.row;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;

/**
 * The tables of a Cisco ACI APIC, a NetScaler and an F5, from the topology source storage (V439). Names are the stored
 * pseudonym labels (contract section 6.2: raw names are not stored), for every viewer. Nothing is stored for an F5 yet, so
 * all its tables are not read.
 */
final class TopologyDeviceTables {

    /** What each data request holds, in words. */
    static final Map<Request, String> PARTS = Map.ofEntries(Map.entry(Request.S1, "software version"),
            Map.entry(Request.S2, "partitions"), Map.entry(Request.S3, "route domains"),
            Map.entry(Request.S4, "self addresses"), Map.entry(Request.S5, "configured routes"),
            Map.entry(Request.S6, "route table"), Map.entry(Request.S7, "virtual servers"), Map.entry(Request.S8, "pools"),
            Map.entry(Request.S9, "source address pools"), Map.entry(Request.S10, "source translation addresses"),
            Map.entry(A1, "VRFs"), Map.entry(A2, "bridge domains"),
            Map.entry(A3, "endpoint groups"), Map.entry(A4, "L3Outs"), Map.entry(A5, "external networks"),
            Map.entry(Request.A6, "L3Out interface addresses"), Map.entry(A7, "static routes"), Map.entry(A8, "contracts"),
            Map.entry(A9, "filters"), Map.entry(A10, "VRF-wide contracts (vzAny)"),
            Map.entry(Request.A11, "service graph templates"), Map.entry(Request.A12, "device selection"),
            Map.entry(A13, "redirect policies"), Map.entry(Request.A14, "rendered service graphs"),
            Map.entry(Request.N15, "forwarding modes"), Map.entry(N5, "own addresses"), Map.entry(N6, "VLAN bindings"),
            Map.entry(N7, "routes"), Map.entry(N9, "load balancing virtual servers"),
            Map.entry(N11a, "service group bindings"), Map.entry(N11b, "service bindings"),
            Map.entry(N12a, "service groups"), Map.entry(N12b, "service group members"), Map.entry(N12c, "services"),
            Map.entry(N12d, "servers"), Map.entry(N13a, "content switching virtual servers"),
            Map.entry(N13b, "content switching bindings"));

    private static final String NOT_READ = "not read";
    private static final String UNKNOWN = "UNKNOWN";
    private static final String F5_NEVER = "Not read: this unit has not been read yet.";
    private static final String F5_STORED = "Stored by the last read; this table is not built for an F5 yet.";

    private final Snapshot snapshot;
    private final Map<Request, Outcome> lastOutcomes;
    private final DeviceValues values;

    private TopologyDeviceTables(Snapshot snapshot, Map<Request, Outcome> lastOutcomes, DeviceValues values) {
        this.snapshot = snapshot;
        this.lastOutcomes = lastOutcomes;
        this.values = values;
        snapshot.rows("ts_aci_subnet").forEach(r -> values.register(r.get("network")));
        snapshot.rows("ts_address").forEach(r -> values.register(r.get("address")));
        snapshot.rows("ts_route").forEach(r -> values.register(r.get("destination")));
    }

    static List<DeviceTable> aci(Snapshot snapshot, Map<Request, Outcome> lastOutcomes, DeviceValues values) {
        return new TopologyDeviceTables(snapshot, lastOutcomes, values).aciTables();
    }

    static List<DeviceTable> loadBalancer(Snapshot snapshot, Map<Request, Outcome> lastOutcomes, DeviceValues values) {
        return new TopologyDeviceTables(snapshot, lastOutcomes, values).loadBalancerTables();
    }

    /** The F5 status view is a later lane: no table shows rows, and the note says whether a read stored any. */
    static List<DeviceTable> f5(boolean stored) {
        String note = stored ? F5_STORED : F5_NEVER;
        return List.of(
                DeviceTable.notRead("virtual_servers", "Virtual servers", virtualServerColumns(), note),
                DeviceTable.notRead("own_addresses", "Own addresses", ownAddressColumns(), note),
                DeviceTable.notRead("routes", "Routes", routeColumns(), note),
                DeviceTable.notRead("translation_pools", "Address translation pools", poolColumns(), note));
    }

    // ---- ACI -----------------------------------------------------------------------------------------------------------

    private List<DeviceTable> aciTables() {
        Map<String, Map<String, String>> objects = byKey("ts_aci_object", "object_key");
        Map<String, Map<String, String>> contracts = byKey("ts_contract", "contract_key");
        Map<String, List<Map<String, String>>> subnets = grouped(snapshot.rows("ts_aci_subnet"), "owner_key");
        Map<String, List<Map<String, String>>> relations = grouped(snapshot.rows("ts_contract_relation"), "group_key");

        Function<Map<String, String>, String> vrfOfL3Out = l3out -> l3out == null ? null
                : reference(objects, l3out.get("parent_key"), A1, "label");

        List<DeviceTable> tables = new ArrayList<>();
        tables.add(table("vrfs", "VRFs", List.of(col("tenant", "Tenant"), col("name", "VRF"), col("enforcement", "Enforcement")),
                List.of(A1), rowsOf("ts_aci_object", A1),
                r -> row("tenant", known(r.get("tenant_label")), "name", known(r.get("label")),
                        "enforcement", known(r.get("enforcement")))));

        tables.add(table("bridge_domains", "Bridge domains and their networks",
                List.of(col("tenant", "Tenant"), col("name", "Bridge domain"), col("vrf", "VRF"),
                        col("routing", "Unicast routing"), col("networks", "Networks (gateway)")),
                List.of(A2), kind(rowsOf("ts_aci_object", A2), "BD"),
                r -> row("tenant", known(r.get("tenant_label")), "name", known(r.get("label")),
                        "vrf", reference(objects, r.get("parent_key"), A1, "label"),
                        "routing", yesNo(r.get("unicast_routing")),
                        "networks", networks(subnets.get(r.get("object_key"))))));

        tables.add(table("external_networks", "External networks",
                List.of(col("tenant", "Tenant"), col("name", "External network"), col("l3out", "L3Out"), col("vrf", "VRF"),
                        col("prefixes", "Prefixes"), col("gives", "Gives contracts"), col("uses", "Uses contracts")),
                List.of(A5), kind(rowsOf("ts_aci_object", A5), "EXTERNAL_EPG"),
                r -> {
                    Map<String, String> l3out = r.get("parent_key") == null ? null : objects.get(r.get("parent_key"));
                    return row("tenant", known(r.get("tenant_label")), "name", known(r.get("label")),
                            "l3out", reference(objects, r.get("parent_key"), A4, "label"),
                            "vrf", l3out == null ? (read(A4) ? UNKNOWN : NOT_READ) : vrfOfL3Out.apply(l3out),
                            "prefixes", networks(subnets.get(r.get("object_key"))),
                            "gives", contractNames(relations.get(r.get("object_key")), "PROVIDES", contracts),
                            "uses", contractNames(relations.get(r.get("object_key")), "CONSUMES", contracts));
                }));

        tables.add(table("static_routes", "Static routes",
                List.of(col("vrf", "VRF"), col("l3out", "L3Out"), col("destination", "Destination"),
                        col("next_hop_kind", "Next-hop type"), col("next_hop", "Next hop")),
                List.of(A7), rowsOf("ts_route", A7),
                r -> {
                    Map<String, String> l3out = r.get("owner_key") == null ? null : objects.get(r.get("owner_key"));
                    return row("vrf", l3out == null ? (read(A4) ? UNKNOWN : NOT_READ) : vrfOfL3Out.apply(l3out),
                            "l3out", reference(objects, r.get("owner_key"), A4, "label"),
                            "destination", values.address(r.get("destination")),
                            "next_hop_kind", nextHopWords(r.get("next_hop_kind")),
                            "next_hop", values.address(r.get("next_hop")));
                }));

        List<Map<String, String>> groups = new ArrayList<>(kind(rowsOf("ts_aci_object", A3), "EPG"));
        groups.addAll(kind(rowsOf("ts_aci_object", A10), "VZANY"));
        tables.add(table("endpoint_groups", "Endpoint groups and their contracts",
                List.of(col("tenant", "Tenant"), col("name", "Endpoint group"), col("bridge_domain", "Bridge domain"),
                        col("gives", "Gives contracts"), col("uses", "Uses contracts")),
                List.of(A3, A10), groups,
                r -> {
                    boolean wholeVrf = "VZANY".equals(r.get("kind"));
                    return row("tenant", known(r.get("tenant_label")),
                            "name", wholeVrf ? "all groups of " + reference(objects, r.get("parent_key"), A1, "label")
                                    : known(r.get("label")),
                            "bridge_domain", wholeVrf ? null : reference(objects, r.get("parent_key"), A2, "label"),
                            "gives", contractNames(relations.get(r.get("object_key")), "PROVIDES", contracts),
                            "uses", contractNames(relations.get(r.get("object_key")), "CONSUMES", contracts));
                }));

        tables.add(contractTable());
        tables.add(redirectTable());
        return tables;
    }

    /** One row per contract, filter and filter entry; a contract without a filter has one row. */
    private DeviceTable contractTable() {
        Map<String, List<Map<String, String>>> clauses = grouped(snapshot.rows("ts_contract_clause"), "contract_key");
        Map<String, List<Map<String, String>>> entries = grouped(snapshot.rows("ts_filter_entry"), "filter_key");
        record Line(Map<String, String> contract, Map<String, String> clause, Map<String, String> entry, boolean graph) {
        }
        List<Line> lines = new ArrayList<>();
        for (Map<String, String> contract : snapshot.rows("ts_contract")) {
            List<Map<String, String>> own = clauses.getOrDefault(contract.get("contract_key"), List.of());
            boolean graph = own.stream().anyMatch(c -> "GRAPH".equals(c.get("kind")));
            List<Map<String, String>> filters = own.stream().filter(c -> "FILTER".equals(c.get("kind"))).toList();
            if (filters.isEmpty()) lines.add(new Line(contract, null, null, graph));
            for (Map<String, String> clause : filters) {
                List<Map<String, String>> found = entries.getOrDefault(clause.get("filter_key"), List.of());
                if (found.isEmpty()) lines.add(new Line(contract, clause, null, graph));
                for (Map<String, String> entry : found) lines.add(new Line(contract, clause, entry, graph));
            }
        }
        String missing = read(A9) ? UNKNOWN : NOT_READ;
        return table("contracts", "Contracts and their filters",
                List.of(col("tenant", "Tenant"), col("name", "Contract"), col("scope", "Scope"), col("direction", "Direction"),
                        col("action", "Action"), col("ether_type", "Ether type"), col("protocol", "Protocol"),
                        col("destination_ports", "Destination ports"), col("source_ports", "Source ports"),
                        col("redirected", "Service graph")),
                List.of(A8), List.of(A9), lines,
                line -> row("tenant", known(line.contract().get("tenant_label")), "name", known(line.contract().get("label")),
                        "scope", known(line.contract().get("scope")),
                        "direction", line.clause() == null ? "no filter" : directionWords(line.clause().get("direction")),
                        "action", line.clause() == null ? null : known(line.clause().get("action")),
                        "ether_type", line.clause() == null ? null
                                : line.entry() == null ? missing : known(line.entry().get("ether_type")),
                        "protocol", line.clause() == null ? null
                                : line.entry() == null ? missing : known(line.entry().get("protocol")),
                        "destination_ports", line.clause() == null ? null : line.entry() == null ? missing
                                : ports(line.entry().get("destination_from"), line.entry().get("destination_to")),
                        "source_ports", line.clause() == null ? null : line.entry() == null ? missing
                                : ports(line.entry().get("source_from"), line.entry().get("source_to")),
                        "redirected", line.graph() ? "yes" : "no"));
    }

    private DeviceTable redirectTable() {
        Map<String, List<Map<String, String>>> destinations = grouped(snapshot.rows("ts_address_set").stream()
                .filter(r -> "PBR_DESTINATION".equals(r.get("set_kind"))
                        && !TopologyRow.RedirectDestination.unspecified(r.get("address"))).toList(), "set_key");
        return table("redirects", "Redirects",
                List.of(col("name", "Redirect policy"), col("type", "Destination type"), col("destinations", "Destinations"),
                        col("hashing", "Hashing"), col("resilient", "Resilient hash"), col("threshold", "Threshold"),
                        col("down_action", "When down")),
                List.of(A13), rowsOf("ts_redirect_policy", A13),
                r -> row("name", known(r.get("label")), "type", known(r.get("destination_type")),
                        "destinations", String.join(", ", destinations.getOrDefault(r.get("policy_key"), List.of()).stream()
                                .map(d -> values.address(d.get("address"))).toList()),
                        "hashing", known(r.get("hashing")), "resilient", yesNo(r.get("resilient_hash")),
                        "threshold", yesNo(r.get("threshold_enabled")), "down_action", known(r.get("down_action"))));
    }

    // ---- NetScaler -----------------------------------------------------------------------------------------------------

    private static List<DeviceTable.Column> virtualServerColumns() {
        return List.of(col("name", "Virtual server"), col("kind", "Kind"), col("address", "Address"), col("port", "Port"),
                col("protocol", "Protocol"), col("state", "Configured state"));
    }

    private static List<DeviceTable.Column> ownAddressColumns() {
        return List.of(col("address", "Address"), col("role", "Role"), col("traffic_domain", "Traffic domain"),
                col("vlan", "VLAN"));
    }

    private static List<DeviceTable.Column> routeColumns() {
        return List.of(col("destination", "Destination"), col("next_hop_kind", "Next-hop type"), col("next_hop", "Next hop"),
                col("vlan", "VLAN"), col("traffic_domain", "Traffic domain"));
    }

    private static List<DeviceTable.Column> poolColumns() {
        return List.of(col("traffic_domain", "Traffic domain"), col("address", "Source address"));
    }

    private List<DeviceTable> loadBalancerTables() {
        List<Map<String, String>> servers = new ArrayList<>(rowsOf("ts_virtual_server", N9));
        servers.addAll(rowsOf("ts_virtual_server", N13a));
        List<DeviceTable> tables = new ArrayList<>();
        tables.add(virtualServerTable(servers));

        List<Map<String, String>> own = new ArrayList<>(rowsOf("ts_address", N5));
        own.addAll(rowsOf("ts_address", N6));
        tables.add(table("own_addresses", "Own addresses", ownAddressColumns(), List.of(N5, N6), own,
                r -> row("address", values.address(r.get("address")), "role", roleWords(r.get("role")),
                        "traffic_domain", r.get("td"), "vlan", r.get("vlan_id"))));
        tables.add(table("routes", "Routes", routeColumns(), List.of(N7), rowsOf("ts_route", N7),
                r -> row("destination", values.address(r.get("destination")),
                        "next_hop_kind", nextHopWords(r.get("next_hop_kind")), "next_hop", values.address(r.get("next_hop")),
                        "vlan", r.get("vlan_id"), "traffic_domain", r.get("td"))));
        tables.add(table("translation_pools", "Address translation pools", poolColumns(), List.of(N5),
                snapshot.rows("ts_address_set").stream().filter(r -> "LB_SNIP".equals(r.get("set_kind"))).toList(),
                r -> row("traffic_domain", r.get("td"), "address", values.address(r.get("address")))));
        return tables;
    }

    private DeviceTable virtualServerTable(List<Map<String, String>> servers) {
        Map<String, List<Map<String, String>>> bindings = grouped(snapshot.rows("ts_binding"), "server_key");
        Map<String, Map<String, String>> groups = byKey("ts_backend_group", "group_key");
        Map<String, Map<String, String>> serverByKey = byKey("ts_virtual_server", "server_key");
        Map<String, List<Map<String, String>>> members = grouped(snapshot.rows("ts_backend").stream()
                .filter(r -> "MEMBER".equals(r.get("entry_kind"))).toList(), "group_key");
        Map<String, Map<String, String>> realServers = new HashMap<>();
        snapshot.rows("ts_backend").stream().filter(r -> "SERVER".equals(r.get("entry_kind")))
                .forEach(r -> realServers.put(r.get("real_server_key"), r));

        Function<Map<String, String>, Map<String, Object>> toRow = server -> {
            Map<String, Object> view = row("name", known(server.get("label")),
                    "kind", "CS".equals(server.get("kind")) ? "content switching" : "load balancing",
                    "address", serverAddress(server), "port", server.get("port"),
                    "protocol", known(server.get("service_type")), "state", stateWords(server.get("enabled")));
            List<Map<String, Object>> children = new ArrayList<>();
            for (Map<String, String> binding : bindings.getOrDefault(server.get("server_key"), List.of())) {
                String target = binding.get("target_key");
                if ("LB_SERVER".equals(binding.get("target_kind"))) {
                    Map<String, String> lb = serverByKey.get(target);
                    children.add(row("pool", lb == null ? (read(N9) ? UNKNOWN : NOT_READ) : known(lb.get("label")),
                            "via", "load balancing server", "address", lb == null ? null : serverAddress(lb),
                            "port", lb == null ? null : lb.get("port")));
                    continue;
                }
                boolean service = "SERVICE".equals(binding.get("target_kind"));
                Request groupClass = service ? N12c : N12a;
                Request memberClass = service ? N12c : N12b;
                Map<String, String> group = groups.get(target);
                String pool = group == null ? (read(groupClass) ? UNKNOWN : NOT_READ) : known(group.get("label"));
                String via = service ? "service" : "service group";
                List<Map<String, String>> found = members.getOrDefault(target, List.of());
                if (found.isEmpty()) {
                    children.add(row("pool", pool, "via", via,
                            "address", read(memberClass) ? "no member returned" : NOT_READ, "port", null));
                }
                for (Map<String, String> member : found) {
                    children.add(row("pool", pool, "via", via, "address", memberAddress(member, realServers),
                            "port", member.get("port")));
                }
            }
            List<Request> needed = "CS".equals(server.get("kind")) ? List.of(N13b) : List.of(N11a, N11b);
            String unread = String.join(", ", needed.stream().filter(r -> !read(r)).map(PARTS::get).toList());
            view.put("children", children);
            view.put("children_note", unread.isEmpty() ? null : "Not read: " + unread + ".");
            return view;
        };
        DeviceTable base = table("virtual_servers", "Virtual servers", virtualServerColumns(), List.of(N9, N13a), servers, toRow);
        return new DeviceTable(base.key(), base.title(), base.columns(),
                List.of(col("pool", "Pool or service"), col("via", "Bound as"), col("address", "Real server"), col("port", "Port")),
                base.readAt(), base.skipped(), base.note(), base.rows(), true);
    }

    private String serverAddress(Map<String, String> server) {
        String address = server.get("address");
        if (address != null) return values.address(address);
        String pattern = server.get("ip_pattern");
        if (pattern == null) return null;
        String mask = server.get("ip_mask");
        return values.address(pattern) + (mask == null ? "" : " mask " + mask);
    }

    private String memberAddress(Map<String, String> member, Map<String, Map<String, String>> realServers) {
        if (member.get("address") != null) return values.address(member.get("address"));
        Map<String, String> server = member.get("real_server_key") == null ? null
                : realServers.get(member.get("real_server_key"));
        if (server == null) return read(N12d) ? UNKNOWN : NOT_READ;
        if ("yes".equals(server.get("dns_named"))) return "server named by DNS";
        return server.get("address") == null ? UNKNOWN : values.address(server.get("address"));
    }

    // ---- shared --------------------------------------------------------------------------------------------------------

    private boolean read(Request request) {
        return snapshot.classes().containsKey(request);
    }

    private <T> DeviceTable table(String key, String title, List<DeviceTable.Column> columns, List<Request> own,
            List<T> items, Function<T, Map<String, Object>> toRow) {
        return table(key, title, columns, own, List.of(), items, toRow);
    }

    /**
     * @param own    the classes the rows come from: the table is read when one of them was
     * @param joined classes that only fill cells; they are named in the note when not read
     */
    private <T> DeviceTable table(String key, String title, List<DeviceTable.Column> columns, List<Request> own,
            List<Request> joined, List<T> items, Function<T, Map<String, Object>> toRow) {
        List<String> notes = new ArrayList<>();
        for (Request request : java.util.stream.Stream.concat(own.stream(), joined.stream()).toList()) {
            String note = note(request);
            if (note != null) notes.add(note);
        }
        String note = notes.isEmpty() ? null : String.join(" ", notes);
        Instant oldest = own.stream().map(r -> snapshot.classes().get(r)).filter(Objects::nonNull).map(ClassRead::readAt)
                .min(Instant::compareTo).orElse(null);
        if (oldest == null) return DeviceTable.notRead(key, title, columns, note);
        List<Supplier<Map<String, Object>>> rows = items.stream()
                .<Supplier<Map<String, Object>>>map(item -> () -> toRow.apply(item)).toList();
        return DeviceTable.of(key, title, columns, oldest, 0, note, rows);
    }

    private String note(Request request) {
        return note(snapshot, lastOutcomes, request);
    }

    /** What the reader must know about one class; null when it was read and the last run did not miss it. */
    static String note(Snapshot snapshot, Map<Request, Outcome> lastOutcomes, Request request) {
        boolean read = snapshot.classes().containsKey(request);
        Outcome outcome = lastOutcomes.get(request);
        boolean missed = outcome != null && outcome != Outcome.OK;
        String why = !missed ? null : outcome == Outcome.NO_OBJECTS_RETURNED
                ? "answered with no objects, not confirmed empty" : DeviceValues.words(outcome.name());
        String part = PARTS.get(request);
        if (!read) return "Not read: " + part + (why == null ? "." : " (" + why + ").");
        return missed ? "Not read in the last run: " + part + " (" + why + "); shown from the earlier read." : null;
    }

    private List<Map<String, String>> rowsOf(String table, Request request) {
        return snapshot.rows(table).stream().filter(r -> request.name().equals(r.get("request_id"))).toList();
    }

    private static List<Map<String, String>> kind(List<Map<String, String>> rows, String kind) {
        return rows.stream().filter(r -> kind.equals(r.get("kind"))).toList();
    }

    private Map<String, Map<String, String>> byKey(String table, String column) {
        Map<String, Map<String, String>> out = new HashMap<>();
        snapshot.rows(table).forEach(r -> out.put(r.get(column), r));
        return out;
    }

    private static Map<String, List<Map<String, String>>> grouped(List<Map<String, String>> rows, String column) {
        Map<String, List<Map<String, String>>> out = new HashMap<>();
        for (Map<String, String> r : rows) out.computeIfAbsent(r.get(column), k -> new ArrayList<>()).add(r);
        return out;
    }

    /** A column of the object a key points to; "not read" when its class never was, else UNKNOWN. */
    private String reference(Map<String, Map<String, String>> objects, String key, Request source, String column) {
        if (key == null) return UNKNOWN;
        Map<String, String> found = objects.get(key);
        if (found == null) return read(source) ? UNKNOWN : NOT_READ;
        return known(found.get(column));
    }

    private String contractNames(List<Map<String, String>> relations, String relation,
            Map<String, Map<String, String>> contracts) {
        if (relations == null) return null;
        List<String> found = relations.stream().filter(r -> relation.equals(r.get("relation")))
                .map(r -> reference(contracts, r.get("contract_key"), A8, "label")).toList();
        return found.isEmpty() ? null : String.join(", ", found);
    }

    private String networks(List<Map<String, String>> subnets) {
        if (subnets == null) return null;
        return String.join(", ", subnets.stream().map(s -> s.get("gateway") == null
                ? values.address(s.get("network"))
                : values.address(s.get("gateway")) + " (" + values.address(s.get("network")) + ")").toList());
    }

    private static String known(String value) {
        return value == null || "unknown".equals(value) ? UNKNOWN : value;
    }

    private static String yesNo(String value) {
        return "yes".equals(value) || "no".equals(value) ? value : UNKNOWN;
    }

    private static String stateWords(String enabled) {
        return "yes".equals(enabled) ? "enabled" : "no".equals(enabled) ? "disabled" : UNKNOWN;
    }

    private static String ports(String from, String to) {
        String first = known(from);
        String last = known(to);
        return first.equals(last) ? first : first + "-" + last;
    }

    private static String directionWords(String direction) {
        return switch (direction == null ? "" : direction) {
            case "BOTH" -> "both directions";
            case "IN" -> "consumer to provider";
            case "OUT" -> "provider to consumer";
            default -> UNKNOWN;
        };
    }

    private static String nextHopWords(String kind) {
        return switch (kind == null ? "" : kind) {
            case "IP" -> "address";
            case "INTERFACE" -> "interface";
            case "DISCARD" -> "discard";
            default -> UNKNOWN;
        };
    }

    private static String roleWords(String role) {
        return switch (role == null ? "" : role) {
            case "LB_SNIP" -> "own source address (SNIP)";
            case "LB_VIP" -> "virtual address (VIP)";
            case "LB_VLAN_BINDING" -> "subnet bound to a VLAN";
            default -> UNKNOWN;
        };
    }
}
