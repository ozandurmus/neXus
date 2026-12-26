package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassCount;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The stored facts of the regular APIC read (V439) as topology input. Each class keeps the rows of its last complete
 * read; a fabric whose VRFs were never read is not a source at all. A class never read is not an empty class: routes of
 * a VRF then forward on connected networks only, and a redirect cannot be ruled out.
 */
public final class StoredFabricTopologySource implements FabricTopologySource {

    static final String VENDOR = "cisco_apic";
    private static final List<Request> ROUTING = List.of(Request.A2, Request.A4, Request.A5, Request.A6, Request.A7);
    private static final List<Request> REDIRECT = List.of(Request.A2, Request.A3, Request.A5, Request.A8, Request.A9,
            Request.A10, Request.A11, Request.A12, Request.A13, Request.A14);

    private final DeviceRepository devices;
    private final DeviceDeclaredNameRepository declaredNames;
    private final TopologySourceRepository sources;
    private final boolean contracts;

    public StoredFabricTopologySource(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            TopologySourceRepository sources) {
        this(devices, declaredNames, sources, false);
    }

    /** {@code contracts}: the contract evaluation setting; off adds nothing to the facts or the stamp. */
    public StoredFabricTopologySource(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            TopologySourceRepository sources, boolean contracts) {
        this.contracts = contracts;
        this.devices = Objects.requireNonNull(devices, "devices");
        this.declaredNames = Objects.requireNonNull(declaredNames, "declaredNames");
        this.sources = Objects.requireNonNull(sources, "sources");
    }

    @Override
    public Map<String, String> stamps() {
        Map<String, String> out = new LinkedHashMap<>();
        for (DeviceSummaryRecord device : apics()) {
            Map<Request, Instant> read = sources.classCounts(device.deviceId()).stream()
                    .collect(Collectors.toMap(ClassCount::request, ClassCount::readAt));
            if (read.containsKey(Request.A1)) {
                out.put(device.deviceId(), stamp(read) + runStamp(latestFinishedRun(device.deviceId())));
            }
        }
        return out;
    }

    @Override
    public List<FabricModel.Facts> load() {
        var declared = declaredNames.findAll();
        List<FabricModel.Facts> out = new ArrayList<>();
        for (DeviceSummaryRecord device : apics()) {
            Snapshot snapshot = sources.read(device.deviceId());
            if (!snapshot.classes().containsKey(Request.A1)) {
                continue;
            }
            // The name the device list shows, so that the response masks it the same way.
            Optional<String> name = device.observedHostname().or(() -> Optional.ofNullable(declared.get(device.deviceId()))
                    .map(d -> d.name()));
            out.add(facts(device.deviceId(), name, snapshot, contracts,
                    latestFinishedRun(device.deviceId()).orElse(null)));
        }
        return out;
    }

    private List<DeviceSummaryRecord> apics() {
        return devices.listGeneric().stream()
                .filter(d -> VENDOR.equals(d.vendorHint()))
                .filter(d -> d.enrollmentState() != DeviceEnrollmentState.DRAFT)
                .limit(TopologyService.MAX_DEVICES)
                .toList();
    }

    private Optional<String> latestFinishedRun(String deviceId) {
        return contracts ? sources.latestFinishedRun(deviceId).map(TopologySourceRepository.Run::runId) : Optional.empty();
    }

    /** A later run that stored nothing still makes the stored classes old: the build must see it. */
    private static String runStamp(Optional<String> run) {
        return run.map(id -> "|run@" + id).orElse("");
    }

    private static String stamp(Map<Request, Instant> read) {
        return read.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .map(e -> e.getKey().name() + "@" + e.getValue()).collect(Collectors.joining("|"));
    }

    // ---- rows to facts ----------------------------------------------------------------------------------------------

    static FabricModel.Facts facts(String deviceId, Optional<String> name, Snapshot s) {
        return facts(deviceId, name, s, false, null);
    }

    static FabricModel.Facts facts(String deviceId, Optional<String> name, Snapshot s, boolean contractsOn,
            String latestRunId) {
        Set<Request> read = s.classes().keySet();
        boolean routesRead = read.containsAll(ROUTING);

        // Objects by key.
        Map<String, Map<String, String>> vrfs = new LinkedHashMap<>();
        Map<String, Map<String, String>> bridgeDomains = new LinkedHashMap<>();
        Map<String, Map<String, String>> l3Outs = new LinkedHashMap<>();
        Map<String, Map<String, String>> epgs = new LinkedHashMap<>();
        Map<String, Map<String, String>> externals = new LinkedHashMap<>();
        Map<String, Map<String, String>> wide = new LinkedHashMap<>();
        for (Map<String, String> row : s.rows("ts_aci_object")) {
            Map<String, Map<String, String>> into = switch (row.get("kind")) {
                case "VRF" -> vrfs;
                case "BD" -> bridgeDomains;
                case "L3OUT" -> l3Outs;
                case "EPG" -> epgs;
                case "EXTERNAL_EPG" -> externals;
                default -> wide;
            };
            into.put(row.get("object_key"), row);
        }

        Map<String, List<String>> bdNetworks = new LinkedHashMap<>();
        Map<String, List<String>> epgNetworks = new LinkedHashMap<>();
        Map<String, List<String>> externalNetworks = new LinkedHashMap<>();
        Map<String, List<FabricModel.Gateway>> gateways = new LinkedHashMap<>();
        Map<String, List<String>> learned = new LinkedHashMap<>();
        Map<String, List<String>> shared = new LinkedHashMap<>();
        List<FabricModel.ExternalPrefix> externalPrefixes = new ArrayList<>();
        boolean incomplete = !routesRead;
        for (Map<String, String> row : s.rows("ts_aci_subnet")) {
            String owner = row.get("owner_key");
            String network = row.get("network");
            String flags = String.valueOf(row.get("scope_flags"));
            if ("EXTERNAL_EPG".equals(row.get("owner_kind"))) {
                Map<String, String> external = externals.get(owner);
                String vrf = external == null ? null : parent(l3Outs, external.get("parent_key"));
                // A prefix that classifies or imports says a network lies behind the L3Out; export-only says nothing.
                if (has(flags, "import-security") || has(flags, "shared-security") || has(flags, "UNKNOWN")) {
                    externalNetworks.computeIfAbsent(owner, k -> new ArrayList<>()).add(network);
                }
                if (has(flags, "import-security") || has(flags, "UNKNOWN")) {
                    externalPrefixes.add(new FabricModel.ExternalPrefix(owner, network, has(flags, "UNKNOWN")));
                }
                if (vrf != null && (has(flags, "import-security") || has(flags, "import-rtctrl")
                        || has(flags, "shared-security") || has(flags, "UNKNOWN"))) {
                    learned.computeIfAbsent(vrf, k -> new ArrayList<>()).add(network);
                }
                continue;
            }
            boolean ofEpg = "EPG".equals(row.get("owner_kind"));
            String bd = ofEpg ? parent(epgs, owner) : owner;
            (ofEpg ? epgNetworks : bdNetworks).computeIfAbsent(owner, k -> new ArrayList<>()).add(network);
            Map<String, String> domain = bd == null ? null : bridgeDomains.get(bd);
            String vrf = domain == null ? null : domain.get("parent_key");
            if (vrf == null || row.get("gateway") == null) {
                incomplete = true;
                continue;
            }
            if (has(flags, "shared")) {
                shared.computeIfAbsent(vrf, k -> new ArrayList<>()).add(network);
            }
            String routed = String.valueOf(domain.get("unicast_routing"));
            incomplete |= !"yes".equals(routed) && !"no".equals(routed);
            gateways.computeIfAbsent(vrf, k -> new ArrayList<>())
                    .add(new FabricModel.Gateway(domain.get("label"), row.get("gateway"), network, routed));
        }

        Map<String, List<FabricModel.L3OutAddress>> addresses = new LinkedHashMap<>();
        for (Map<String, String> row : s.rows("ts_address")) {
            if (!"ACI_L3OUT_IF".equals(row.get("role"))) {
                continue;
            }
            Map<String, String> out = row.get("owner_key") == null ? null : l3Outs.get(row.get("owner_key"));
            if (out == null || out.get("parent_key") == null) {
                incomplete = true;
                continue;
            }
            addresses.computeIfAbsent(out.get("parent_key"), k -> new ArrayList<>())
                    .add(new FabricModel.L3OutAddress(out.get("label"), row.get("address")));
        }

        Map<String, List<FabricModel.StaticRoute>> statics = new LinkedHashMap<>();
        for (Map<String, String> row : s.rows("ts_route")) {
            Map<String, String> out = row.get("owner_key") == null ? null : l3Outs.get(row.get("owner_key"));
            if (out == null || out.get("parent_key") == null) {
                incomplete = true;
                continue;
            }
            statics.computeIfAbsent(out.get("parent_key"), k -> new ArrayList<>()).add(new FabricModel.StaticRoute(
                    out.get("label"), row.get("destination"), row.get("next_hop_kind"), row.get("next_hop")));
        }

        List<FabricModel.Vrf> built = new ArrayList<>();
        vrfs.forEach((key, row) -> {
            Set<String> elsewhere = new LinkedHashSet<>();
            shared.forEach((other, networks) -> {
                if (!other.equals(key)) {
                    elsewhere.addAll(networks);
                }
            });
            built.add(new FabricModel.Vrf(key, row.get("label"), String.valueOf(row.get("enforcement")), gateways.getOrDefault(key, List.of()),
                    addresses.getOrDefault(key, List.of()), statics.getOrDefault(key, List.of()),
                    learned.getOrDefault(key, List.of()).stream().distinct().toList(), List.copyOf(elsewhere), routesRead));
        });

        Instant oldest = s.classes().values().stream().map(TopologySourceRepository.ClassRead::readAt)
                .min(Instant::compareTo).orElseThrow();
        Set<TopologyGraph.NodeFlag> flags = EnumSet.noneOf(TopologyGraph.NodeFlag.class);
        if (incomplete) {
            flags.add(TopologyGraph.NodeFlag.FABRIC_EVIDENCE_INCOMPLETE);
        }

        // ---- policy ----
        List<FabricModel.Group> groups = new ArrayList<>();
        epgs.forEach((key, row) -> {
            String bd = row.get("parent_key");
            Map<String, String> domain = bd == null ? null : bridgeDomains.get(bd);
            if (domain == null || domain.get("parent_key") == null) {
                return;
            }
            List<String> networks = new ArrayList<>(bdNetworks.getOrDefault(bd, List.of()));
            networks.addAll(epgNetworks.getOrDefault(key, List.of()));
            groups.add(new FabricModel.Group(key, FabricModel.GroupKind.EPG, domain.get("parent_key"),
                    preferred(row), networks, row.get("tenant_key"), row.get("enforcement")));
        });
        externals.forEach((key, row) -> {
            String vrf = parent(l3Outs, row.get("parent_key"));
            if (vrf != null) {
                groups.add(new FabricModel.Group(key, FabricModel.GroupKind.EXTERNAL_EPG, vrf, preferred(row),
                        externalNetworks.getOrDefault(key, List.of()), row.get("tenant_key"), row.get("enforcement")));
            }
        });
        wide.forEach((key, row) -> {
            if (row.get("parent_key") != null) {
                groups.add(new FabricModel.Group(key, FabricModel.GroupKind.VZANY, row.get("parent_key"),
                        preferred(row), List.of()));
            }
        });
        List<FabricModel.Relation> relations = s.rows("ts_contract_relation").stream()
                .map(r -> new FabricModel.Relation(r.get("group_key"), "PROVIDES".equals(r.get("relation")),
                        r.get("contract_key")))
                .toList();
        Map<String, FabricModel.Contract> contracts = new LinkedHashMap<>();
        s.rows("ts_contract").forEach(r -> contracts.put(r.get("contract_key"),
                new FabricModel.Contract(r.get("name_key"), String.valueOf(r.get("scope")))));
        List<FabricModel.Clause> clauses = s.rows("ts_contract_clause").stream()
                .map(r -> new FabricModel.Clause(r.get("contract_key"), r.get("subject_key"), "GRAPH".equals(r.get("kind")),
                        r.get("direction"), r.get("filter_key"), r.get("action"), r.get("reverse_ports"),
                        r.get("graph_key"), r.get("priority_override")))
                .toList();
        Map<String, List<FabricModel.FilterEntry>> filters = new LinkedHashMap<>();
        s.rows("ts_filter_entry").forEach(r -> filters.computeIfAbsent(r.get("filter_key"), k -> new ArrayList<>())
                .add(new FabricModel.FilterEntry(r.get("ether_type"), r.get("protocol"), r.get("source_from"),
                        r.get("source_to"), r.get("destination_from"), r.get("destination_to"),
                        new FabricModel.EntryFlags(words(r.get("tcp_rules")), r.get("stateful"),
                                r.get("apply_to_fragments"), r.get("icmpv4_type"), r.get("dscp")))));

        Map<String, String> graphNames = new LinkedHashMap<>();
        Map<String, List<FabricModel.GraphNode>> graphNodes = new LinkedHashMap<>();
        List<FabricModel.Instance> instances = new ArrayList<>();
        for (Map<String, String> row : s.rows("ts_graph_node")) {
            String graph = row.get("graph_key");
            if (Request.A14.name().equals(row.get("request_id"))) {
                instances.add(new FabricModel.Instance(graph, row.get("contract_key"),
                        String.valueOf(row.get("rendered_state"))));
                continue;
            }
            if (row.get("graph_name_key") != null) {
                graphNames.put(graph, row.get("graph_name_key"));
            }
            List<FabricModel.GraphNode> nodes = graphNodes.computeIfAbsent(graph, k -> new ArrayList<>());
            if (row.get("node_key") != null) {
                nodes.add(new FabricModel.GraphNode(String.valueOf(row.get("func_type")),
                        String.valueOf(row.get("routing_mode"))));
            }
        }
        Map<String, FabricModel.Graph> graphs = new LinkedHashMap<>();
        graphNodes.forEach((key, nodes) -> graphs.put(key, new FabricModel.Graph(graphNames.get(key), nodes)));

        List<FabricModel.Selection> selections = s.rows("ts_device_selection").stream()
                .map(r -> new FabricModel.Selection(r.get("contract_name_key"), r.get("graph_name_key"), r.get("connector"),
                        r.get("redirect_policy_key")))
                .toList();
        Map<String, List<String>> destinations = new LinkedHashMap<>();
        s.rows("ts_address_set").stream().filter(r -> "PBR_DESTINATION".equals(r.get("set_kind"))
                        && !TopologyRow.RedirectDestination.unspecified(r.get("address")))
                .forEach(r -> destinations.computeIfAbsent(r.get("set_key"), k -> new ArrayList<>()).add(r.get("address")));
        Map<String, FabricModel.Redirect> redirects = new LinkedHashMap<>();
        s.rows("ts_redirect_policy").forEach(r -> redirects.put(r.get("policy_key"),
                new FabricModel.Redirect(String.valueOf(r.get("threshold_enabled")), String.valueOf(r.get("down_action")),
                        String.valueOf(r.get("destination_type")), destinations.getOrDefault(r.get("policy_key"), List.of()))));

        List<FabricModel.BridgeDomain> domains = new ArrayList<>();
        bridgeDomains.forEach((key, row) -> {
            if (row.get("parent_key") == null) {
                return;
            }
            List<String> members = epgs.keySet().stream().filter(e -> key.equals(epgs.get(e).get("parent_key"))).toList();
            List<String> networks = new ArrayList<>(bdNetworks.getOrDefault(key, List.of()));
            members.forEach(e -> networks.addAll(epgNetworks.getOrDefault(e, List.of())));
            domains.add(new FabricModel.BridgeDomain(row.get("parent_key"), networks, members));
        });
        var addressing = new FabricModel.Addressing(read.containsAll(List.of(Request.A2, Request.A3)),
                read.containsAll(List.of(Request.A4, Request.A5)), domains, externalPrefixes);

        var policy = new FabricModel.Policy(read.contains(Request.A8), read.containsAll(REDIRECT), groups, relations,
                contracts, clauses, filters, graphs, instances, selections, redirects, addressing,
                contractsOn ? proof(s, latestRunId) : null);
        return new FabricModel.Facts(deviceId, name, oldest, built, policy, flags,
                stamp(s.classes().entrySet().stream()
                        .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().readAt())))
                        + runStamp(contractsOn ? Optional.ofNullable(latestRunId) : Optional.empty()));
    }

    /**
     * No count of an unread construct is stored and no team confirmation is recorded, so those stay unproven
     * (ACI-contracts amendment 2026-12-25 §2): the counts are empty and the fabric may be stretched.
     */
    private static FabricModel.Proof proof(Snapshot s, String latestRunId) {
        Map<String, FabricModel.Read> classes = new LinkedHashMap<>();
        s.classes().forEach((request, read) -> classes.put(request.name(),
                new FabricModel.Read(read.runId(), read.readAt())));
        Map<String, String> shutDown = new LinkedHashMap<>();
        Map<String, String> directions = new LinkedHashMap<>();
        Map<String, String> labels = new LinkedHashMap<>();
        for (Map<String, String> row : s.rows("ts_aci_object")) {
            String key = row.get("object_key");
            if (row.get("label") != null) {
                labels.put(key, row.get("label"));
            }
            if ("EPG".equals(row.get("kind")) && row.get("shut_down") != null) {
                shutDown.put(key, row.get("shut_down"));
            }
            if ("VRF".equals(row.get("kind")) && row.get("enforcement_direction") != null) {
                directions.put(key, row.get("enforcement_direction"));
            }
        }
        return new FabricModel.Proof(latestRunId, classes, Map.of(), false, shutDown, directions, labels);
    }

    /** The text form of a stored word array; null stays null (not stored). */
    private static Set<String> words(String array) {
        if (array == null) {
            return null;
        }
        return Arrays.stream(array.split("[\\[\\]{}\", ]+")).filter(w -> !w.isEmpty()).collect(Collectors.toSet());
    }

    private static String parent(Map<String, Map<String, String>> objects, String key) {
        Map<String, String> row = key == null ? null : objects.get(key);
        return row == null ? null : row.get("parent_key");
    }

    /** {@code flags} is the text form of the stored array; a flag is a whole quoted or delimited word of it. */
    private static boolean has(String flags, String flag) {
        for (String word : flags.split("[\\[\\]{}\", ]+")) {
            if (word.equals(flag)) {
                return true;
            }
        }
        return false;
    }

    private static String preferred(Map<String, String> row) {
        return String.valueOf(row.get("preferred_group"));
    }
}
