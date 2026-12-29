package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.poi.ss.usermodel.FillPatternType;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryHaFact;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.ipam.DcNetworkLookup;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.privacy.ReportProjectionMasker;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/** SRC-01 over synthetic policies and inventory: the sheets, the entry policy, the masked files and a large run. */
class SourceReachReportBuilderTest {

    private static final String CLIENT = "192.0.2.177";
    private static final String CLIENT_2 = "192.0.2.178";
    private static final String SERVER = "198.51.100.217";
    private static final String ENTRY = "entry-id";
    private static final String EDGE = "edge-id";

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    // ------------------------------------------------------------------ synthetic estate

    private static final class Policy {
        private final String id;
        private final String vendor;
        private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        private final List<PolicySnapshot.Rule> rules = new ArrayList<>();
        private final List<PolicySnapshot.Target> targets = new ArrayList<>();
        private final List<PolicySnapshot.Section> closed = new ArrayList<>();
        private String layer = "Network";

        Policy(String id, String vendor) {
            this.id = id;
            this.vendor = vendor;
            object("any", "any", List.of());
        }

        private String object(String name, String type, List<String> values) {
            objects.put(name, new PolicySnapshot.PolicyObject(name, name, type, List.of(), values, "RESOLVED"));
            return name;
        }

        String host(String name, String address) {
            return object(name, "address", List.of("ipv4-address: " + address));
        }

        String tcp(String port) {
            return object("tcp-" + port, "service", List.of("protocol: tcp", "port: " + port));
        }

        Policy on(String deviceId, String deviceName) {
            targets.add(new PolicySnapshot.Target(deviceId, deviceName, "", "UNKNOWN"));
            return this;
        }

        /** A target that is a virtual system's own object: it carries the object's virtual-system reference. */
        Policy onVirtualSystem(String deviceId, String deviceName) {
            targets.add(new PolicySnapshot.Target(deviceId, deviceName, "synthetic-raw-vs-ref", "UNKNOWN"));
            return this;
        }

        Policy rule(String name, String action, List<String> source, List<String> destination, List<String> service) {
            rules.add(new PolicySnapshot.Rule(id + "/" + name, name, rules.size() + 1, name, true,
                    new PolicySnapshot.Cell(source, false), new PolicySnapshot.Cell(destination, false),
                    new PolicySnapshot.Cell(service, false), new PolicySnapshot.Cell(List.of(), false), action, "", "",
                    Map.of("install-on", List.of("any"), "time", List.of("any"), "layer-name", List.of(layer))));
            return this;
        }

        /** Closes the rules so far into one ordered layer and starts the next, its rules numbered from 1. */
        Policy nextLayer(String name) {
            // A name of its own: adjacent sections of one name are one section split over pages.
            closed.add(new PolicySnapshot.Section("section-" + id + closed.size(), "synthetic-raw-section-" + closed.size(),
                    "CP access layer", null, List.copyOf(rules)));
            rules.clear();
            layer = name;
            return this;
        }

        /** A role of named users on any network: the source address never proves it. */
        String role(String name) {
            objects.put(name, new PolicySnapshot.PolicyObject(name, name, "access-role", List.of(), List.of("networks: any"),
                    "DYNAMIC"));
            return name;
        }

        Policy cleanup() {
            return rule("synthetic-raw-rule-cleanup-" + id, "Drop", List.of("any"), List.of("any"), List.of("any"));
        }

        PolicySnapshot snapshot(String name) {
            List<PolicySnapshot.Section> sections = new ArrayList<>(closed);
            sections.add(new PolicySnapshot.Section("section-" + id, "synthetic-raw-section", "CP access layer", null, rules));
            return new PolicySnapshot(new PolicySnapshot.Metadata(id, "source", "synthetic-raw-manager", vendor, "container",
                    "synthetic-raw-domain", name, "2026-11-05T06:00:00Z", "", targets),
                    sections, objects);
        }
    }

    private final class Estate implements SourceReachReportBuilder.Source {
        private final Map<String, PolicySnapshot> policies = new LinkedHashMap<>();
        private final Map<String, InventoryRun> runs = new LinkedHashMap<>();
        private final ReportFixtures.Data data = new ReportFixtures.Data();
        /** A catalogued policy whose snapshot cannot be read. */
        private String unreadable;
        /** The snapshots read, in no order; {@code parseMillis} stands for what reading a stored policy costs. */
        private final List<String> loads = Collections.synchronizedList(new ArrayList<>());
        private final AtomicInteger loading = new AtomicInteger();
        private final AtomicInteger loadingAtMost = new AtomicInteger();
        private long parseMillis;
        /** Set by {@link #unit}: the topology is then built from the runs by the real builder. */
        private boolean routed;
        private DcNetworkLookup dcTable;
        private final List<TopologyInput.SwitchFacts> switches = new ArrayList<>();
        private final List<TopologyInput.LoadBalancerFacts> balancers = new ArrayList<>();
        /** What the stored Tufin run {@link #TUFIN_RUN} holds; empty: Tufin was not asked. */
        private final List<AccessPathStore.Pair> answers = new ArrayList<>();

        @Override
        public List<AccessPathStore.Pair> tufinAnswers(List<String> runIds) {
            return runIds.isEmpty() ? List.of() : List.copyOf(answers);
        }

        private List<String> tufinRuns() {
            return answers.isEmpty() ? List.of() : List.of(TUFIN_RUN);
        }

        @Override
        public Optional<TopologyGraph> topology() {
            if (!routed) return Optional.empty();
            var facts = data.devices.stream().filter(d -> switches.stream().noneMatch(w -> w.deviceId().equals(d.deviceId()))
                            && balancers.stream().noneMatch(b -> b.deviceId().equals(d.deviceId())))
                    .map(d -> new TopologyInput.DeviceFacts(d.deviceId(), "check_point",
                    d.observedHostname(), d.clusterMemberRef(), Optional.ofNullable(runs.get(d.deviceId())))).toList();
            return Optional.of(TopologyBuilder.build(new TopologyInput("tps-source-reach", ReportFixtures.NOW, facts,
                    List.of(), new byte[32], List.of(), Map.of(), switches, List.of(),
                    balancers.isEmpty() ? Optional.empty() : Optional.of(balancers))));
        }

        @Override
        public Optional<DcNetworkLookup> dataCenterTable() {
            return Optional.ofNullable(dcTable);
        }

        /**
         * A unit with interfaces ({@code eth1=192.0.2.1/24}, each with its connected route) and static routes
         * ({@code destination next-hop interface}, or with {@code ecmp} appended).
         */
        Estate unit(String id, String host, List<String> interfaces, String... statics) {
            routed = true;
            data.devices.add(ReportFixtures.device(id, host, "check_point", "gateway", null, true, null));
            List<InventoryInterface> faces = new ArrayList<>();
            List<InventoryRoute> routes = new ArrayList<>();
            for (String text : interfaces) {
                String[] part = text.split("=");
                var address = new InventoryAddress("a-" + id + part[0], part[1], InventoryAddress.FAMILY_IPV4,
                        InventoryAddress.ROLE_MEMBER);
                faces.add(new InventoryInterface("i-" + id + part[0], part[0], Optional.empty(),
                        InventoryInterface.KIND_PHYSICAL, InventoryInterface.STATE_UP, List.of(address), Optional.empty(),
                        Optional.empty(), Optional.empty()));
                var network = Intervals.network(part[1]).orElseThrow();
                routes.add(route(id, routes.size(), network.text(), null, part[0], false));
            }
            for (String text : statics) {
                String[] part = text.split(" ");
                routes.add(route(id, routes.size(), part[0], part[1], part[2], part.length > 3));
            }
            runs.put(id, new InventoryRun("run-" + id, id, "job-" + id, ReportFixtures.NOW.minus(Duration.ofHours(2)), 1,
                    List.of(new InventoryContext(InventoryContext.PHYSICAL, faces, routes))));
            return this;
        }

        private InventoryRoute route(String id, int n, String destination, String nextHop, String face, boolean ecmp) {
            return new InventoryRoute("r-" + id + "-" + n, destination, Optional.ofNullable(nextHop), Optional.of(face),
                    nextHop == null ? InventoryRoute.PROTOCOL_CONNECTED : InventoryRoute.PROTOCOL_STATIC,
                    Optional.empty(), Optional.of(true), Optional.of(ecmp), Optional.empty(),
                    Optional.of(nextHop == null ? InventoryRoute.NEXT_HOP_CONNECTED : InventoryRoute.NEXT_HOP_IP));
        }

        /**
         * A switch with one VLAN interface per entry ({@code Vlan10=203.0.113.2/30}) and static routes
         * ({@code destination next-hop interface}).
         */
        Estate switching(String id, String host, List<String> interfaces, String... statics) {
            List<InventoryInterface> faces = new ArrayList<>();
            List<InventoryRoute> routes = new ArrayList<>();
            Map<String, String> sources = new java.util.HashMap<>();
            for (String text : interfaces) {
                String[] part = text.split("=");
                var address = new InventoryAddress("a-" + id + part[0], part[1], InventoryAddress.FAMILY_IPV4,
                        InventoryAddress.ROLE_MEMBER);
                faces.add(new InventoryInterface("i-" + id + part[0], part[0], Optional.empty(),
                        InventoryInterface.KIND_VLAN, InventoryInterface.STATE_UP, List.of(address), Optional.empty(),
                        Optional.empty(), Optional.empty(), Optional.of("default"),
                        Optional.of(InventoryInterface.GRADE_RUNTIME)));
                var direct = new InventoryRoute("r-" + id + "-" + routes.size(),
                        Intervals.network(part[1]).orElseThrow().text(),
                        Optional.of(part[1].substring(0, part[1].indexOf('/'))), Optional.of(part[0]),
                        InventoryRoute.PROTOCOL_CONNECTED, Optional.empty(), Optional.of(true), Optional.of(false),
                        Optional.empty(), Optional.of(InventoryRoute.NEXT_HOP_IP));
                routes.add(direct);
                sources.put(direct.routeId(), "direct");
            }
            for (String text : statics) {
                String[] part = text.split(" ");
                var configured = route(id, routes.size(), part[0], part[1], part[2], false);
                routes.add(configured);
                sources.put(configured.routeId(), "static");
            }
            data.devices.add(ReportFixtures.device(id, host, "cisco_nxos", "switch", null, true, null));
            switches.add(new TopologyInput.SwitchFacts(id, Optional.of(host), ReportFixtures.NOW.minus(Duration.ofHours(2)),
                    List.of(new InventoryContext("default", faces, routes)), sources, List.of(), java.util.Set.of(),
                    "read-" + id));
            return this;
        }

        Estate balancing(String id, String vendor, String host, LoadBalancerFixtures.Balancer unit) {
            data.devices.add(ReportFixtures.device(id, host, vendor, "load_balancer", null, true, null));
            balancers.addAll(LoadBalancerFixtures.source(unit).load().orElseThrow());
            return this;
        }

        Estate() {
            data.devices = new ArrayList<>();
            data.sourceReach = this;
        }

        Estate device(String id, String host, String interfaceAddress) {
            data.devices.add(ReportFixtures.device(id, host, "check_point", "gateway", null, true, null));
            var address = new InventoryAddress("a-" + id, interfaceAddress, InventoryAddress.FAMILY_IPV4,
                    InventoryAddress.ROLE_MEMBER);
            var face = new InventoryInterface("i-" + id, "eth1", Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                    InventoryInterface.STATE_UP, List.of(address), Optional.empty(), Optional.empty(), Optional.empty());
            runs.put(id, new InventoryRun("run-" + id, id, "job-" + id, ReportFixtures.NOW.minus(Duration.ofHours(2)), 1,
                    List.of(new InventoryContext(InventoryContext.PHYSICAL, List.of(face), List.of()))));
            return this;
        }

        /** A virtual system's own object: enrolled, never inventoried. */
        Estate virtualSystemObject(String id, String name) {
            data.devices.add(ReportFixtures.device(id, name, "check_point", "virtual_system", null, true, null));
            return this;
        }

        /**
         * A VSX gateway: its own network on the physical context, one network per VSID ({@code 2=192.0.2.1/24}) and the
         * virtual systems it reports.
         */
        Estate vsxGateway(String id, String cluster, String virtualSystems, String physical, String... contexts) {
            data.devices.add(ReportFixtures.device(id, "synthetic-raw-" + id, "check_point", "gateway", cluster, true, null));
            List<InventoryContext> held = new ArrayList<>();
            held.add(context(id, InventoryContext.PHYSICAL, physical));
            for (String text : contexts) {
                String[] part = text.split("=");
                held.add(context(id, part[0], part[1]));
            }
            runs.put(id, new InventoryRun("run-" + id, id, "job-" + id, ReportFixtures.NOW.minus(Duration.ofHours(30)),
                    held.size(), held, List.of(), Optional.of(virtualSystems)));
            return this;
        }

        private InventoryContext context(String id, String context, String interfaceAddress) {
            var address = new InventoryAddress("a-" + id + context, interfaceAddress, InventoryAddress.FAMILY_IPV4,
                    InventoryAddress.ROLE_MEMBER);
            return new InventoryContext(context, List.of(new InventoryInterface("i-" + id + context, "eth" + context,
                    Optional.empty(), InventoryInterface.KIND_PHYSICAL, InventoryInterface.STATE_UP, List.of(address),
                    Optional.empty(), Optional.empty(), Optional.empty())), List.of());
        }

        /**
         * One member of a VSX cluster that carries two virtual systems, VSID 2 (client network, transit) and VSID 3
         * (transit, server network), with the cluster addresses; the first member is the active one.
         */
        Estate vsxMember(String id, String role, String virtualSystems) {
            routed = true;
            data.devices.add(ReportFixtures.device(id, "synthetic-raw-" + id, "check_point", "gateway",
                    "synthetic-raw-cluster", true, null));
            InventoryContext first = virtualContext(id, "2", List.of("eth1=192.0.2.1/24", "eth2=203.0.113.1/29"),
                    "198.51.100.0/24 203.0.113.2 eth2");
            InventoryContext second = virtualContext(id, "3", List.of("eth3=203.0.113.2/29", "eth4=198.51.100.1/24"),
                    "192.0.2.0/24 203.0.113.1 eth3");
            runs.put(id, new InventoryRun("run-" + id, id, "job-" + id, ReportFixtures.NOW.minus(Duration.ofHours(2)), 2,
                    List.of(first, second),
                    List.of(new InventoryHaFact("ha-" + id, InventoryContext.PHYSICAL, role, Optional.empty(),
                            InventoryHaFact.SOURCE_CP_CPHAPROB_STAT)),
                    Optional.of(virtualSystems)));
            return this;
        }

        private InventoryContext virtualContext(String id, String context, List<String> interfaces, String statik) {
            List<InventoryInterface> faces = new ArrayList<>();
            List<InventoryRoute> routes = new ArrayList<>();
            for (String text : interfaces) {
                String[] part = text.split("=");
                var address = new InventoryAddress("a-" + id + part[0], part[1], InventoryAddress.FAMILY_IPV4,
                        InventoryAddress.ROLE_CLUSTER_VIRTUAL);
                faces.add(new InventoryInterface("i-" + id + part[0], part[0], Optional.empty(),
                        InventoryInterface.KIND_PHYSICAL, InventoryInterface.STATE_UP, List.of(address), Optional.empty(),
                        Optional.empty(), Optional.empty()));
                var network = Intervals.network(part[1]).orElseThrow();
                routes.add(route(id + context, routes.size(), network.text(), null, part[0], false));
            }
            String[] part = statik.split(" ");
            routes.add(route(id + context, routes.size(), part[0], part[1], part[2], false));
            return new InventoryContext(context, faces, routes);
        }

        Estate add(String name, Policy policy) {
            policies.put(policy.id, policy.snapshot(name));
            return this;
        }

        @Override
        public List<PolicySnapshot.Metadata> catalog() {
            return policies.values().stream().map(PolicySnapshot::metadata).toList();
        }

        @Override
        public Optional<PolicySnapshot> find(String policyId) {
            loads.add(policyId);
            loadingAtMost.accumulateAndGet(loading.incrementAndGet(), Math::max);
            try {
                if (parseMillis > 0) Thread.sleep(parseMillis);
            } catch (InterruptedException interrupted) {
                throw new IllegalStateException(interrupted);
            } finally {
                loading.decrementAndGet();
            }
            return policyId.equals(unreadable) ? Optional.empty() : Optional.ofNullable(policies.get(policyId));
        }

        @Override
        public List<InventoryRun> latestInventory(List<String> deviceIds) {
            return deviceIds.stream().map(runs::get).filter(java.util.Objects::nonNull).toList();
        }

        @Override
        public SourceReachReportBuilder.Masking masking() {
            return SourceReachReportBuilder.Masking.of(names, ips);
        }

        ReportDocument build(String sources, String entry, ProjectionMode mode) {
            ReportParameters parameters = parameters(sources, entry);
            if (!answers.isEmpty()) parameters = parameters.withTufinRuns(ReportTemplate.SRC_01, TUFIN_RUN);
            ReportBuilder.Caller caller = new ReportBuilder.Caller(mode, false, true, false, mode == ProjectionMode.RAW);
            return ReportBuilder.forTemplate(ReportTemplate.SRC_01).build(new ReportBuilder.Context(ReportTemplate.SRC_01,
                    parameters, ReportFixtures.NOW, "synthetic-actor", caller), data);
        }

        ReportDocument project(String sources, String entry, ProjectionMode mode) {
            return new ReportDocumentMasker(new ReportProjectionMasker(names, ips)).project(build(sources, entry, mode), mode);
        }

        ReportDocument raw(String sources, String entry) {
            return project(sources, entry, ProjectionMode.RAW);
        }
    }

    private static ReportParameters parameters(String sources, String entry) {
        return ReportParameters.parse(ReportTemplate.SRC_01, null, null, null, entry, null, null, ReportFixtures.NOW)
                .withSourceReach(ReportTemplate.SRC_01, sources);
    }

    private static Policy entryPolicy() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        entry.rule("synthetic-raw-rule-web", "Accept",
                List.of(entry.host("synthetic-raw-host-client", CLIENT), entry.host("synthetic-raw-host-client2", CLIENT_2)),
                List.of(entry.host("synthetic-raw-host-server", SERVER)), List.of(entry.tcp("443"), entry.tcp("8080")));
        var counted = entry.rules.get(0).withHitCounts(new PolicySnapshot.HitCounts(12L, "2026-01-05T00:00:00Z",
                "2026-11-01T00:00:00Z", "device", "2026-11-05T06:00:00Z", null, List.of()));
        entry.rules.set(0, counted);
        return entry.cleanup();
    }

    private static Policy edgePolicy(String vendor) {
        Policy edge = new Policy(EDGE, vendor).on("dev-c", ReportFixtures.HOST_C);
        edge.rule("synthetic-raw-rule-edge-web", "Accept", List.of("any"),
                List.of(edge.host("synthetic-raw-host-server", SERVER)), List.of(edge.tcp("443")));
        return edge.cleanup();
    }

    private Estate twoFirewalls(String edgeVendor) {
        return new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .device("dev-c", ReportFixtures.HOST_C, "198.51.100.1/24")
                .add("synthetic-raw-policy-entry", entryPolicy())
                .add("synthetic-raw-policy-edge", edgePolicy(edgeVendor));
    }

    private static ReportDocument.Table table(ReportDocument doc, String id) {
        return doc.sections().get(0).tables().stream().filter(t -> t.id().equals(id)).findFirst().orElseThrow();
    }

    private static String value(ReportDocument doc, String tableId, int row, String key) {
        ReportDocument.Table table = table(doc, tableId);
        for (int i = 0; i < table.columns().size(); i++) {
            if (table.columns().get(i).key().equals(key)) return table.rows().get(row).get(i).text();
        }
        throw new AssertionError("no column " + key);
    }

    // ------------------------------------------------------------------ catalogue and parameters

    @Test
    void theCatalogueHoldsSrc01WithThePolicyReadAndAllThreeFormats() throws Exception {
        ReportTemplate template = ReportTemplate.fromId("SRC-01").orElseThrow();
        assertEquals("Source reach across firewalls", template.title());
        assertEquals(List.of(ActionRegistry.POLICY_READ), template.domainReadActions());
        assertEquals(List.of(ReportFormat.PDF, ReportFormat.XLSX, ReportFormat.CSV).stream().sorted().toList(),
                template.fileFormatsOrdered().stream().sorted().toList());
        assertTrue(template.sourceReachParameters());
        assertFalse(template.accessRunParameter());
        assertEquals(ReportTemplate.LabelTargets.NONE, template.labelTargets());
        try (var in = getClass().getResourceAsStream("/db/migration/V441__reports_source_reach_template.sql")) {
            String sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(sql.startsWith("-- barrier-release: "));
            for (ReportTemplate each : ReportTemplate.values()) assertTrue(sql.contains("'" + each.id() + "'"), each.id());
        }
    }

    @Test
    void theParametersAreThePastedListAndAnOptionalEntryPolicy() {
        ReportParameters kept = parameters("192.0.2.10, 192.0.2.11\nnot-an-address;192.0.2.10", null);
        assertEquals(Map.of("source_addresses", "192.0.2.10, 192.0.2.11", "entries_not_run", "1"), kept.asMap());
        assertEquals(ENTRY, parameters(CLIENT, ENTRY).asMap().get("policy_id"));
        assertThrows(ReportParameters.Invalid.class, () -> parameters(" , ; ", null));
        assertThrows(ReportParameters.Invalid.class, () -> parameters("1".repeat(5000), null));
        assertEquals(TUFIN_RUN, parameters(CLIENT, null).withTufinRuns(ReportTemplate.SRC_01, TUFIN_RUN).asMap()
                .get("tufin_runs"));
        assertThrows(ReportParameters.Invalid.class,
                () -> parameters(CLIENT, null).withTufinRuns(ReportTemplate.SRC_01, "not-a-run"));
        assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(ReportTemplate.SRC_01, "2026-11-01", null,
                null, ReportFixtures.NOW));
        assertThrows(ReportParameters.Invalid.class, () -> ReportParameters
                .parse(ReportTemplate.RPT_01, null, null, null, ReportFixtures.NOW)
                .withSourceReach(ReportTemplate.RPT_01, CLIENT));
    }

    @Test
    void moreThanTwentyAddressesRunTheFirstTwentyAndSayHowManyWereNot() {
        StringBuilder pasted = new StringBuilder();
        for (int i = 1; i <= 23; i++) pasted.append("192.0.2.").append(i).append(' ');
        var read = SourceReachReportBuilder.parse(pasted.toString());
        assertEquals(20, read.sources().size());
        assertEquals(3, read.beyondLimit().size());
    }

    // ------------------------------------------------------------------ the sheets

    @Test
    void theEntryPolicyComesFromTheInventoryAndEqualSourcesShareTheirRows() {
        ReportDocument doc = twoFirewalls("CP").raw(CLIENT + "  " + CLIENT_2 + ",junk", null);

        assertEquals(1, table(doc, SourceReachReportBuilder.SUMMARY).rows().size());
        String summary = SourceReachReportBuilder.SUMMARY;
        assertEquals(CLIENT + ", " + CLIENT_2, value(doc, summary, 0, "sources"));
        assertEquals("synthetic-raw-policy-entry [" + ReportFixtures.HOST_A + "]", value(doc, summary, 0, "entry_policy"));
        assertEquals("1", value(doc, summary, 0, "rule"));
        assertEquals("synthetic-raw-host-server", value(doc, summary, 0, "destinations"));
        assertEquals("tcp/443, tcp/8080", value(doc, summary, 0, "services"));
        assertEquals("1", value(doc, summary, 0, "destination_count"));
        assertEquals("PARTLY", value(doc, summary, 0, "result"));
        assertEquals("synthetic-raw-policy-edge [" + ReportFixtures.HOST_C + "]", value(doc, summary, 0, "firewalls"));
        assertEquals("1 of 2", value(doc, summary, 0, "services_passing"));
        assertEquals("tcp/443 rule 1 synthetic-raw-rule-edge-web", value(doc, summary, 0, "passing"));
        assertTrue(value(doc, summary, 0, "dropped").startsWith("tcp/8080 rule 2 synthetic-raw-rule-cleanup-"),
                value(doc, summary, 0, "dropped"));
        assertEquals("synthetic-raw-policy-edge [" + ReportFixtures.HOST_C + "]", value(doc, summary, 0, "behind"));
        assertEquals("12", value(doc, summary, 0, "hits"));
        assertEquals("2026-11-01T00:00:00Z", value(doc, summary, 0, "last_hit"));
        assertEquals("2026-01-05T00:00:00Z", value(doc, summary, 0, "since"));

        assertEquals("PASSES (entry)", value(doc, SourceReachReportBuilder.MATRIX, 0, "fw_0"));
        assertEquals("PARTLY (destination behind)", value(doc, SourceReachReportBuilder.MATRIX, 0, "fw_1"));
        List<List<String>> ports = ReportFixtures.rows(doc, SourceReachReportBuilder.PORTS);
        assertTrue(ports.stream().anyMatch(r -> r.contains("DROPPED") && r.contains("tcp/8080")), ports.toString());
        assertTrue(ReportFixtures.rows(doc, SourceReachReportBuilder.METHOD).stream()
                .anyMatch(r -> r.get(1).contains("proves no path")));
        assertTrue(doc.notices().stream().anyMatch(n -> n.contains("entry 3 (junk)")), doc.notices().toString());
    }

    @Test
    void anUnreadableSecondFirewallIsUnknownNeverPassing() {
        ReportDocument doc = twoFirewalls("OTHER").raw(CLIENT, null);

        assertEquals("UNKNOWN", value(doc, SourceReachReportBuilder.SUMMARY, 0, "result"));
        assertEquals("0 of 2", value(doc, SourceReachReportBuilder.SUMMARY, 0, "services_passing"));
        assertTrue(value(doc, SourceReachReportBuilder.SUMMARY, 0, "unknown").contains("tcp/443"));
        assertEquals("UNKNOWN (destination behind)", value(doc, SourceReachReportBuilder.MATRIX, 0, "fw_1"));
        assertEquals("1", ReportFixtures.kpis(doc, "source_reach").get("Second-firewall results UNKNOWN"));
    }

    @Test
    void twoPoliciesHoldingTheSourceNetworkAreListedAndNeitherIsChosen() {
        Estate estate = twoFirewalls("CP").device("dev-b", ReportFixtures.HOST_B, "192.0.2.2/24")
                .add("synthetic-raw-policy-second", new Policy("second-id", "CP").on("dev-b", ReportFixtures.HOST_B).cleanup());

        ReportDocument doc = estate.raw(CLIENT, null);

        assertTrue(table(doc, SourceReachReportBuilder.SUMMARY).rows().isEmpty());
        String notice = doc.notices().stream().filter(n -> n.startsWith(CLIENT + ": no entry policy")).findFirst().orElseThrow();
        assertTrue(notice.contains("(policy id " + ENTRY + ")"), notice);
        assertTrue(notice.contains("(policy id second-id)"), notice);
        assertEquals("1", ReportFixtures.kpis(doc, "source_reach").get("Source addresses without an entry policy"));
        // Picked by the user, it is used as given: one row for each different result of the other firewalls.
        ReportDocument picked = estate.raw(CLIENT, ENTRY);
        assertEquals(2, table(picked, SourceReachReportBuilder.SUMMARY).rows().size());
        assertEquals("PARTLY", value(picked, SourceReachReportBuilder.SUMMARY, 0, "result"));
        assertEquals("BLOCKED", value(picked, SourceReachReportBuilder.SUMMARY, 1, "result"));
    }

    @Test
    void aStoredPolicyThatCannotBeReadIsNamedNotDroppedSilently() {
        Estate estate = twoFirewalls("CP");
        estate.unreadable = EDGE;

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("no other firewall policy was read", value(doc, SourceReachReportBuilder.SUMMARY, 0, "result"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.contains("could not be read")
                && n.contains("synthetic-raw-policy-edge")), doc.notices().toString());
    }

    @Test
    void anAddressWithoutAMaskHoldsTheNetworkOfItsRouteWithoutANextHop() {
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1")
                .add("synthetic-raw-policy-entry", entryPolicy());
        InventoryRun run = estate.runs.get("dev-a");
        var route = new com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute("r-1", "192.0.2.0/24",
                Optional.empty(), Optional.of("eth1"), "static", Optional.empty());
        estate.runs.put("dev-a", new InventoryRun(run.runId(), run.deviceId(), run.jobId(), run.collectedAt(), 1,
                List.of(new InventoryContext(InventoryContext.PHYSICAL, run.contexts().get(0).interfaces(), List.of(route)))));

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("synthetic-raw-policy-entry [" + ReportFixtures.HOST_A + "]",
                value(doc, SourceReachReportBuilder.SUMMARY, 0, "entry_policy"));
    }

    @Test
    void aDestinationOnNoInterfaceNetworkSitsBehindNoFirewall() {
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .add("synthetic-raw-policy-entry", entryPolicy());

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("not known from the inventory", value(doc, SourceReachReportBuilder.SUMMARY, 0, "behind"));
        assertEquals("no other firewall policy was read", value(doc, SourceReachReportBuilder.SUMMARY, 0, "result"));
    }

    @Test
    void aSourceNoRuleMatchesGivesAnEmptyReportThatSaysSo() {
        ReportDocument doc = twoFirewalls("CP").raw("203.0.113.5", ENTRY);

        for (String id : List.of(SourceReachReportBuilder.SUMMARY, SourceReachReportBuilder.MATRIX,
                SourceReachReportBuilder.PORTS)) {
            assertTrue(table(doc, id).rows().isEmpty(), id);
            assertFalse(table(doc, id).emptyText().isEmpty(), id);
        }
        assertTrue(doc.notices().stream().anyMatch(n -> n.contains("no permit rule of the entry policy matches")));
    }

    @Test
    void anUnknownEntryPolicyIsRefused() {
        ReportService.Refusal refused = assertThrows(ReportService.Refusal.class,
                () -> twoFirewalls("CP").raw(CLIENT, "no-such-id"));
        assertEquals("POLICY_NOT_FOUND", refused.code());
    }

    // ------------------------------------------------------------------ files

    @Test
    void everyFormatCarriesTheAnswerAndTheWorkbookHasTheFourColouredSheets() throws Exception {
        ReportDocument doc = twoFirewalls("CP").raw(CLIENT, null);

        byte[] xlsx = new XlsxReportRenderer().render(doc);
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(xlsx))) {
            List<String> sheets = new ArrayList<>();
            wb.forEach(s -> sheets.add(s.getSheetName()));
            assertEquals(List.of("Path results", "Summary", "Firewall matrix", "Port by port", "How it was computed"),
                    sheets);
            var matrix = wb.getSheet("Firewall matrix");
            var cell = matrix.getRow(1).getCell(matrix.getRow(0).getLastCellNum() - 1);
            assertTrue(cell.getStringCellValue().startsWith("PARTLY"), cell.getStringCellValue());
            assertEquals(FillPatternType.SOLID_FOREGROUND, cell.getCellStyle().getFillPattern());
        }
        String csv = new String(new CsvReportRenderer().render(doc), StandardCharsets.UTF_8);
        assertTrue(csv.contains("PARTLY") && csv.contains("Port by port"), csv);
        String pdf = ReportMaskingBytesTest.scan(ReportFormat.PDF, new PdfReportRenderer().render(doc));
        assertTrue(pdf.startsWith("%PDF"));
        assertTrue(pdf.contains("PARTLY"));
    }

    @Test
    void theMaskedFilesCarryNoRealNameOrAddress() throws Exception {
        Estate estate = twoFirewalls("CP");
        String pasted = CLIENT + " " + CLIENT_2 + " synthetic-raw-typo 203.0.113.177";
        ReportDocument masked = estate.project(pasted, null, ProjectionMode.MASKED);
        ReportDocument raw = estate.raw(pasted, null);

        for (ReportRenderer renderer : List.of(new PdfReportRenderer(), new XlsxReportRenderer(), new CsvReportRenderer())) {
            String scan = ReportMaskingBytesTest.scan(renderer.format(), renderer.render(masked));
            for (String real : List.of("synthetic-raw", CLIENT, CLIENT_2, SERVER, "203.0.113.177")) {
                assertFalse(scan.contains(real), renderer.format() + " MASKED leaks " + real);
            }
            assertTrue(ReportMaskingBytesTest.scan(renderer.format(), renderer.render(raw)).contains("synthetic-raw"),
                    renderer.format() + ": the scan must see raw names in the RAW file");
        }
        assertTrue(value(masked, SourceReachReportBuilder.SUMMARY, 0, "entry_policy").startsWith("POL-"));
        assertEquals("PARTLY", value(masked, SourceReachReportBuilder.SUMMARY, 0, "result"));
    }

    // ------------------------------------------------------------------ the screen's answer

    /**
     * The whole matrix. Every scenario asked here is also asked as the screen first asks it: one and four threads answer
     * the same, and the first answer says of each row what the matrix says, or that it is not known.
     */
    private static Map<String, Object> screen(Estate estate, String sources, String entry, boolean masked) {
        Map<String, Object> whole = screen(estate, sources, entry, masked, true, 1);
        assertEquals(whole, screen(estate, sources, entry, masked, true, 4));
        Map<String, Object> first = screen(estate, sources, entry, masked, false, 1);
        assertEquals(first, screen(estate, sources, entry, masked, false, 4));
        assertEquals(asked(whole), asked(first));
        assertEquals(list(whole, "rows").size(), list(first, "rows").size());
        for (int i = 0; i < list(whole, "rows").size(); i++) {
            Map<String, Object> all = list(whole, "rows").get(i);
            Map<String, Object> some = list(first, "rows").get(i);
            for (String key : List.of("destination", "behind", "crossed", "firewallNote", "state")) {
                assertEquals(all.get(key), some.get(key), key);
            }
            if (!Objects.equals(all.get("result"), some.get("result"))) assertEquals("UNKNOWN", some.get("result"));
        }
        return whole;
    }

    private static Map<String, Object> screen(Estate estate, String sources, String entry, boolean masked,
            boolean allFirewalls, int threads) {
        return SourceReachView.of(estate, estate.data.devices, sources, entry, estate.tufinRuns(), masked, allFirewalls,
                threads, ReportFixtures.NOW, () -> { });
    }

    /**
     * The shape measured live: one entry policy with 255 matching rules and 800 rule and destination rows, 70 other
     * firewall policies. Five of them hold 640 of the destinations; 160 are on no firewall's network.
     */
    private Estate manyFirewalls() {
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24");
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        List<String> source = List.of(entry.host("synthetic-raw-host-client", CLIENT),
                entry.host("synthetic-raw-host-client2", CLIENT_2));
        String https = entry.tcp("443");
        int row = 0;
        for (int rule = 0; rule < 255; rule++) {
            List<String> destinations = new ArrayList<>();
            for (int i = rule < 35 ? 4 : 3; i > 0; i--, row++) {
                int host = row % 200;
                destinations.add(entry.host("synthetic-raw-host-" + host,
                        host < 160 ? "198.51.100." + host : "203.0.113." + host));
            }
            entry.rule("synthetic-raw-rule-" + rule, "Accept", source, destinations, List.of(https));
        }
        estate.add("synthetic-raw-policy-entry", entry.cleanup());
        for (int i = 0; i < 70; i++) {
            String id = "other-" + (100 + i);
            estate.device("dev-" + id, "FW-TANGO-" + (100 + i),
                    i < 5 ? "198.51.100." + (32 * i + 30) + "/27" : "198.18." + i + ".1/24");
            Policy other = new Policy(id, "CP").on("dev-" + id, "FW-TANGO-" + (100 + i));
            other.rule("synthetic-raw-rule-" + id, "Accept", List.of("any"),
                    List.of(other.host("synthetic-raw-host-server", SERVER)), List.of(other.tcp("443")));
            estate.add("synthetic-raw-policy-" + id, other.cleanup());
        }
        return estate;
    }

    private static long comparisons(Map<String, Object> answer) {
        return list(answer, "rows").stream().mapToLong(r -> ((List<?>) r.get("others")).size()).sum();
    }

    @Test
    void theFirstAnswerReadsOnlyTheFirewallsOnThePathAndThreadsChangeNothing() {
        Estate estate = manyFirewalls();
        estate.parseMillis = 5;

        Map<String, Object> first = screen(estate, CLIENT, null, false, false, 4);

        assertEquals(List.of(ENTRY, "other-100", "other-101", "other-102", "other-103", "other-104"),
                estate.loads.stream().sorted().toList());
        assertEquals(255, list(first, "groups").get(0).get("entryRules"));
        assertEquals(800, list(first, "rows").size());
        assertEquals(640, comparisons(first));
        assertEquals(65, ((List<?>) first.get("policiesNotEvaluated")).size());
        assertEquals(false, first.get("allFirewalls"));
        assertEquals(6, list(first, "columns").size());
        assertEquals(160, list(first, "rows").stream().filter(r -> r.get("behind") == null).count());
        assertTrue(list(first, "rows").stream().filter(r -> r.get("behind") == null)
                .allMatch(r -> "UNKNOWN".equals(r.get("result"))), "no firewall named: not known, never passing");
        assertEquals(first, screen(estate, CLIENT, null, false, false, 1));

        estate.loads.clear();
        estate.loadingAtMost.set(0);
        Map<String, Object> whole = screen(estate, CLIENT, null, false, true, 4);
        assertEquals(71, estate.loads.size());
        assertTrue(estate.loadingAtMost.get() > 1 && estate.loadingAtMost.get() <= 4, "" + estate.loadingAtMost);
        assertEquals(800 * 70, comparisons(whole));
        assertEquals(List.of(), whole.get("policiesNotEvaluated"));
        assertEquals(whole, screen(estate, CLIENT, null, false, true, 1));
        for (int i = 0; i < 800; i++) {
            assertEquals(list(whole, "rows").get(i).get("result"), list(first, "rows").get(i).get("result"));
        }
        // Two sources and a masked view, the same for any number of threads.
        String both = CLIENT + " " + CLIENT_2;
        assertEquals(screen(estate, both, null, true, false, 1), screen(estate, both, null, true, false, 4));
    }

    @Test
    void aFailureOnOneThreadEndsTheOthersBeforeItIsThrown() {
        AtomicInteger working = new AtomicInteger();
        var failure = new IllegalStateException("synthetic");

        var thrown = assertThrows(IllegalStateException.class, () -> SourceReachReportBuilder.each(40, 4, i -> {
            working.incrementAndGet();
            try {
                if (i == 3) throw failure;
                Thread.sleep(2);
                return i;
            } catch (InterruptedException interrupted) {
                throw new AssertionError(interrupted);
            } finally {
                working.decrementAndGet();
            }
        }));

        assertSame(failure, thrown);
        assertEquals(0, working.get());
        assertEquals(List.of(0, 1, 2, 3, 4), SourceReachReportBuilder.each(5, 4, i -> i));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> from, String key) {
        return (List<Map<String, Object>>) from.get(key);
    }

    private static Map<?, ?> counts(Map<String, Object> answer) {
        return (Map<?, ?>) answer.get("counts");
    }

    @Test
    void theScreenHasTheCountsTheHoldingFirewallFirstAndTheDecidingRuleOfEachPort() {
        Map<String, Object> answer = screen(twoFirewalls("CP"), CLIENT, null, false);

        assertEquals(Map.of("reachable", 0, "partly", 1, "blocked", 0, "undecided", 0, "notCompared", 0, "reasons", List.of()),
                counts(answer));
        assertEquals("2026-11-05T06:00:00Z", answer.get("oldestSnapshot"));
        assertEquals(EDGE, list(answer, "columns").get(0).get("policyId"));
        assertEquals(1, list(answer, "columns").get(0).get("destinationsBehind"));
        assertEquals(0, list(answer, "columns").get(1).get("destinationsBehind"));
        Map<String, Object> row = list(answer, "rows").get(0);
        assertEquals("PARTLY", row.get("result"));
        assertEquals(EDGE, row.get("behind"));
        assertEquals("synthetic-raw-host-server", row.get("destination"));
        List<Map<String, Object>> cells = list(answer, "cells");
        assertEquals("PASSES", cells.get((Integer) row.get("entry")).get("value"));
        Map<String, Object> edge = cells.get((Integer) ((List<?>) row.get("others")).get(0));
        assertEquals("PARTLY", edge.get("value"));
        List<Map<String, Object>> ports = list(edge, "ports");
        assertEquals("PASSES", ports.get(0).get("verdict"));
        assertEquals(List.of("tcp/443"), ports.get(0).get("ports"));
        assertEquals(EDGE + "/synthetic-raw-rule-edge-web", ((Map<?, ?>) ports.get(0).get("rule")).get("ruleId"));
        assertEquals("DROPPED", ports.get(1).get("verdict"));
    }

    @Test
    void anUnknownFirewallInFrontMakesTheDestinationUndecidedNeverReachable() {
        Map<String, Object> answer = screen(twoFirewalls("OTHER"), CLIENT, null, false);

        assertEquals(0, counts(answer).get("reachable"));
        assertEquals(1, counts(answer).get("undecided"));
        assertEquals("UNKNOWN", list(answer, "rows").get(0).get("result"));
    }

    @Test
    void aDestinationWhoseFirewallTheInventoryDoesNotProveIsUndecidedUnlessEveryFirewallPasses() {
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .device("dev-c", ReportFixtures.HOST_C, "203.0.113.1/24")
                .add("synthetic-raw-policy-entry", entryPolicy())
                .add("synthetic-raw-policy-edge", edgePolicy("CP"));

        Map<String, Object> answer = screen(estate, CLIENT, null, false);

        assertEquals(null, list(answer, "rows").get(0).get("behind"));
        assertEquals("UNKNOWN", list(answer, "rows").get(0).get("result"));
        assertEquals(0, counts(answer).get("reachable"));
    }

    @Test
    void severalEntryPoliciesComeBackAsChoicesAndNothingFoundIsAnEmptyAnswerThatSaysWhy() {
        Estate estate = twoFirewalls("CP").device("dev-b", ReportFixtures.HOST_B, "192.0.2.2/24")
                .add("synthetic-raw-policy-second", new Policy("second-id", "CP").on("dev-b", ReportFixtures.HOST_B).cleanup());

        Map<String, Object> open = screen(estate, CLIENT, null, false);

        assertTrue(list(open, "rows").isEmpty());
        Map<String, Object> unresolved = list(open, "unresolved").get(0);
        assertEquals("SEVERAL_OWNERS", unresolved.get("why"));
        assertEquals(List.of(ENTRY, "second-id"),
                list(unresolved, "candidates").stream().map(c -> c.get("policyId").toString()).sorted().toList());

        Map<String, Object> none = screen(estate, "203.0.113.5 junk", ENTRY, false);
        assertTrue(list(none, "rows").isEmpty());
        assertEquals(0, list(none, "groups").get(0).get("entryRules"));
        assertEquals("junk", list(none, "unreadable").get(0).get("text"));
    }

    @Test
    void theMaskedScreenCarriesNoRealNameOrAddress() throws Exception {
        Map<String, Object> answer = screen(twoFirewalls("CP"), CLIENT + " synthetic-raw-typo", null, true);

        // Rule ids are opaque ids (this fixture builds them from names), as on the policy screens.
        String body = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(answer)
                .replaceAll("\"ruleId\":\"[^\"]*\"", "");
        for (String real : List.of("synthetic-raw", CLIENT, SERVER)) assertFalse(body.contains(real), real + " in " + body);
        assertEquals("PARTLY", list(answer, "rows").get(0).get("result"));
        assertTrue(list(answer, "columns").get(0).get("label").toString().startsWith("POL-"));
    }

    @Test
    void theCheckpointEndsAScreenComputation() {
        Estate estate = twoFirewalls("CP");
        int[] left = {4};
        assertThrows(IllegalStateException.class, () -> SourceReachView.of(estate, estate.data.devices, CLIENT, null, false,
                ReportFixtures.NOW, () -> {
                    if (--left[0] == 0) throw new IllegalStateException("time");
                }));
    }

    // ------------------------------------------------------------------ virtual firewalls

    private static final String VS = "synthetic-raw-vs1";

    /**
     * The entry policy installed on a virtual system object; two members of one cluster report that system as VSID 2 and
     * hold the client network there. {@code secondOwner} is the cluster of the second member.
     */
    private Estate virtualEntry(String secondOwner) {
        Policy entry = new Policy(ENTRY, "CP").onVirtualSystem("vs-obj", VS);
        entry.rule("synthetic-raw-rule-web", "Accept", List.of(entry.host("synthetic-raw-host-client", CLIENT)),
                List.of(entry.host("synthetic-raw-host-server", SERVER)), List.of(entry.tcp("443"), entry.tcp("8080")));
        entry.cleanup();
        return new Estate().virtualSystemObject("vs-obj", VS)
                .vsxGateway("gw-1", "synthetic-raw-cluster", VS + " (VSID 2)", "203.0.113.1/24", "2=192.0.2.1/24")
                .vsxGateway("gw-2", secondOwner, VS + " (VSID 2)", "203.0.113.2/24", "2=192.0.2.2/24")
                .device("dev-c", ReportFixtures.HOST_C, "198.51.100.1/24")
                .add("synthetic-raw-policy-entry", entry)
                .add("synthetic-raw-policy-edge", edgePolicy("CP"));
    }

    @Test
    void aSourceBehindAVirtualFirewallFindsItsPolicyFromTheGatewaysThatCarryIt() {
        Estate estate = virtualEntry("synthetic-raw-cluster");

        Map<String, Object> answer = screen(estate, CLIENT, null, false);

        assertEquals(ENTRY, list(answer, "groups").get(0).get("entryPolicyId"));
        assertTrue(list(answer, "unresolved").isEmpty());
        assertEquals(1, counts(answer).get("partly"));
        assertEquals(List.of(), answer.get("policiesWithoutNetworks"));
        assertEquals(2, answer.get("firewallPolicies"));
        assertEquals(0L, answer.get("firewallsWithoutInventory"));
        // The age is that of the gateways' runs, which are older than the other firewall's.
        assertEquals(ReportFixtures.NOW.minus(Duration.ofHours(30)).toString(), answer.get("oldestInventory"));
    }

    @Test
    void aDestinationBehindAVirtualFirewallNamesItAsTheSecondFirewall() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        entry.rule("synthetic-raw-rule-web", "Accept", List.of("any"),
                List.of(entry.host("synthetic-raw-host-server", SERVER)), List.of(entry.tcp("443")));
        Policy inner = new Policy(EDGE, "CP").on("vs-obj", VS);
        inner.rule("synthetic-raw-rule-inner", "Accept", List.of("any"),
                List.of(inner.host("synthetic-raw-host-server", SERVER)), List.of(inner.tcp("443")));
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .virtualSystemObject("vs-obj", VS)
                .vsxGateway("gw-1", null, VS + " (VSID 2)", "203.0.113.1/24", "2=198.51.100.1/24")
                .add("synthetic-raw-policy-entry", entry.cleanup())
                .add("synthetic-raw-policy-inner", inner.cleanup());

        Map<String, Object> answer = screen(estate, CLIENT, null, false);

        assertEquals(EDGE, list(answer, "rows").get(0).get("behind"));
        assertEquals("PASSES", list(answer, "rows").get(0).get("result"));
        assertEquals(1, list(answer, "columns").get(0).get("destinationsBehind"));
    }

    @Test
    void aNameTwoUnrelatedOwnersReportIsRefusedAndThePolicyIsCountedAsWithoutANetwork() {
        for (Estate estate : List.of(virtualEntry("synthetic-raw-cluster-2"), virtualEntry(null))) {
            Map<String, Object> answer = screen(estate, CLIENT, null, false);

            assertEquals("NO_OWNER", list(answer, "unresolved").get(0).get("why"));
            assertTrue(list(answer, "rows").isEmpty());
            assertEquals(List.of("synthetic-raw-policy-entry [" + VS + "]"), answer.get("policiesWithoutNetworks"));
            assertEquals(1L, answer.get("firewallsWithoutInventory"));

            ReportDocument doc = estate.raw(CLIENT, null);
            assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("1 of 2 firewall policies have no known network")
                    && n.contains("synthetic-raw-policy-entry")), doc.notices().toString());
            assertEquals("1", doc.sections().get(0).kpis().stream()
                    .filter(k -> k.label().equals("Firewall policies without a known network")).findFirst().orElseThrow()
                    .value());
        }
    }

    @Test
    void theMaskedAnswerOfAVirtualFirewallCarriesNoRealName() throws Exception {
        for (String owner : List.of("synthetic-raw-cluster", "synthetic-raw-cluster-2")) {
            Map<String, Object> answer = screen(virtualEntry(owner), CLIENT, null, true);

            String body = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(answer)
                    .replaceAll("\"ruleId\":\"[^\"]*\"", "");
            for (String real : List.of("synthetic-raw", CLIENT)) assertFalse(body.contains(real), real + " in " + body);
            assertEquals(owner.endsWith("-2") ? 1 : 0, ((List<?>) answer.get("policiesWithoutNetworks")).size());
        }
    }

    @Test
    void aPhysicalFirewallWithAnInventoryKeepsItsOwnNetworksWhateverAVirtualSystemIsCalled() {
        Estate estate = twoFirewalls("CP").vsxGateway("gw-1", null, ReportFixtures.HOST_A + " (VSID 2)",
                "203.0.113.1/24", "2=198.18.0.1/24");

        assertEquals(ENTRY, list(screen(estate, CLIENT, null, false), "groups").get(0).get("entryPolicyId"));
        assertEquals("NO_OWNER", list(screen(estate, "198.18.0.9", null, false), "unresolved").get(0).get("why"));
        assertEquals(List.of(), screen(estate, CLIENT, null, false).get("policiesWithoutNetworks"));
    }

    // ------------------------------------------------------------------ paths through virtual firewalls

    private static final String VS_A = "synthetic-raw-vs-a";
    private static final String VS_B = "synthetic-raw-vs-b";

    private static Policy firstSystemPolicy() {
        Policy entry = new Policy(ENTRY, "CP").onVirtualSystem("vs-obj-a", VS_A);
        entry.rule("synthetic-raw-rule-web", "Accept", List.of(entry.host("synthetic-raw-host-client", CLIENT)),
                List.of(entry.host("synthetic-raw-host-server", SERVER)), List.of(entry.tcp("443"), entry.tcp("8080")));
        return entry.cleanup();
    }

    /** Two VSX cluster members that carry two virtual systems, one policy per virtual system. */
    private Estate twoVirtualSystems(String reportedByBoth) {
        Policy inner = new Policy(EDGE, "CP").onVirtualSystem("vs-obj-b", VS_B);
        inner.rule("synthetic-raw-rule-inner", "Accept", List.of("any"),
                List.of(inner.host("synthetic-raw-host-server", SERVER)), List.of(inner.tcp("443")));
        return new Estate().virtualSystemObject("vs-obj-a", VS_A).virtualSystemObject("vs-obj-b", VS_B)
                .vsxMember("gw-1", "active", reportedByBoth).vsxMember("gw-2", "standby", reportedByBoth)
                .add("synthetic-raw-policy-entry", firstSystemPolicy())
                .add("synthetic-raw-policy-inner", inner.cleanup());
    }

    private static final String BOTH = VS_A + " (VSID 2), " + VS_B + " (VSID 3)";

    @Test
    void theWalkStartsAtAVirtualFirewallAndCrossesTheSecondOneWithItsPolicy() {
        Estate estate = twoVirtualSystems(BOTH);

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("PARTLY", only(doc, "result"), only(doc, "answer"));
        assertEquals("synthetic-raw-gw-1 (context 2) > synthetic-raw-gw-1 (context 3)", only(doc, "path"));
        assertEquals("synthetic-raw-gw-1 (context 2): PASSES; synthetic-raw-gw-1 (context 3): PARTLY",
                only(doc, "decisions"));
        assertTrue(only(doc, "answer").contains("dropped at synthetic-raw-gw-1 (context 3) by rule 2 "
                + "synthetic-raw-rule-cleanup-" + EDGE + " (tcp/8080)"), only(doc, "answer"));
        assertEquals("1", ReportFixtures.kpis(doc, "source_reach").get("Path result lines PARTLY"));

        Map<String, Object> answer = screen(estate, CLIENT, null, false);
        assertEquals(EDGE, list(answer, "rows").get(0).get("behind"));
        assertEquals("PARTLY", list(answer, "rows").get(0).get("result"));
    }

    @Test
    void aVirtualEntryFirewallWhoseNameTwoVsidsReportTiesToNoUnitAndTheLineSaysWhy() {
        // The first member reports the entry name with VSID 2, the second with VSID 3.
        Estate estate = new Estate().virtualSystemObject("vs-obj-a", VS_A)
                .vsxMember("gw-1", "active", VS_A + " (VSID 2)").vsxMember("gw-2", "standby", VS_A + " (VSID 3)")
                .add("synthetic-raw-policy-entry", firstSystemPolicy());

        ReportDocument doc = estate.raw(CLIENT, ENTRY);

        assertEquals("path not known: the entry firewall is not in the topology: " + SourceReachPaths.NAME_NOT_ONE,
                only(doc, "answer"));
        String note = (String) list(screen(estate, CLIENT, ENTRY, false), "rows").get(0).get("firewallNote");
        assertTrue(note.contains(SourceReachPaths.NAME_NOT_ONE), note);
    }

    @Test
    void anEntryFirewallNoGatewayReportsSaysSo() {
        Estate estate = twoVirtualSystems(VS_B + " (VSID 3)");

        ReportDocument doc = estate.raw(CLIENT, ENTRY);

        // The second system's network names the destination firewall; the walk's column still says why there is none.
        assertEquals("the entry firewall is not in the topology: " + SourceReachPaths.NAME_NOT_REPORTED,
                only(doc, "end"));
    }

    @Test
    void anAmbiguousSecondVirtualFirewallStaysUnknownWithItsReason() {
        Estate estate = twoVirtualSystems(BOTH);
        // An unrelated gateway reports the second name too.
        estate.vsxGateway("gw-3", null, VS_B + " (VSID 7)", "198.18.9.1/24");

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("RULES UNKNOWN", only(doc, "result"), only(doc, "answer"));
        assertTrue(only(doc, "decisions").contains("synthetic-raw-gw-1 (context 3): UNKNOWN (no stored policy is proven "
                + "for this firewall: " + SourceReachPaths.NAME_NOT_ONE + ")"), only(doc, "decisions"));
        String note = (String) list(screen(estate, CLIENT, null, false), "rows").get(0).get("firewallNote");
        assertTrue(note.contains("Rules not known on the path: " + SourceReachPaths.NAME_NOT_ONE), note);
    }

    // ------------------------------------------------------------------ paths

    private static final String ENTRY_FW = "FW-TANGO-01";
    private static final String SECOND_FW = "FW-TANGO-02";
    private static final String THIRD_FW = "FW-TANGO-03";
    private static final String DB = "198.51.100.20";

    /** FW-TANGO-01 (source on 192.0.2.0/24) and FW-TANGO-02 (server network 198.51.100.0/25) on a /30 transit. */
    private Estate inLine(Policy entry, Policy second, String... moreRoutesOnEntry) {
        List<String> statics = new ArrayList<>(List.of("198.51.100.0/25 203.0.113.2 eth2", "198.18.0.0/15 203.0.113.2 eth2"));
        statics.addAll(List.of(moreRoutesOnEntry));
        return new Estate()
                .unit("dev-a", ENTRY_FW, List.of("eth1=192.0.2.1/24", "eth2=203.0.113.1/30", "eth3=198.51.100.129/25"),
                        statics.toArray(String[]::new))
                .unit("dev-b", SECOND_FW, List.of("eth1=203.0.113.2/30", "eth2=198.51.100.1/25", "eth3=203.0.113.9/30"),
                        "192.0.2.0/24 203.0.113.1 eth1", "0.0.0.0/0 203.0.113.10 eth3")
                .add("entry-policy", entry)
                .add("second-policy", second);
    }

    private static Policy pathEntry(String destination, String... ports) {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ENTRY_FW);
        String name = destination.replace('/', '-');
        if (destination.contains("/")) {
            entry.object(name, "network", List.of("subnet4: " + destination.substring(0, destination.indexOf('/')),
                    "mask-length4: " + destination.substring(destination.indexOf('/') + 1)));
        } else {
            entry.host(name, destination);
        }
        List<String> services = new ArrayList<>();
        for (String port : ports) services.add(entry.tcp(port));
        entry.rule("web", "Accept", List.of(entry.host("client", CLIENT)), List.of(name), services);
        return entry.cleanup();
    }

    /** Permits {@code port} to anything, drops the rest. */
    private static Policy pathSecond(String id, String device, String host, String port) {
        Policy second = new Policy(id, "CP").on(device, host);
        second.rule("permit", "Accept", List.of("any"), List.of("any"), List.of(second.tcp(port)));
        return second.cleanup();
    }

    private static List<String> column(ReportDocument doc, String key) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < table(doc, SourceReachReportBuilder.PATHS).rows().size(); i++) {
            out.add(value(doc, SourceReachReportBuilder.PATHS, i, key));
        }
        return out;
    }

    private static String only(ReportDocument doc, String key) {
        List<String> values = column(doc, key);
        assertEquals(1, values.size(), values.toString());
        return values.get(0);
    }

    @Test
    void twoFirewallsInLineAreCrossedInOrderAndTheirRulesDecide() {
        ReportDocument doc = inLine(pathEntry(DB, "443", "8080"), pathSecond(EDGE, "dev-b", SECOND_FW, "443"))
                .raw(CLIENT, null);

        assertEquals("PARTLY", only(doc, "result"));
        assertEquals(ENTRY_FW + " > " + SECOND_FW, only(doc, "path"));
        assertEquals("destination network reached at " + SECOND_FW, only(doc, "end"));
        assertEquals("partly: passing tcp/443; dropped at " + SECOND_FW + " by rule 2 synthetic-raw-rule-cleanup-" + EDGE
                + " (tcp/8080)", only(doc, "answer"));
        assertEquals(ENTRY_FW + ": PASSES; " + SECOND_FW + ": PARTLY", only(doc, "decisions"));
        assertEquals("tcp/443", only(doc, "passing"));
        assertEquals("oldest " + ReportFixtures.NOW.minus(Duration.ofHours(2)) + ", 2 h old", only(doc, "routes"));
        assertEquals("no table stored", only(doc, "table"));
        assertEquals("1", ReportFixtures.kpis(doc, "source_reach").get("Path result lines PARTLY"));
        // The rule matrix over every firewall stays beside it.
        assertEquals(1, table(doc, SourceReachReportBuilder.MATRIX).rows().size());
    }

    @Test
    void everyCrossedFirewallPassingWorksAndOneDroppingEverythingBlocks() {
        ReportDocument works = inLine(pathEntry(DB, "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "443")).raw(CLIENT, null);
        assertEquals("WORKS", only(works, "result"));
        assertEquals("works", only(works, "answer"));

        ReportDocument blocked = inLine(pathEntry(DB, "22"), pathSecond(EDGE, "dev-b", SECOND_FW, "443")).raw(CLIENT, null);
        assertEquals("BLOCKED", only(blocked, "result"));
        assertEquals("blocked at " + SECOND_FW + ", rule 2 synthetic-raw-rule-cleanup-" + EDGE + " (tcp/22)",
                only(blocked, "answer"));
        assertEquals("none", only(blocked, "passing"));
    }

    @Test
    void aSwitchBetweenTwoFirewallsIsOnThePathAndDecidesNothing() {
        Estate estate = new Estate()
                .unit("dev-a", ENTRY_FW, List.of("eth1=192.0.2.1/24", "eth2=203.0.113.1/30"),
                        "198.51.100.0/25 203.0.113.2 eth2")
                .switching("dev-sw", "SW-TANGO-01", List.of("Vlan10=203.0.113.2/30", "Vlan20=203.0.113.9/30"),
                        "198.51.100.0/25 203.0.113.10 Vlan20", "192.0.2.0/24 203.0.113.1 Vlan10")
                .unit("dev-b", SECOND_FW, List.of("eth1=203.0.113.10/30", "eth2=198.51.100.1/25"),
                        "192.0.2.0/24 203.0.113.9 eth1")
                .add("entry-policy", pathEntry(DB, "443"))
                .add("second-policy", pathSecond(EDGE, "dev-b", SECOND_FW, "443"));

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("WORKS", only(doc, "result"), only(doc, "answer"));
        assertEquals(ENTRY_FW + " > switch SW-TANGO-01 > " + SECOND_FW, only(doc, "path"));
        assertEquals("works; switch access lists are not read", only(doc, "answer"));
        assertEquals(ENTRY_FW + ": PASSES; " + SECOND_FW + ": PASSES", only(doc, "decisions"));
        assertTrue(only(doc, "end").startsWith("destination network reached at " + SECOND_FW), only(doc, "end"));
    }

    /** The two firewalls of the switch test with a load balancer in the switch's place. */
    private Estate balancedInLine(String vendor, LoadBalancerFixtures.Balancer unit) {
        return new Estate()
                .unit("dev-a", ENTRY_FW, List.of("eth1=192.0.2.1/24", "eth2=203.0.113.1/30"),
                        "198.51.100.0/25 203.0.113.2 eth2")
                .balancing("dev-lb", vendor, "LB-TANGO-01", unit
                        .route("198.51.100.0/25", "203.0.113.10").route("192.0.2.0/24", "203.0.113.1"))
                .unit("dev-b", SECOND_FW, List.of("eth1=203.0.113.10/30", "eth2=198.51.100.1/25"),
                        "192.0.2.0/24 203.0.113.9 eth1")
                .add("entry-policy", pathEntry(DB, "443"))
                .add("second-policy", pathSecond(EDGE, "dev-b", SECOND_FW, "443"));
    }

    @Test
    void aLoadBalancerThatPassesThePacketOnIsNamedSoAndSaysWhatIsNotRead() {
        var unit = LoadBalancerFixtures.Balancer
                .netscaler("dev-lb", "LB-TANGO-01", ReportFixtures.NOW.minus(Duration.ofHours(2)))
                .snip("203.0.113.2/30", 0).snip("203.0.113.9/30", 0).modes("yes", "yes");

        ReportDocument doc = balancedInLine("citrix_adc", unit).raw(CLIENT, null);

        assertEquals(ENTRY_FW + " > load balancer LB-TANGO-01 > " + SECOND_FW, only(doc, "path"));
        assertEquals("works; load balancer filters and access lists are not read", only(doc, "answer"));
        String end = only(doc, "end");
        assertTrue(end.contains("RNAT, policy routes, access lists, srcnat and partitions"), end);
        assertTrue(!end.contains("lb ") && !end.contains("switch"), end);
    }

    @Test
    void aLoadBalancerThatIsNotProvenNeverReadsAsWorking() {
        var unit = LoadBalancerFixtures.Balancer
                .f5("dev-lb", "LB-TANGO-01", ReportFixtures.NOW.minus(Duration.ofHours(2)))
                .self("203.0.113.2/30", "yes").self("203.0.113.9/30", "yes")
                .server(LoadBalancerFixtures.Server.forwarding());

        ReportDocument doc = balancedInLine("f5_bigip", unit).raw(CLIENT, null);

        String answer = only(doc, "answer");
        assertTrue(answer.startsWith("path not known"), answer);
        assertTrue(answer.contains("the sender address after the load balancer is not proven unchanged"), answer);
        assertTrue(!answer.contains("switch"), answer);
    }

    @Test
    void aDestinationBehindTheEntryFirewallCrossesOnlyThatOne() {
        ReportDocument doc = inLine(pathEntry("198.51.100.200", "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "22"))
                .raw(CLIENT, null);

        assertEquals("WORKS", only(doc, "result"));
        assertEquals(ENTRY_FW, only(doc, "path"));
        assertEquals(ENTRY_FW + ": PASSES", only(doc, "decisions"));
    }

    @Test
    void aMoreSpecificRouteInsideARangeSplitsTheRow() {
        ReportDocument doc = inLine(pathEntry("198.51.100.0/24", "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "22"))
                .raw(CLIENT, null);

        assertEquals(List.of("198.51.100.0/25", "198.51.100.128/25"), column(doc, "addresses"));
        assertEquals(List.of(ENTRY_FW + " > " + SECOND_FW, ENTRY_FW), column(doc, "path"));
        assertEquals(List.of("BLOCKED", "WORKS"), column(doc, "result"));
    }

    @Test
    void twoEqualRoutesAreBothFollowedAndOnlyWhatHoldsOnBothIsStated() {
        Estate estate = new Estate()
                .unit("dev-a", ENTRY_FW, List.of("eth1=192.0.2.1/24", "eth2=203.0.113.1/30", "eth3=203.0.113.5/30"),
                        "198.51.100.0/25 203.0.113.2 eth2 ecmp", "198.51.100.0/25 203.0.113.6 eth3 ecmp")
                .unit("dev-b", SECOND_FW, List.of("eth1=203.0.113.2/30", "eth2=198.51.100.1/25"),
                        "192.0.2.0/24 203.0.113.1 eth1")
                .unit("dev-c", THIRD_FW, List.of("eth1=203.0.113.6/30", "eth2=198.51.100.2/25"),
                        "192.0.2.0/24 203.0.113.5 eth1")
                .add("entry-policy", pathEntry(DB, "443"))
                .add("second-policy", pathSecond(EDGE, "dev-b", SECOND_FW, "443"))
                .add("third-policy", pathSecond("third-id", "dev-c", THIRD_FW, "22"));

        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("PARTLY", only(doc, "result"));
        assertTrue(only(doc, "path").contains(ENTRY_FW + " > " + SECOND_FW), only(doc, "path"));
        assertTrue(only(doc, "path").contains(ENTRY_FW + " > " + THIRD_FW), only(doc, "path"));
        assertTrue(only(doc, "answer").startsWith("the equal routes differ: "), only(doc, "answer"));
        assertTrue(only(doc, "answer").contains("blocked at " + THIRD_FW), only(doc, "answer"));
    }

    @Test
    void aPathThatLeavesTheKnownTopologyIsNotKnownBeyondTheLastFirewall() {
        ReportDocument doc = inLine(pathEntry("198.18.5.5", "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "443"))
                .raw(CLIENT, null);

        assertEquals("PATH NOT KNOWN", only(doc, "result"));
        assertEquals("path not known beyond " + SECOND_FW + ": leaves the known topology by the default route; so far "
                + ENTRY_FW + ": PASSES; " + SECOND_FW + ": PASSES", only(doc, "answer"));
        assertEquals("not known", only(doc, "passing"));
    }

    @Test
    void withoutATopologyNoPathIsGuessed() {
        ReportDocument doc = apart().raw(CLIENT, null);

        assertEquals("PATH NOT KNOWN", only(doc, "result"));
        assertEquals("path not known: no topology snapshot is held", only(doc, "answer"));
        assertEquals("the entry policy itself: PASSES", only(doc, "decisions"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("No topology snapshot")), doc.notices().toString());
    }

    // ------------------------------------------------------------------ the firewall beyond the known topology

    private static final String TUFIN_RUN = "22222222-aaaa-4bbb-8ccc-000000000002";
    private static final String SERVER_2 = "198.51.100.218";
    private static final String NOT_ASKED = "Firewall in front: not known: not asked in Tufin";

    private static String edgeLabel() {
        return "synthetic-raw-policy-edge [" + ReportFixtures.HOST_C + "]";
    }

    /** The two firewalls of {@link #twoFirewalls}, but no interface network holds the server and no topology is held. */
    private Estate apart() {
        return new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .device("dev-c", ReportFixtures.HOST_C, "203.0.113.1/24")
                .add("synthetic-raw-policy-entry", entryPolicy())
                .add("synthetic-raw-policy-edge", edgePolicy("CP"));
    }

    /**
     * A stored answer of Tufin for {@link #CLIENT} to {@code to} on tcp 443: one route per text, its firewalls written
     * {@code NAME=rule uid[=rule name[=vendor]]} and comma separated.
     */
    private static AccessPathStore.Pair tufinPair(String to, String... routes) {
        List<String> written = new ArrayList<>();
        List<AccessPathStore.RuleRow> rules = new ArrayList<>();
        for (String route : routes) {
            List<String> names = new ArrayList<>();
            for (String firewall : route.split(",")) {
                String[] part = firewall.split("=");
                names.add("{\"name\":\"" + part[0] + "\"}");
                rules.add(new AccessPathStore.RuleRow(part[0], part.length > 3 ? part[3] : "check_point", "NOTE", "1",
                        part.length > 2 ? part[2] : "r", part[1], "[]", false, "[]", false,
                        "[]", false, "[]", "Accept", null, null, false, null, null, null));
            }
            String list = "[" + String.join(",", names) + "]";
            written.add("{\"hops\":" + list + ",\"firewalls\":" + list + "}");
        }
        return new AccessPathStore.Pair(1, CLIENT, to, "tcp:443", "DONE", null, "OPEN_ROUTE", ReportFixtures.NOW,
                "{\"routes\":[" + String.join(",", written) + "]}", 0, 0, 0, rules);
    }

    private static final String TUFIN_ENTRY = "FW-TUFIN-ENTRY=synthetic-raw-rule-web";
    private static final String TUFIN_EDGE = "FW-TUFIN-EDGE=synthetic-raw-rule-edge-web";

    /** A table whose one network holds {@link #SERVER} and is served by one policy. */
    private static DcNetworkLookup holding(String policyId) {
        return table("198.51.100.128/25", null, DcNetworkRepository.Target.POLICY, policyId, null, null);
    }

    private static Map<?, ?> asked(Map<String, Object> answer) {
        return (Map<?, ?>) answer.get("tufin");
    }

    private static DcNetworkLookup table(String network, String secondSite, DcNetworkRepository.Target target, String policyId,
            DcNetworkRepository.Target secondTarget, String secondPolicyId) {
        var row = new DcNetworkRepository.Row(null, null, network, "vrf-blue", null, null, secondSite);
        return new DcNetworkLookup(List.of(row), List.of(new DcNetworkRepository.VrfMapping("vrf-blue", null, target, policyId,
                secondTarget, secondPolicyId)));
    }

    @Test
    void theRouteWalkNamesTheFirewallInFront() {
        Map<String, Object> answer = screen(inLine(pathEntry(DB, "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "443")), CLIENT,
                null, false);

        Map<String, Object> row = list(answer, "rows").get(0);
        assertEquals("PASSES", row.get("result"));
        assertEquals(EDGE, row.get("behind"));
        assertEquals("Behind second-policy [" + SECOND_FW + "], by the route walk", row.get("firewallNote"));
        assertEquals(0, asked(answer).get("accesses"));
    }

    @Test
    void theInterfaceNetworkOfOnePolicyNamesTheFirewallWhereNoTopologyIsHeld() {
        Estate estate = twoFirewalls("CP");

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);
        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("PARTLY", row.get("result"));
        assertEquals("Firewall in front: " + edgeLabel() + ", by the interface network", row.get("firewallNote"));
        assertEquals("PARTLY", only(doc, "result"));
        assertEquals(edgeLabel() + ", by the interface network", only(doc, "firewall_by"));
        assertTrue(only(doc, "answer").endsWith("destination firewall " + edgeLabel() + ", by the interface network"),
                only(doc, "answer"));
    }

    @Test
    void theDataCenterTableNamesTheFirewallAndASwitchThereMeansNoOtherOne() {
        Estate estate = apart();
        estate.dcTable = holding(EDGE);
        Map<String, Object> firewall = list(screen(estate, CLIENT, null, false), "rows").get(0);
        assertEquals("PARTLY", firewall.get("result"));
        assertEquals(EDGE, firewall.get("behind"));
        assertEquals("Firewall in front: " + edgeLabel() + ", by the data center network table", firewall.get("firewallNote"));

        estate.dcTable = table("198.51.100.0/25", null, DcNetworkRepository.Target.POLICY, EDGE, null, null);
        assertEquals(NOT_ASKED, list(screen(estate, CLIENT, null, false), "rows").get(0).get("firewallNote"),
                "a network that does not hold the destination says nothing");

        estate.dcTable = table("198.51.100.128/25", null, DcNetworkRepository.Target.SWITCH, null, null, null);
        Map<String, Object> answer = screen(estate, CLIENT, null, false);
        assertEquals("NO_OTHER_FIREWALL", list(answer, "rows").get(0).get("result"));
        assertEquals("Firewall in front: no other firewall (switch), by the data center network table",
                list(answer, "rows").get(0).get("firewallNote"));
        assertEquals(1, counts(answer).get("reachable"));
        assertEquals("NO OTHER FIREWALL", only(estate.raw(CLIENT, null), "result"));
    }

    @Test
    void aSecondSiteNetworkIsAnsweredByTheSecondTargetOfItsVrf() {
        Estate estate = apart();
        estate.dcTable = table("198.18.100.0/25", "198.51.100.128/25", DcNetworkRepository.Target.SWITCH, null,
                DcNetworkRepository.Target.POLICY, EDGE);

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);

        assertEquals("PARTLY", row.get("result"));
        assertEquals(EDGE, row.get("behind"));
        assertEquals("Firewall in front: " + edgeLabel() + ", by the data center network table", row.get("firewallNote"));
    }

    @Test
    void anInterfaceNetworkAndATableThatDisagreeGiveBothAnswersAndNeitherIsPicked() {
        Estate estate = twoFirewalls("CP");
        estate.dcTable = holding(ENTRY);

        Map<String, Object> answer = screen(estate, CLIENT, null, false);

        Map<String, Object> row = list(answer, "rows").get(0);
        assertEquals("TO_BE_CHECKED", row.get("result"));
        assertEquals(null, row.get("behind"));
        assertEquals("Firewall in front: the interface network says " + edgeLabel()
                + "; the data center network table says the entry firewall", row.get("firewallNote"));
        assertEquals(1, counts(answer).get("toBeChecked"));
        assertEquals(0, counts(answer).get("reachable"));
        assertEquals("TO BE CHECKED", only(estate.raw(CLIENT, null), "result"));
    }

    @Test
    void aPastedSourceBecomesAFinishedReportThroughTufin() {
        Estate estate = apart();

        // First step: the rules. The row is not known and the request for Tufin is ready.
        Map<String, Object> first = screen(estate, CLIENT, null, false);
        assertEquals("UNKNOWN", list(first, "rows").get(0).get("result"));
        assertEquals(1, asked(first).get("accesses"));
        assertEquals(List.of(CLIENT + " " + SERVER + " tcp 443"), asked(first).get("requests"));

        // Second step: Tufin's path passes the entry firewall and one more.
        estate.answers.add(tufinPair(SERVER, TUFIN_ENTRY + "," + TUFIN_EDGE));
        Map<String, Object> finished = screen(estate, CLIENT, null, false);
        ReportDocument doc = estate.raw(CLIENT, null);

        Map<String, Object> row = list(finished, "rows").get(0);
        assertEquals("PARTLY", row.get("result"));
        assertEquals(EDGE, row.get("behind"));
        assertEquals("Firewall in front: Tufin's opinion: passes " + edgeLabel(), row.get("firewallNote"));
        assertEquals(0, asked(finished).get("accesses"));
        assertEquals(1, asked(finished).get("answered"));
        assertEquals("PARTLY", only(doc, "result"));
        assertEquals("Tufin's opinion: passes " + edgeLabel(), only(doc, "firewall_by"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.contains("answered: 1, not answered: 0")), doc.notices().toString());
        assertFalse(doc.notices().stream().anyMatch(n -> n.contains("were not asked in Tufin")), doc.notices().toString());
    }

    @Test
    void tufinShowingOnlyTheEntryFirewallMeansNoOtherOne() {
        Estate estate = apart();
        estate.answers.add(tufinPair(SERVER, TUFIN_ENTRY));

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);

        assertEquals("NO_OTHER_FIREWALL", row.get("result"));
        assertEquals("Firewall in front: Tufin's opinion: no other firewall", row.get("firewallNote"));
        assertEquals("NO OTHER FIREWALL", only(estate.raw(CLIENT, null), "result"));
    }

    @Test
    void aTufinPathThatAvoidsTheEntryFirewallSaysSo() {
        Estate estate = apart();
        estate.answers.add(tufinPair(SERVER, TUFIN_EDGE));

        Map<String, Object> answer = screen(estate, CLIENT, null, false);
        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("NOT_THROUGH_ENTRY", list(answer, "rows").get(0).get("result"));
        assertEquals(1, counts(answer).get("notThroughEntry"));
        assertEquals(0, counts(answer).get("reachable"));
        assertEquals("NOT THROUGH ENTRY", only(doc, "result"));
        assertEquals("does not pass the entry firewall (Tufin's opinion: does not pass the entry firewall)", only(doc, "answer"));
    }

    @Test
    void withTufinOffTheRowsStayNotKnownAndAMaskedViewGetsNoRequest() {
        Estate estate = apart();

        ReportDocument doc = estate.raw(CLIENT, null);
        Map<String, Object> masked = screen(estate, CLIENT, null, true);

        assertEquals("PATH NOT KNOWN", only(doc, "result"));
        assertEquals("not known: not asked in Tufin", only(doc, "firewall_by"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("1 accesses") && n.contains("were not asked in Tufin")),
                doc.notices().toString());
        assertEquals(1, asked(masked).get("accesses"));
        assertEquals(List.of(), asked(masked).get("requests"));
    }

    @Test
    void tufinFailingForSomeRowsStillGivesACompleteResult() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        String client = entry.host("client", CLIENT);
        String https = entry.tcp("443");
        entry.rule("synthetic-raw-rule-web", "Accept", List.of(client), List.of(entry.host("server", SERVER)), List.of(https));
        entry.rule("synthetic-raw-rule-db", "Accept", List.of(client), List.of(entry.host("db", SERVER_2)), List.of(https));
        Estate estate = apart().add("synthetic-raw-policy-entry", entry.cleanup());
        estate.answers.add(tufinPair(SERVER, TUFIN_ENTRY + "," + TUFIN_EDGE));
        estate.answers.add(new AccessPathStore.Pair(2, CLIENT, SERVER_2, "tcp:443", "FAILED", "TUFIN_TIMEOUT", null, null, null,
                0, 0, 0, List.of()));

        Map<String, Object> answer = screen(estate, CLIENT, null, false);
        ReportDocument doc = estate.raw(CLIENT, null);

        assertEquals("PASSES", list(answer, "rows").get(0).get("result"));
        assertEquals("UNKNOWN", list(answer, "rows").get(1).get("result"));
        assertEquals("Firewall in front: not known: Tufin did not answer (TUFIN_TIMEOUT)",
                list(answer, "rows").get(1).get("firewallNote"));
        assertEquals(1, asked(answer).get("answered"));
        assertEquals(1, asked(answer).get("failed"));
        assertEquals(0, asked(answer).get("accesses"), "a failed access is not asked again by itself");
        assertEquals(List.of("WORKS", "PATH NOT KNOWN"), column(doc, "result"));
    }

    @Test
    void moreThanTwoHundredUnknownDestinationsAreAskedInSeveralRequests() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        String client = entry.host("client", CLIENT);
        String https = entry.tcp("443");
        for (int i = 0; i < 250; i++) {
            entry.rule("permit-" + i, "Accept", List.of(client), List.of(entry.host("host-" + i, "198.18.200." + i)),
                    List.of(https));
        }
        Estate estate = apart().add("synthetic-raw-policy-entry", entry.cleanup());

        Map<String, Object> answer = screen(estate, CLIENT, null, false);

        assertEquals(250, asked(answer).get("accesses"));
        assertEquals(0, asked(answer).get("beyondLimit"));
        assertEquals(List.of(200, 50), ((List<?>) asked(answer).get("requests")).stream()
                .map(request -> request.toString().split("\n").length).toList());
    }

    @Test
    void whereTheWalkLeavesTheTopologyTufinContinuesItButCannotDropAFirewallTheWalkCrossed() {
        Estate estate = inLine(pathEntry("198.18.5.5", "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "443"));
        String entry = "FW-TUFIN-ENTRY=web";

        estate.answers.add(tufinPair("198.18.5.5", entry + ",FW-TUFIN-SECOND=permit"));
        ReportDocument agrees = estate.raw(CLIENT, null);
        assertEquals("WORKS", only(agrees, "result"), only(agrees, "answer"));
        assertEquals("Tufin's opinion: passes second-policy [" + SECOND_FW + "]", only(agrees, "firewall_by"));

        estate.answers.set(0, tufinPair("198.18.5.5", entry));
        ReportDocument disagrees = estate.raw(CLIENT, null);
        assertEquals("TO BE CHECKED", only(disagrees, "result"));
        assertEquals("to be checked: the routes cross second-policy [" + SECOND_FW + "]; Tufin's opinion: no other firewall",
                only(disagrees, "answer"));
    }

    // ------------------------------------------------------------------ which stored policy a firewall of Tufin runs

    private static final String WEB_ID = "ad730063-1111-4bbb-8ccc-0000000000a1";
    private static final String EDGE_ID = "ad730063-2222-4bbb-8ccc-0000000000b2";

    /** As Tufin writes an id the stored policy holds in lower case without braces. */
    private static String tufinSpelling(String id) {
        return "{" + id.toUpperCase(java.util.Locale.ROOT) + "}";
    }

    private static Policy serverPolicy(String policyId, String vendor, String deviceId, String deviceName, String rule) {
        Policy policy = new Policy(policyId, vendor).on(deviceId, deviceName);
        policy.rule(rule, "Accept", List.of("any"), List.of(policy.host("synthetic-raw-host-server", SERVER)),
                List.of(policy.tcp("443")));
        return policy.cleanup();
    }

    /** {@link #apart} with rule ids in UUID form. */
    private Estate apartWithIds() {
        return apart()
                .add("synthetic-raw-policy-entry", serverPolicy(ENTRY, "CP", "dev-a", ReportFixtures.HOST_A, WEB_ID))
                .add("synthetic-raw-policy-edge", serverPolicy(EDGE, "CP", "dev-c", ReportFixtures.HOST_C, EDGE_ID));
    }

    @Test
    void ruleIdsInTufinsSpellingTieTheStoredPolicy() {
        Estate estate = apartWithIds();
        estate.answers.add(tufinPair(SERVER,
                "FW-TUFIN-ENTRY=" + tufinSpelling(WEB_ID) + ",FW-TUFIN-EDGE=" + tufinSpelling(EDGE_ID)));

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);

        assertEquals("Firewall in front: Tufin's opinion: passes " + edgeLabel(), row.get("firewallNote"));
        assertEquals(EDGE, row.get("behind"));
        assertEquals("Tufin's opinion: passes " + edgeLabel(), only(estate.raw(CLIENT, null), "firewall_by"));
    }

    @Test
    void aRouteWithoutTheEntryFirewallIsStillFoundWithTufinsSpelling() {
        Estate estate = apartWithIds();
        estate.answers.add(tufinPair(SERVER, "FW-TUFIN-EDGE=" + tufinSpelling(EDGE_ID)));

        assertEquals("NOT_THROUGH_ENTRY", list(screen(estate, CLIENT, null, false), "rows").get(0).get("result"));
    }

    @Test
    void aPaloAltoFirewallIsTiedByItsRuleNamesNeverByTufinsIds() {
        Estate estate = apart().add("synthetic-raw-policy-edge", edgePolicy("PAN"));
        estate.answers.add(tufinPair(SERVER, TUFIN_ENTRY + ",FW-TUFIN-EDGE=" + tufinSpelling(EDGE_ID)
                + "=synthetic-raw-rule-edge-web=Paloalto"));

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);
        assertEquals("Firewall in front: Tufin's opinion: passes " + edgeLabel(), row.get("firewallNote"));

        estate.answers.set(0, tufinPair(SERVER, TUFIN_ENTRY + ",FW-TUFIN-EDGE=synthetic-raw-rule-edge-web=other=Paloalto"));
        Map<String, Object> other = list(screen(estate, CLIENT, null, false), "rows").get(0);
        assertEquals("UNKNOWN", other.get("result"), "an equal id is not Palo Alto's proof");
    }

    @Test
    void twoPoliciesHoldingTheSameRuleIdsLeaveTheFirewallUntied() {
        Estate estate = apartWithIds().device("dev-b", ReportFixtures.HOST_B, "198.18.77.1/24")
                .add("synthetic-raw-policy-twin", serverPolicy("twin-id", "CP", "dev-b", ReportFixtures.HOST_B, EDGE_ID));
        estate.answers.add(tufinPair(SERVER,
                "FW-TUFIN-ENTRY=" + tufinSpelling(WEB_ID) + ",FW-TUFIN-EDGE=" + tufinSpelling(EDGE_ID)));

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);

        assertEquals("UNKNOWN", row.get("result"), "every stored policy passes, the firewall may be none of them");
        assertEquals("Firewall in front: not known: Tufin names a firewall that matches no one stored policy; "
                + "not tied to a stored policy: FW-TUFIN-EDGE", row.get("firewallNote"));
    }

    @Test
    void anUntiedFirewallBesideTiedOnesNamesBothAndTheRowStaysUnknown() {
        Estate estate = apart();
        estate.answers.add(tufinPair(SERVER, TUFIN_ENTRY + "," + TUFIN_EDGE + ",FW-TUFIN-OTHER=synthetic-raw-rule-nowhere"));

        Map<String, Object> row = list(screen(estate, CLIENT, null, false), "rows").get(0);

        assertEquals("UNKNOWN", row.get("result"));
        assertEquals("Firewall in front: not known: Tufin names a firewall that matches no one stored policy; its path "
                + "passes " + edgeLabel() + "; not tied to a stored policy: FW-TUFIN-OTHER", row.get("firewallNote"));
    }

    private static DcNetworkLookup dcTable(String policyId) {
        var row = new DcNetworkRepository.Row(null, null, "198.51.100.0/25", "vrf-blue", null, null, null);
        return new DcNetworkLookup(List.of(row), List.of(new DcNetworkRepository.VrfMapping("vrf-blue", null,
                DcNetworkRepository.Target.POLICY, policyId, null, null)));
    }

    @Test
    void aDataCenterTableThatContradictsTheWalkMakesTheRowToBeChecked() {
        Estate estate = inLine(pathEntry(DB, "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "443"));

        estate.dcTable = dcTable(EDGE);
        ReportDocument agrees = estate.raw(CLIENT, null);
        assertEquals("WORKS", only(agrees, "result"));
        assertEquals("names second-policy [" + SECOND_FW + "]", only(agrees, "table"));

        estate.dcTable = dcTable(ENTRY);
        ReportDocument contradicts = estate.raw(CLIENT, null);
        assertEquals("TO BE CHECKED", only(contradicts, "result"));
        assertEquals("to be checked: the walk says \"works\" through " + ENTRY_FW + " > " + SECOND_FW
                + "; the data center table says names entry-policy [" + ENTRY_FW + "]", only(contradicts, "answer"));
    }

    @Test
    void whatTheWalkLimitLeavesIsNamedNotDropped() {
        var graph = inLine(pathEntry(DB, "443"), pathSecond(EDGE, "dev-b", SECOND_FW, "443")).topology().orElseThrow();
        var follower = new RouteFollower(graph, ReportFixtures.NOW, 1);
        var source = Intervals.network(CLIENT).orElseThrow();
        var starts = follower.starts(source, graph.nodes().stream().map(TopologyGraph.Node::nodeId).toList());

        var followed = follower.follow(source, starts, Intervals.network("198.51.100.0/24").orElseThrow());

        assertEquals(1, starts.size());
        assertEquals(List.of("198.51.100.0/25"), followed.parts().stream().map(p -> p.addresses().text()).toList());
        assertEquals("198.51.100.128/25", followed.notComputed().text());
        assertEquals(1, follower.walks());
    }

    @Test
    void theReportComputesMoreRowsThanTheScreenAndTheScreenSaysHowManyItLeftOut() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ENTRY_FW);
        entry.host("client", CLIENT);
        List<String> destinations = new ArrayList<>();
        for (int i = 0; i < 2_400; i++) destinations.add(entry.host("host-" + i, "198.51.100." + (2 + i % 120)));
        entry.rule("permit", "Accept", List.of("client"), destinations, List.of(entry.tcp("443")));
        Estate estate = inLine(entry.cleanup(), pathSecond(EDGE, "dev-b", SECOND_FW, "443"));

        long started = System.nanoTime();
        ReportDocument doc = assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(40)), () -> estate.raw(CLIENT, null));
        System.out.println("source reach report, 2400 rows, 2 firewalls: "
                + Duration.ofNanos(System.nanoTime() - started).toMillis() + " ms");

        assertEquals(2_400, table(doc, SourceReachReportBuilder.PATHS).rows().size());
        assertEquals(2_400, table(doc, SourceReachReportBuilder.MATRIX).rows().size());
        assertFalse(doc.notices().stream().anyMatch(n -> n.contains("more destinations were not computed")),
                doc.notices().toString());
        assertTrue(column(doc, "result").stream().allMatch("WORKS"::equals));

        Map<String, Object> answer = screen(estate, CLIENT, null, false);
        assertEquals(400, list(answer, "groups").get(0).get("destinationsNotComputed"));
    }

    @Test
    void theMaskedPathSheetCarriesNoRealNameOrAddress() throws Exception {
        Estate estate = inLine(pathEntry(DB, "443", "8080"), pathSecond(EDGE, "dev-b", SECOND_FW, "443"));
        estate.dcTable = dcTable(ENTRY);
        ReportDocument masked = estate.project(CLIENT, null, ProjectionMode.MASKED);

        String scan = new String(new CsvReportRenderer().render(masked), StandardCharsets.UTF_8);
        for (String real : List.of("synthetic-raw", ENTRY_FW, SECOND_FW, "vrf-blue", CLIENT, DB, "entry-policy",
                "second-policy")) {
            assertFalse(scan.contains(real), "MASKED leaks " + real);
        }
        assertEquals("TO BE CHECKED", only(masked, "result"));
    }

    @Test
    void twoHundredFiftyRulesFollowedOverTwoFirewallsStayWithinTheReportTime() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ENTRY_FW);
        entry.host("client", CLIENT);
        entry.tcp("443");
        for (int i = 0; i < 250; i++) {
            entry.rule("permit-" + i, "Accept", List.of("client"), List.of(entry.host("host-" + i, "198.51.100." + i % 250)),
                    List.of("tcp-443"));
        }
        List<String> more = new ArrayList<>();
        for (int i = 0; i < 2_000; i++) more.add("198.19." + i / 250 + "." + i % 250 + "/32 203.0.113.2 eth2");
        Estate estate = inLine(entry.cleanup(), pathSecond(EDGE, "dev-b", SECOND_FW, "443"), more.toArray(String[]::new));

        long started = System.nanoTime();
        ReportDocument doc = assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(20)), () -> estate.raw(CLIENT, null));
        System.out.println("source reach path report, 250 rules, 2000 routes: "
                + Duration.ofNanos(System.nanoTime() - started).toMillis() + " ms");

        assertEquals(250, table(doc, SourceReachReportBuilder.PATHS).rows().size());
        assertTrue(column(doc, "result").stream().allMatch("WORKS"::equals), column(doc, "result").toString());
    }

    // ------------------------------------------------------------------ size

    @Test
    void aHundredPoliciesAndTwoHundredFiftyEntryRulesFinishInTime() {
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24");
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        entry.host("client", CLIENT);
        entry.tcp("443");
        for (int i = 0; i < 250; i++) {
            entry.rule("permit-" + i, "Accept", List.of("client"), List.of(entry.host("host-" + i, "198.18.200." + i)),
                    List.of("tcp-443"));
        }
        estate.add("synthetic-raw-policy-entry", entry.cleanup());
        for (int p = 0; p < 100; p++) {
            estate.device("dev-" + p, "synthetic-raw-gw-" + p, "198.18." + p + ".1/24");
            Policy other = new Policy("other-" + p, "CP").on("dev-" + p, "synthetic-raw-gw-" + p);
            other.tcp("443");
            for (int i = 0; i < 250; i++) {
                other.rule("permit-" + i, "Accept", List.of("any"), List.of(other.host("host-" + i, "198.18.200." + i)),
                        List.of("tcp-443"));
            }
            estate.add("synthetic-raw-policy-" + p, other.cleanup());
        }

        ReportDocument doc = assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(60)), () -> {
            ReportDocument built = estate.raw(CLIENT, null);
            new XlsxReportRenderer().render(built);
            new PdfReportRenderer().render(built);
            return built;
        });

        assertEquals(250, table(doc, SourceReachReportBuilder.MATRIX).rows().size());
        assertEquals(8 + 101, table(doc, SourceReachReportBuilder.MATRIX).columns().size());
        assertEquals(250, table(doc, SourceReachReportBuilder.SUMMARY).rows().size());
        assertEquals("PASSES", value(doc, SourceReachReportBuilder.SUMMARY, 0, "result"));
    }

    // ------------------------------------------------------------------ rules for named users, layers and parts

    /** An entry policy with one rule of named users before one the address proves. */
    private Estate userAndAddressRules() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        entry.rule("synthetic-raw-rule-staff", "Accept", List.of(entry.role("synthetic-raw-role")),
                List.of(entry.host("synthetic-raw-host-files", "203.0.113.218")), List.of(entry.tcp("445")));
        entry.rule("synthetic-raw-rule-web", "Accept", List.of(entry.host("synthetic-raw-host-client", CLIENT)),
                List.of(entry.host("synthetic-raw-host-server", SERVER)), List.of(entry.tcp("443")));
        return new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .device("dev-c", ReportFixtures.HOST_C, "198.51.100.1/24")
                .add("synthetic-raw-policy-entry", entry.cleanup())
                .add("synthetic-raw-policy-edge", edgePolicy("CP"));
    }

    @Test
    void theScreenCountsTheRulesTheAddressDecidesAndKeepsTheOnesForNamedUsersApart() {
        Map<String, Object> answer = screen(userAndAddressRules(), CLIENT, null, false);

        assertEquals(List.of(false, true), list(answer, "rows").stream().map(r -> r.get("needsUser")).toList());
        assertEquals("2", list(answer, "rows").get(0).get("ruleNumber"));
        assertEquals(1, counts(answer).get("reachable"));
        assertEquals(0, counts(answer).get("undecided"));
        Map<?, ?> users = (Map<?, ?>) answer.get("userCounts");
        assertEquals(1, users.get("rows"));
        assertEquals(1, users.get("undecided"));
        assertEquals(0, users.get("reachable"));
        assertEquals(List.of(Map.of("reason", "user or category constraint", "rows", 1)), users.get("reasons"));
        assertEquals(2, list(answer, "groups").get(0).get("entryRules"));
        assertEquals(1, list(answer, "groups").get(0).get("userEntryRules"));
    }

    @Test
    void theReportListsTheNamedUserRulesAfterTheOthersInEverySheet() {
        ReportDocument doc = userAndAddressRules().raw(CLIENT, null);

        for (String id : List.of(SourceReachReportBuilder.PATHS, SourceReachReportBuilder.SUMMARY,
                SourceReachReportBuilder.MATRIX, SourceReachReportBuilder.PORTS)) {
            List<String> applies = new ArrayList<>();
            for (int i = 0; i < table(doc, id).rows().size(); i++) applies.add(value(doc, id, i, "applies_to"));
            assertEquals("the source address", applies.get(0), id);
            assertEquals("named users only", applies.get(applies.size() - 1), id);
            assertEquals(applies.stream().sorted(Collections.reverseOrder()).toList(), applies, id);
        }
        assertTrue(doc.notices().stream().anyMatch(n -> n.contains("apply only to the named users")), doc.notices().toString());
    }

    @Test
    void aLaterLayerThatIsNotKnownSaysWhatEachLayerSays() {
        Policy entry = entryPolicy().nextLayer("synthetic-raw-layer-apps");
        entry.objects.put("synthetic-raw-dynamic", new PolicySnapshot.PolicyObject("synthetic-raw-dynamic",
                "synthetic-raw-dynamic", "dynamic-object", List.of(), List.of(), "DYNAMIC"));
        entry.rule("synthetic-raw-rule-apps", "Accept", List.of("any"), List.of("synthetic-raw-dynamic"), List.of("any"));
        Estate estate = new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .add("synthetic-raw-policy-entry", entry);

        Map<String, Object> answer = screen(estate, CLIENT, null, false);

        Map<String, Object> row = list(answer, "rows").stream()
                .filter(r -> "synthetic-raw-host-server".equals(r.get("destination"))).findFirst().orElseThrow();
        assertEquals("UNKNOWN", row.get("result"));
        String words = "Layer 1 permits by rule 1. Layer 2 (synthetic-raw-layer-apps): not known, "
                + "dynamic or unsupported object type.";
        assertEquals(words, list(answer, "cells").get((Integer) row.get("entry")).get("layerWords"));
        ReportDocument doc = estate.raw(CLIENT, null);
        assertTrue(table(doc, SourceReachReportBuilder.PORTS).rows().stream()
                .anyMatch(line -> line.stream().anyMatch(c -> c.text().contains(words))), words);
        assertTrue(value(doc, SourceReachReportBuilder.SUMMARY, 0, "unknown").contains(words));
        // A masked view hides the layer's name and keeps what is said of it.
        Map<String, Object> masked = screen(estate, CLIENT, null, true);
        String hidden = list(masked, "cells").stream().map(c -> String.valueOf(c.get("layerWords")))
                .filter(w -> w.startsWith("Layer 1")).findFirst().orElseThrow();
        assertFalse(hidden.contains("synthetic-raw"), hidden);
        assertTrue(hidden.contains("): not known, dynamic or unsupported object type."), hidden);
    }

    /**
     * Two sources and two destinations no firewall is known for: {@code first} drops one of them for both, {@code last}
     * drops everything of the second source. {@code first} is compared first.
     */
    private Estate partsEstate() {
        Policy entry = new Policy(ENTRY, "CP").on("dev-a", ReportFixtures.HOST_A);
        entry.rule("synthetic-raw-rule-web", "Accept",
                List.of(entry.host("synthetic-raw-host-client", CLIENT), entry.host("synthetic-raw-host-client2", CLIENT_2)),
                List.of(entry.host("synthetic-raw-host-x", "203.0.113.7"), entry.host("synthetic-raw-host-y", "203.0.113.8")),
                List.of(entry.tcp("443")));
        Policy first = new Policy("first-id", "CP").on("dev-first", "FW-TANGO-01");
        first.rule("synthetic-raw-rule-x", "Drop", List.of("any"),
                List.of(first.host("synthetic-raw-host-x", "203.0.113.7")), List.of("any"));
        first.rule("synthetic-raw-rule-pass-first", "Accept", List.of("any"), List.of("any"), List.of("any"));
        Policy middle = new Policy("middle-id", "CP").on("dev-middle", "FW-TANGO-02");
        middle.rule("synthetic-raw-rule-pass-middle", "Accept", List.of("any"), List.of("any"), List.of("any"));
        Policy last = new Policy("last-id", "CP").on("dev-last", "FW-TANGO-03");
        last.rule("synthetic-raw-rule-second", "Drop", List.of(last.host("synthetic-raw-host-client2", CLIENT_2)),
                List.of("any"), List.of("any"));
        last.rule("synthetic-raw-rule-pass-last", "Accept", List.of("any"), List.of("any"), List.of("any"));
        return new Estate().device("dev-a", ReportFixtures.HOST_A, "192.0.2.1/24")
                .device("dev-first", "FW-TANGO-01", "198.18.1.1/24").device("dev-middle", "FW-TANGO-02", "198.18.2.1/24")
                .device("dev-last", "FW-TANGO-03", "198.18.3.1/24")
                .add("synthetic-raw-policy-1-entry", entry.cleanup()).add("synthetic-raw-policy-2-first", first)
                .add("synthetic-raw-policy-3-middle", middle).add("synthetic-raw-policy-4-last", last);
    }

    private static Map<String, Object> part(Estate estate, String sources, boolean late,
            SourceReachView.Earlier earlier) {
        return SourceReachView.of(estate, estate.data.devices, sources, null, List.of(), false, true, 1, ReportFixtures.NOW,
                () -> { }, () -> late, earlier);
    }

    @SuppressWarnings("unchecked")
    private static SourceReachView.Earlier after(Map<String, Object> part) {
        return new SourceReachView.Earlier(Set.copyOf((List<String>) part.get("evaluatedPolicyIds")),
                (String) part.get("resume"));
    }

    /** Per source, destination and policy what the cells of these parts say. */
    private static Map<String, Object> cellsOf(List<Map<String, Object>> parts) {
        Map<String, Object> out = new java.util.TreeMap<>();
        for (Map<String, Object> answer : parts) {
            for (Map<String, Object> row : list(answer, "rows")) {
                Map<String, Object> group = list(answer, "groups").get((Integer) row.get("group"));
                for (Object source : (List<?>) group.get("sources")) {
                    for (Object index : (List<?>) row.get("others")) {
                        Map<String, Object> cell = list(answer, "cells").get((Integer) index);
                        out.put(source + " " + row.get("destination") + " " + cell.get("policyId"), cell);
                    }
                }
            }
        }
        return out;
    }

    private static List<String> results(Map<String, Object> answer) {
        return list(answer, "rows").stream().flatMap(row -> ((List<?>) list(answer, "groups")
                .get((Integer) row.get("group")).get("sources")).stream()
                .map(source -> source + " " + row.get("destination") + " " + row.get("result"))).sorted().toList();
    }

    @Test
    void aPartialMatrixAndTheRequestForTheRestTogetherEqualTheWholeOne() {
        Estate estate = partsEstate();
        String sources = CLIENT + " " + CLIENT_2;
        Map<String, Object> whole = part(estate, sources, false, null);
        assertFalse(whole.containsKey("resume"));

        Map<String, Object> first = part(estate, sources, true, null);

        assertEquals(2, ((List<?>) first.get("policiesNotEvaluated")).size());
        assertEquals(List.of("first-id"), first.get("evaluatedPolicyIds"));
        assertTrue(results(first).stream().allMatch(r -> r.endsWith("UNKNOWN")), results(first).toString());

        estate.loads.clear();
        Map<String, Object> rest = part(estate, sources, false, after(first));

        assertEquals(List.of(ENTRY, "last-id", "middle-id"), estate.loads.stream().sorted().toList());
        assertFalse(rest.containsKey("resume"));
        assertEquals(results(whole), results(rest));
        assertEquals(counts(whole), counts(rest));
        assertEquals(1, counts(rest).get("reachable"), "what the first part's firewall dropped stays not known");
        assertEquals(list(whole, "groups"), list(rest, "groups"));
        assertEquals(cellsOf(List.of(whole)), cellsOf(List.of(first, rest)));

        // One policy at a time: every part adds one, and the last one says what the whole matrix says.
        Map<String, Object> next = part(estate, sources, true, after(first));
        assertEquals(List.of("first-id", "middle-id"), next.get("evaluatedPolicyIds"));
        Map<String, Object> last = part(estate, sources, true, after(next));
        assertFalse(last.containsKey("resume"));
        assertEquals(results(whole), results(last));
        assertEquals(cellsOf(List.of(whole)), cellsOf(List.of(first, next, last)));
    }

    @Test
    void theRestOfAnAnswerIsRefusedWhenItIsNoneOrTheRulesChanged() {
        Estate estate = partsEstate();
        Map<String, Object> first = part(estate, CLIENT, true, null);

        ReportService.Refusal broken = assertThrows(ReportService.Refusal.class,
                () -> part(estate, CLIENT, false, new SourceReachView.Earlier(Set.of(), "v1.nothing")));
        assertEquals("BAD_REQUEST", broken.code());
        ReportService.Refusal changed = assertThrows(ReportService.Refusal.class,
                () -> part(estate, CLIENT + " " + CLIENT_2, false, after(first)));
        assertEquals("SOURCE_REACH_CHANGED", changed.code());
    }

    @Test
    void aTimeLimitBeforeAnyPolicyIsComparedEndsThePartialAnswerToo() {
        Estate estate = partsEstate();
        assertThrows(SourceReachView.TimeUp.class, () -> SourceReachView.of(estate, estate.data.devices, CLIENT, null,
                List.of(), false, true, 1, ReportFixtures.NOW, () -> {
                    if (!estate.loads.isEmpty()) throw new SourceReachView.TimeUp();
                }, () -> false, null));
    }
}
