package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassCount;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RunState;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.SourceKind;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;

/**
 * Topology source storage (V439, F5 by V451) on PostgreSQL: write, replace, a partial run that keeps the earlier rows with
 * their age, two sources apart, the masked read and no column that could hold a raw name. Synthetic values only.
 */
class TopologySourceStorageTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Instant AT = Instant.parse("2026-12-24T06:00:00Z");
    private static final byte[] KEY = "k".repeat(32).getBytes(StandardCharsets.UTF_8);
    private static final TopologyNameSealer SEALER = new TopologyNameSealer(KEY);

    private static Ui2PostgresFixture fixture;
    private static JooqTopologySourceRepository repository;
    private static String credential;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("topology_source_storage");
        repository = new JooqTopologySourceRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
        try (Connection db = fixture.appConnection()) {
            credential = Ui2Rows.insertCredentialReference(db);
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static String device(String vendor) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "topology_fixture");
            try (Statement statement = db.createStatement()) {
                statement.execute(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED").replace("harness-vendor", vendor));
            }
            db.commit();
        }
        return id;
    }

    private static Sealed seal(Namespace namespace, String identity) {
        return SEALER.seal(namespace, identity);
    }

    private static RequestResult ok(Request request, Instant at, TopologyRow... rows) {
        return new RequestResult(request, Outcome.OK, rows.length, at, List.of(rows));
    }

    private static TopologyRow.Route route(String destination, String nextHop) {
        return new TopologyRow.Route(seal(Namespace.L3OUT, "synthetic-l3out").key(), null, destination, "IP", nextHop, null);
    }

    /** One row of every APIC table. */
    private static List<RequestResult> apicRead(Instant at, String routeDestination) {
        Sealed tenant = seal(Namespace.TENANT, "synthetic-tenant");
        Sealed vrf = seal(Namespace.VRF, "uni/tn-synthetic-tenant/ctx-synthetic-vrf");
        Sealed bd = seal(Namespace.BRIDGE_DOMAIN, "synthetic-bd-dn");
        Sealed l3out = seal(Namespace.L3OUT, "synthetic-l3out");
        Sealed epg = seal(Namespace.EPG, "synthetic-epg-dn");
        Sealed ext = seal(Namespace.EXTERNAL_EPG, "synthetic-ext-dn");
        Sealed contract = seal(Namespace.CONTRACT, "synthetic-contract-dn");
        Sealed graph = seal(Namespace.GRAPH, "synthetic-graph-dn");
        Sealed policy = seal(Namespace.REDIRECT_POLICY, "synthetic-redirect-dn");
        var subject = seal(Namespace.SUBJECT, "synthetic-subject").key();
        var filter = seal(Namespace.FILTER, "synthetic-filter").key();
        return List.of(
                ok(Request.A1, at, new TopologyRow.AciObject("VRF", vrf, tenant, null, "enforced", null, null, null)),
                ok(Request.A2, at,
                        new TopologyRow.AciObject("BD", bd, tenant, vrf.key(), null, null, null, "yes"),
                        new TopologyRow.AciSubnet("BD", bd.key(), "192.0.2.0/24", "192.0.2.1", List.of("public"))),
                ok(Request.A3, at,
                        new TopologyRow.AciObject("EPG", epg, tenant, bd.key(), "unenforced", "no", "no", null),
                        new TopologyRow.ContractRelation(epg.key(), "CONSUMES", contract.key())),
                ok(Request.A4, at, new TopologyRow.AciObject("L3OUT", l3out, tenant, vrf.key(), null, null, null, null)),
                ok(Request.A5, at,
                        new TopologyRow.AciObject("EXTERNAL_EPG", ext, tenant, l3out.key(), null, "no", null, null),
                        new TopologyRow.AciSubnet("EXTERNAL_EPG", ext.key(), "198.51.100.0/24", null,
                                List.of("import-security")),
                        new TopologyRow.ContractRelation(ext.key(), "PROVIDES", contract.key())),
                ok(Request.A6, at, new TopologyRow.Address("ACI_L3OUT_IF", l3out.key(), "203.0.113.2/29", null, null)),
                ok(Request.A7, at, route(routeDestination, "203.0.113.1")),
                ok(Request.A9, at, new TopologyRow.FilterEntry(filter, "ip", "tcp", "unspecified", "unspecified",
                        "443", "443")),
                ok(Request.A10, at, new TopologyRow.AciObject("VZANY", vrf, tenant, vrf.key(), null, "no", null, null)),
                ok(Request.A8, at,
                        new TopologyRow.Contract(contract, seal(Namespace.CONTRACT_NAME, "synthetic-contract").key(), tenant,
                                "context"),
                        new TopologyRow.ContractClause(contract.key(), subject, "FILTER", "BOTH", filter, "permit", "yes",
                                null),
                        new TopologyRow.ContractClause(contract.key(), subject, "GRAPH", "BOTH", null, null, null,
                                graph.key())),
                ok(Request.A11, at, new TopologyRow.GraphNode(graph, seal(Namespace.GRAPH_NAME, "synthetic-graph").key(),
                        seal(Namespace.GRAPH_NODE, "synthetic-node-dn").key(),
                        seal(Namespace.NODE_NAME, "synthetic-node").key(), null, "GoTo", "Redirect", null)),
                ok(Request.A12, at, new TopologyRow.DeviceSelection(seal(Namespace.DEVICE_SELECTION, "synthetic-sel").key(),
                        seal(Namespace.CONTRACT_NAME, "synthetic-contract").key(),
                        seal(Namespace.GRAPH_NAME, "synthetic-graph").key(), seal(Namespace.NODE_NAME, "synthetic-node").key(),
                        "consumer", policy.key(), bd.key(), null,
                        seal(Namespace.LOGICAL_DEVICE, "synthetic-ldev").key())),
                ok(Request.A13, at,
                        new TopologyRow.RedirectPolicy(policy, "sip-dip-prototype", "no", "no", "permit", "L3"),
                        new TopologyRow.RedirectDestination(policy.key(), "192.0.2.10")),
                ok(Request.A14, at, new TopologyRow.GraphNode(graph, null, null, null, contract.key(), "GoTo", "Redirect",
                        "applied")));
    }

    /** One row of every NetScaler table. */
    private static List<RequestResult> netscalerRead(Instant at) {
        Sealed vs = seal(Namespace.VIRTUAL_SERVER, "synthetic-vs");
        Sealed cs = seal(Namespace.VIRTUAL_SERVER, "synthetic-cs");
        Sealed group = seal(Namespace.SERVICE_GROUP, "synthetic-group");
        Sealed service = seal(Namespace.SERVICE, "synthetic-service");
        var real = seal(Namespace.REAL_SERVER, "synthetic-server").key();
        return List.of(
                ok(Request.N15, at, new TopologyRow.LbSetting("no", "yes", "no", null)),
                ok(Request.N5, at,
                        new TopologyRow.Address("LB_SNIP", null, "192.0.2.20/24", 0, null),
                        new TopologyRow.Address("LB_VIP", null, "198.51.100.20/32", 0, null),
                        new TopologyRow.LbSetting(null, null, null, "no")),
                ok(Request.N6, at, new TopologyRow.Address("LB_VLAN_BINDING", null, "192.0.2.20/24", null, 120)),
                ok(Request.N7, at, new TopologyRow.Route(null, 0, "0.0.0.0/0", "IP", "192.0.2.1", null)),
                ok(Request.N9, at, new TopologyRow.VirtualServer(vs, "LB", 0, "198.51.100.20", null, null, 0, 443, "SSL",
                        "IP", "yes", "no", "unknown", "no", "no")),
                ok(Request.N11a, at, new TopologyRow.Binding(vs.key(), "SERVICE_GROUP", group.key())),
                ok(Request.N11b, at, new TopologyRow.Binding(vs.key(), "SERVICE", service.key())),
                ok(Request.N12a, at, new TopologyRow.BackendGroup("SERVICE_GROUP", group, 0, "SSL", "no")),
                ok(Request.N12b, at, new TopologyRow.Backend("MEMBER", group.key(), real, "203.0.113.30", 8443, null, null)),
                ok(Request.N12c, at,
                        new TopologyRow.BackendGroup("SERVICE", service, 0, "HTTP", null),
                        new TopologyRow.Backend("MEMBER", service.key(), real, "203.0.113.31", 80, null, null)),
                ok(Request.N12d, at, new TopologyRow.Backend("SERVER", null, real, "203.0.113.30", null, 0, "no")),
                ok(Request.N13a, at, new TopologyRow.VirtualServer(cs, "CS", 0, null, "198.51.100.0", "255.255.255.0", null,
                        80, "HTTP", null, "unknown", "unknown", "unknown", "unknown", "unknown")),
                ok(Request.N13b, at, new TopologyRow.Binding(cs.key(), "LB_SERVER", vs.key())));
    }

    /** One row of every F5 table, S1 to S10. */
    private static List<RequestResult> f5Read(Instant at) {
        Sealed vs = seal(Namespace.VIRTUAL_SERVER, "synthetic-f5-vs");
        Sealed forwarding = seal(Namespace.VIRTUAL_SERVER, "synthetic-f5-forwarding");
        Sealed pool = seal(Namespace.SERVICE_GROUP, "synthetic-f5-pool");
        var vlan = seal(Namespace.VLAN, "synthetic-f5-vlan").key();
        var group = seal(Namespace.TRAFFIC_GROUP, "synthetic-f5-traffic-group").key();
        var snatPool = seal(Namespace.SNAT_POOL, "synthetic-f5-snat-pool").key();
        var translation = seal(Namespace.SNAT_TRANSLATION, "synthetic-f5-translation").key();
        return List.of(
                ok(Request.S1, at, new TopologyRow.SoftwareVersion("21.1")),
                new RequestResult(Request.S2, Outcome.OK, 1, at, List.of()),
                ok(Request.S3, at, new TopologyRow.RouteDomain(0, null, "yes", List.of(vlan))),
                ok(Request.S4, at,
                        new TopologyRow.SelfAddress("192.0.2.5/24", 0, "no", vlan, group),
                        new TopologyRow.SelfAddress("192.0.2.6/24", 0, "yes", vlan, group),
                        new TopologyRow.SelfAddress(null, null, "unknown", null, null)),
                ok(Request.S5, at, new TopologyRow.Route(null, 0, "198.51.100.0/25", "IP", "192.0.2.1", null)),
                ok(Request.S6, at,
                        new TopologyRow.DeviceTableRoute(0, "198.51.100.0/25", "IP", "192.0.2.254"),
                        new TopologyRow.DeviceTableRoute(null, null, "UNKNOWN", null)),
                ok(Request.S7, at,
                        new TopologyRow.F5VirtualServer(vs, "UNKNOWN", 0, "198.51.100.50", "255.255.255.255", 443, "TCP",
                                "203.0.113.0/24", "yes", "unknown", "unknown", "enabled", List.of(vlan), "yes", "snat",
                                snatPool, "unknown", "unknown"),
                        new TopologyRow.F5VirtualServer(forwarding, "FORWARDING", null, null, null, null, null, null,
                                "unknown", "unknown", "unknown", null, null, "unknown", "UNKNOWN", null, "yes", "no"),
                        new TopologyRow.F5VirtualServer(seal(Namespace.VIRTUAL_SERVER, "synthetic-f5-any"), "OTHER", 0,
                                null, null, null, "ANY", null, "yes", "no", "no", "disabled", null, "no", "none", null,
                                "no", "no", "yes", "yes", "yes", "yes", "yes"),
                        new TopologyRow.Binding(vs.key(), "SERVICE_GROUP", pool.key())),
                ok(Request.S8, at,
                        new TopologyRow.F5Pool(pool, "yes"),
                        new TopologyRow.Backend("MEMBER", pool.key(), null, "203.0.113.40", 8443, null, null)),
                ok(Request.S9, at, new TopologyRow.Binding(snatPool, "SNAT_TRANSLATION", translation)),
                ok(Request.S10, at, new TopologyRow.SnatTranslation(translation, null, "192.0.2.77")));
    }

    private static List<String> ofRequest(Snapshot snapshot, String table, String requestId, String column) {
        return snapshot.rows(table).stream().filter(r -> requestId.equals(r.get("request_id"))).map(r -> r.get(column))
                .toList();
    }

    private static RunState run(String deviceId, SourceKind kind, Instant at, List<RequestResult> results) {
        String runId = repository.startRun(ACTOR, deviceId, kind, at);
        return repository.finishRun(ACTOR, runId, at.plusSeconds(30), null, results);
    }

    private static List<String> destinations(String deviceId) {
        return repository.read(deviceId).rows("ts_route").stream().map(r -> r.get("destination")).toList();
    }

    @Test
    void aStartedRunIsRunning() throws SQLException {
        String apic = device("cisco_apic");
        repository.startRun(ACTOR, apic, SourceKind.ACI_APIC, AT);
        assertEquals(RunState.RUNNING, repository.latestRun(apic).orElseThrow().state());
        assertTrue(repository.latestFinishedRun(apic).isEmpty(), "a running run has not ended");
        run(apic, SourceKind.ACI_APIC, AT.plusSeconds(60), List.of());
        String ended = repository.latestRun(apic).orElseThrow().runId();
        repository.startRun(ACTOR, apic, SourceKind.ACI_APIC, AT.plusSeconds(120));
        assertEquals(ended, repository.latestFinishedRun(apic).orElseThrow().runId(), "a failed run has ended");
    }

    @Test
    void aSourceNeverReadHasNothing() throws SQLException {
        Snapshot empty = repository.read(device("cisco_apic"));
        assertTrue(empty.classes().isEmpty(), "never read is not the same as empty");
        assertTrue(empty.tables().values().stream().allMatch(List::isEmpty));
    }

    @Test
    void aRunThatReadNothingFails() throws SQLException {
        String apic = device("cisco_apic");
        assertEquals(RunState.FAILED, run(apic, SourceKind.ACI_APIC, AT, List.of()));
    }

    @Test
    void aCompleteReadOfZeroObjectsIsRecorded() throws SQLException {
        String apic = device("cisco_apic");
        assertEquals(RunState.PARTIAL, run(apic, SourceKind.ACI_APIC, AT, List.of(ok(Request.A1, AT))));
    }

    @ParameterizedTest
    @EnumSource(value = Request.class, names = {"A0a", "A0b", "N0a", "N0b"}, mode = EnumSource.Mode.EXCLUDE)
    void theRowsOfEachRequestAreWritten(Request request) throws SQLException {
        String source = device(request.kind().vendor());
        List<RequestResult> all = switch (request.kind()) {
            case ACI_APIC -> apicRead(AT, "198.51.100.128/25");
            case CITRIX_ADC -> netscalerRead(AT);
            case F5_BIGIP -> f5Read(AT);
        };
        RequestResult one = all.stream().filter(r -> r.request() == request).findFirst().orElseThrow();
        assertEquals(RunState.PARTIAL, run(source, request.kind(), AT, List.of(one)));
    }

    @Test
    void bothKindsAreWrittenAndReadBack() throws SQLException {
        String apic = device("cisco_apic");
        String netscaler = device("citrix_adc");

        assertEquals(RunState.COMPLETE, run(apic, SourceKind.ACI_APIC, AT, apicRead(AT, "198.51.100.128/25")));
        assertEquals(RunState.COMPLETE, run(netscaler, SourceKind.CITRIX_ADC, AT, netscalerRead(AT)));

        Snapshot aci = repository.read(apic);
        assertEquals(14, aci.classes().size());
        assertEquals(6, aci.rows("ts_aci_object").size());
        assertEquals(2, aci.rows("ts_aci_subnet").size());
        assertEquals(1, aci.rows("ts_contract").size());
        assertEquals(2, aci.rows("ts_contract_clause").size());
        assertEquals(2, aci.rows("ts_graph_node").size());
        assertEquals(1, aci.rows("ts_address_set").size());
        assertEquals("192.0.2.0/24", aci.rows("ts_aci_subnet").get(0).get("network"));
        assertEquals("CONFIG_DERIVED", aci.rows("ts_route").get(0).get("evidence_grade"));

        Snapshot lb = repository.read(netscaler);
        assertEquals(13, lb.classes().size());
        assertEquals(2, lb.rows("ts_virtual_server").size());
        assertEquals(3, lb.rows("ts_binding").size());
        assertEquals(3, lb.rows("ts_backend").size());
        assertEquals(2, lb.rows("ts_lb_setting").size());
        assertEquals("LB_SNIP", lb.rows("ts_address_set").get(0).get("set_kind"), "the SNIP set of the traffic domain");
        assertEquals(1, lb.rows("ts_address_set").size());
        assertEquals(3, lb.classes().get(Request.N5).rowCount());

        String runId = repository.latestRun(netscaler).orElseThrow().runId();
        assertEquals(Outcome.OK, repository.outcomes(runId).get(Request.N13b));
        try (var db = fixture.migrateConnection()) {
            assertEquals(2, Ui2Rows.countAuditRows(db, "topology_source_read_run", runId), "start and finish");
            assertEquals(0, Ui2Rows.count(db, "select count(*) from audit_log where table_name = "
                    + "'topology_source_read_run' and after_state->>'requested_by' = '" + ACTOR + "'"), "actor redacted");
        }
    }

    @Test
    void theForwardingModesAndRouteDistanceAndStateAreWrittenAndReadBack() throws SQLException {
        String netscaler = device("citrix_adc");
        run(netscaler, SourceKind.CITRIX_ADC, AT, List.of(
                ok(Request.N15, AT, new TopologyRow.LbSetting("no", "yes", "yes", null, "yes", "unknown")),
                ok(Request.N5, AT, new TopologyRow.LbSetting(null, null, null, "no")),
                ok(Request.N7, AT,
                        new TopologyRow.Route(null, 0, "192.0.2.0/25", "IP", "192.0.2.1", null, 10, "DOWN"),
                        new TopologyRow.Route(null, 0, "192.0.2.128/25", "IP", "192.0.2.1", null, null, null))));

        Snapshot read = repository.read(netscaler);
        assertEquals(List.of("yes"), ofRequest(read, "ts_lb_setting", "N15", "layer2_mode"));
        assertEquals(List.of("unknown"), ofRequest(read, "ts_lb_setting", "N15", "mac_based_forwarding"));
        assertEquals(java.util.Arrays.asList((String) null), ofRequest(read, "ts_lb_setting", "N5", "layer2_mode"));
        assertEquals(java.util.Arrays.asList("10", null), ofRequest(read, "ts_route", "N7", "distance"));
        assertEquals(java.util.Arrays.asList("DOWN", null), ofRequest(read, "ts_route", "N7", "route_state"));

        // A value outside the closed words or the range is refused.
        Instant later = AT.plusSeconds(60);
        for (RequestResult refused : List.of(
                ok(Request.N15, later, new TopologyRow.LbSetting("no", "yes", "yes", null, "off", "no")),
                ok(Request.N15, later, new TopologyRow.LbSetting("no", "yes", "yes", null, "no", "off")),
                ok(Request.N7, later, new TopologyRow.Route(null, 0, "192.0.2.0/25", "IP", "192.0.2.1", null, 256, null)),
                ok(Request.N7, later, new TopologyRow.Route(null, 0, "192.0.2.0/25", "IP", "192.0.2.1", null, 1,
                        "payroll")))) {
            String runId = repository.startRun(ACTOR, netscaler, SourceKind.CITRIX_ADC, later);
            assertThrows(RuntimeException.class,
                    () -> repository.finishRun(ACTOR, runId, later, null, List.of(refused)));
        }
        assertEquals(read.tables(), repository.read(netscaler).tables());
    }

    @Test
    void theContractDetailColumnsAreWrittenReadBackAndRefuseFreeText() throws SQLException {
        String apic = device("cisco_apic");
        Sealed tenant = seal(Namespace.TENANT, "synthetic-tenant");
        Sealed epg = seal(Namespace.EPG, "synthetic-epg-dn");
        var contract = seal(Namespace.CONTRACT, "synthetic-contract-dn").key();
        var subject = seal(Namespace.SUBJECT, "synthetic-subject").key();
        var filter = seal(Namespace.FILTER, "synthetic-filter").key();
        var profile = seal(Namespace.APPLICATION_PROFILE, "synthetic-profile-dn").key();
        run(apic, SourceKind.ACI_APIC, AT, List.of(
                ok(Request.A1, AT, new TopologyRow.AciObject("VRF", seal(Namespace.VRF, "synthetic-vrf-dn"), tenant, null,
                        "enforced", null, null, null, "ingress", null, null)),
                ok(Request.A3, AT,
                        new TopologyRow.AciObject("EPG", epg, tenant, null, "unenforced", "no", "no", null, null, profile,
                                "yes"),
                        new TopologyRow.ContractRelation(epg.key(), "PROVIDES", contract, "AtmostOne")),
                ok(Request.A8, AT, new TopologyRow.ContractClause(contract, subject, "FILTER", "IN", filter, null, "yes", null,
                        "level2", "All", "UNKNOWN")),
                ok(Request.A9, AT, new TopologyRow.FilterEntry(filter, "ip", "6", "unspecified", "unspecified", "443", "443",
                        List.of("ack", "syn"), "yes", "unknown", "echo", "UNKNOWN", "CS6"))));

        Snapshot read = repository.read(apic);
        assertEquals("ingress", read.rows("ts_aci_object").get(0).get("enforcement_direction"));
        Map<String, String> group = read.rows("ts_aci_object").get(1);
        assertEquals(profile.hex(), group.get("app_profile_key"));
        assertEquals("yes", group.get("shut_down"));
        assertEquals("AtmostOne", read.rows("ts_contract_relation").get(0).get("match_type"));
        Map<String, String> clause = read.rows("ts_contract_clause").get(0);
        assertEquals("level2", clause.get("priority_override"));
        assertEquals("All", clause.get("consumer_match"));
        assertEquals("UNKNOWN", clause.get("provider_match"));
        assertEquals(null, clause.get("action"), "not present");
        Map<String, String> entry = read.rows("ts_filter_entry").get(0);
        assertEquals("[\"ack\", \"syn\"]", entry.get("tcp_rules"));
        assertEquals("yes", entry.get("stateful"));
        assertEquals("unknown", entry.get("apply_to_fragments"));
        assertEquals("echo", entry.get("icmpv4_type"));
        assertEquals("UNKNOWN", entry.get("icmpv6_type"));
        assertEquals("CS6", entry.get("dscp"));
        assertFalse(read.masked(address -> address).rows("ts_aci_object").get(1).containsKey("app_profile_key"));

        // A word the schema does not list is refused, so no description can be written into these columns.
        Instant later = AT.plusSeconds(60);
        for (TopologyRow free : List.of(
                new TopologyRow.FilterEntry(filter, "ip", "6", null, null, null, null, List.of("payroll"), null, null, null,
                        null, null),
                new TopologyRow.FilterEntry(filter, "ip", "6", null, null, null, null, null, null, null, null, null,
                        "payroll"))) {
            String runId = repository.startRun(ACTOR, apic, SourceKind.ACI_APIC, later);
            assertThrows(RuntimeException.class, () -> repository.finishRun(ACTOR, runId, later, null,
                    List.of(ok(Request.A9, later, free))));
        }
        assertEquals(1, repository.read(apic).rows("ts_filter_entry").size());
    }

    @Test
    void aRunReplacesWhatAnsweredAndAFailedRequestKeepsItsRowsAndAge() throws SQLException {
        String apic = device("cisco_apic");
        run(apic, SourceKind.ACI_APIC, AT, apicRead(AT, "198.51.100.128/25"));
        Instant second = AT.plus(1, ChronoUnit.DAYS);
        run(apic, SourceKind.ACI_APIC, second, apicRead(second, "203.0.113.128/25"));
        assertEquals(List.of("203.0.113.128/25"), destinations(apic), "the earlier route is gone");

        Instant third = AT.plus(2, ChronoUnit.DAYS);
        RunState state = run(apic, SourceKind.ACI_APIC, third, List.of(
                new RequestResult(Request.A7, Outcome.TIMEOUT, null, third, List.of()),
                ok(Request.A1, third)));
        assertEquals(RunState.PARTIAL, state);
        Snapshot after = repository.read(apic);
        assertEquals(List.of("203.0.113.128/25"), destinations(apic));
        assertEquals(second, after.classes().get(Request.A7).readAt(), "the kept rows keep their own age");
        assertEquals(third, after.classes().get(Request.A1).readAt());
        assertEquals(0, after.classes().get(Request.A1).rowCount(), "a complete read of nothing replaces");
        assertTrue(after.rows("ts_aci_object").stream().noneMatch(r -> "A1".equals(r.get("request_id"))));
        assertEquals(Outcome.NOT_SENT,
                repository.outcomes(repository.latestRun(apic).orElseThrow().runId()).get(Request.A2));

        Instant fourth = AT.plus(3, ChronoUnit.DAYS);
        String failed = repository.startRun(ACTOR, apic, SourceKind.ACI_APIC, fourth);
        assertEquals(RunState.FAILED, repository.finishRun(ACTOR, failed, fourth, "AUTH_FAILED", List.of()));
        assertEquals("AUTH_FAILED", repository.latestRun(apic).orElseThrow().failureCode());
        assertEquals(List.of("203.0.113.128/25"), destinations(apic));
        // The counts beside a device: one entry per class ever read completely, each with its own age.
        var counts = repository.classCounts(apic);
        assertEquals(repository.read(apic).classes().keySet(), counts.stream()
                .map(ClassCount::request).collect(java.util.stream.Collectors.toSet()));
        assertEquals(second, counts.stream().filter(c -> c.request() == Request.A7).findFirst().orElseThrow().readAt());
    }

    @Test
    void noObjectsReturnedKeepsTheRowsAndALateOlderRunDoesNotOverwrite() throws SQLException {
        String netscaler = device("citrix_adc");
        run(netscaler, SourceKind.CITRIX_ADC, AT, netscalerRead(AT));

        String older = repository.startRun(ACTOR, netscaler, SourceKind.CITRIX_ADC, AT.plusSeconds(60));
        Instant newer = AT.plusSeconds(120);
        run(netscaler, SourceKind.CITRIX_ADC, newer, List.of(
                ok(Request.N7, newer, new TopologyRow.Route(null, 0, "192.0.2.64/26", "DISCARD", null, null)),
                new RequestResult(Request.N9, Outcome.NO_OBJECTS_RETURNED, 0, newer, List.of())));
        assertEquals(2, repository.read(netscaler).rows("ts_virtual_server").size(), "not confirmed empty: kept");

        repository.finishRun(ACTOR, older, newer.plusSeconds(60), null,
                List.of(ok(Request.N7, AT.plusSeconds(60), new TopologyRow.Route(null, 0, "192.0.2.128/26", "IP",
                        "192.0.2.1", null))));
        assertEquals(List.of("192.0.2.64/26"), destinations(netscaler));
        assertThrows(IllegalStateException.class,
                () -> repository.finishRun(ACTOR, older, newer.plusSeconds(90), null, List.of()), "a run ends once");
    }

    @Test
    void twoSourcesStayApartAndOnlyARegisteredSourceStartsARun() throws SQLException {
        String first = device("cisco_apic");
        String second = device("cisco_apic");
        run(first, SourceKind.ACI_APIC, AT, apicRead(AT, "198.51.100.128/25"));
        run(second, SourceKind.ACI_APIC, AT, apicRead(AT, "198.51.100.128/25"));
        run(first, SourceKind.ACI_APIC, AT.plusSeconds(60), apicRead(AT.plusSeconds(60), "203.0.113.128/25"));

        assertEquals(List.of("203.0.113.128/25"), destinations(first));
        assertEquals(List.of("198.51.100.128/25"), destinations(second));

        String firewall = device("checkpoint");
        assertThrows(IllegalArgumentException.class,
                () -> repository.startRun(ACTOR, firewall, SourceKind.ACI_APIC, AT));
        assertThrows(IllegalArgumentException.class,
                () -> repository.startRun(ACTOR, first, SourceKind.CITRIX_ADC, AT));
    }

    @Test
    void everyF5KindIsWrittenAndReadBack() throws SQLException {
        String f5 = device("f5_bigip");
        assertEquals(RunState.COMPLETE, run(f5, SourceKind.F5_BIGIP, AT, f5Read(AT)));
        Snapshot read = repository.read(f5);

        assertEquals(10, read.classes().size());
        assertEquals(List.of("21.1"), ofRequest(read, "ts_lb_setting", "S1", "software_version"));
        assertEquals(1, repository.classCounts(f5).stream().filter(c -> c.request() == Request.S2).findFirst()
                .orElseThrow().objects(), "the partition count, no partition row");
        var domain = read.rows("ts_route_domain").get(0);
        assertEquals("0", domain.get("td"));
        assertEquals(null, domain.get("parent_td"));
        assertTrue(domain.get("vlan_keys").contains(seal(Namespace.VLAN, "synthetic-f5-vlan").key().hex()));

        assertEquals(java.util.Arrays.asList("192.0.2.5/24", "192.0.2.6/24", null),
                ofRequest(read, "ts_address", "S4", "address"));
        assertEquals(List.of("no", "yes", "unknown"), ofRequest(read, "ts_address", "S4", "floating"));
        assertEquals(java.util.Arrays.asList("0", "0", null), ofRequest(read, "ts_address", "S4", "td"), "NULL context");

        // Both grades of the same destination, side by side.
        assertEquals(List.of("CONFIG_DERIVED"), ofRequest(read, "ts_route", "S5", "evidence_grade"));
        assertEquals(List.of("DEVICE_TABLE", "DEVICE_TABLE"), ofRequest(read, "ts_route", "S6", "evidence_grade"));
        assertEquals(List.of("192.0.2.1"), ofRequest(read, "ts_route", "S5", "next_hop"));
        assertEquals(java.util.Arrays.asList("192.0.2.254", null), ofRequest(read, "ts_route", "S6", "next_hop"));
        assertEquals(java.util.Arrays.asList("198.51.100.0/25", null), ofRequest(read, "ts_route", "S6", "destination"));

        var server = read.rows("ts_virtual_server").get(0);
        assertEquals("TCP", server.get("service_type"));
        assertEquals("203.0.113.0/24", server.get("source_network"));
        assertEquals("snat", server.get("source_translation"));
        assertEquals("yes", server.get("pool_present"));
        assertEquals("unknown", server.get("policies_present"));
        var forwarding = read.rows("ts_virtual_server").get(1);
        assertEquals("FORWARDING", forwarding.get("kind"));
        for (String unread : List.of("td", "address", "port", "source_network", "vlan_mode", "vlan_keys", "snat_pool_key")) {
            assertEquals(null, forwarding.get(unread), unread);
        }
        // A row in the old shape keeps the new words unknown: nothing is guessed for it.
        for (String added : List.of("address_any", "port_any", "mask_any", "source_any", "unmodelled_setting")) {
            assertEquals(null, server.get(added), added);
        }
        var anyServer = read.rows("ts_virtual_server").get(2);
        for (String added : List.of("address_any", "port_any", "mask_any", "source_any", "unmodelled_setting")) {
            assertEquals("yes", anyServer.get(added), added);
        }
        assertEquals("ANY", anyServer.get("service_type"));
        assertEquals(null, anyServer.get("port"));
        assertEquals(List.of(server.get("server_key")), ofRequest(read, "ts_binding", "S7", "server_key"));
        assertEquals(List.of(server.get("snat_pool_key")), ofRequest(read, "ts_binding", "S9", "server_key"));
        assertEquals(List.of("yes"), ofRequest(read, "ts_backend_group", "S8", "allow_snat"));
        assertEquals(List.of("203.0.113.40"), ofRequest(read, "ts_backend", "S8", "address"));
        assertEquals(List.of("192.0.2.77"), ofRequest(read, "ts_address_set", "S10", "address"));

        var masker = new SubnetPreservingIpMasker(KEY);
        Snapshot masked = read.masked(masker::mask);
        String text = masked.tables().toString();
        assertFalse(masked.tables().values().stream().flatMap(List::stream).flatMap(row -> row.keySet().stream())
                .anyMatch(column -> column.endsWith("_key") || column.endsWith("_keys")));
        for (String address : List.of("192.0.2.", "198.51.100.", "203.0.113.")) {
            assertFalse(text.contains(address), "no source address in the masked view");
        }
        assertTrue(masked.rows("ts_virtual_server").stream().allMatch(row -> row.get("label").startsWith("VS-")));
        assertTrue(masked.rows("ts_backend_group").get(0).get("label").startsWith("POOL-"));
        try (var db = fixture.migrateConnection()) {
            for (String table : read.tables().keySet()) {
                assertEquals(0, Ui2Rows.count(db, "select count(*) from " + table + " t where to_jsonb(t)::text like "
                        + "'%synthetic-%'"), table + " holds no raw name");
            }
        }
    }

    @Test
    void theCountsOfAnAnswerAreKeptAsNumbersWithItsRequest() throws SQLException {
        String f5 = device("f5_bigip");
        run(f5, SourceKind.F5_BIGIP, AT, List.of(new RequestResult(Request.S7, Outcome.OK, 2, AT, List.of(),
                Map.of("kind_forwarding", 2, "absent_ip_protocol", 1))));
        String runId = repository.latestRun(f5).orElseThrow().runId();
        try (var db = fixture.migrateConnection()) {
            assertEquals(1, Ui2Rows.count(db, "select count(*) from topology_source_read_request where run_id = '" + runId
                    + "' and request_id = 'S7' and (setting_counts ->> 'kind_forwarding')::int = 2 "
                    + "and (setting_counts ->> 'absent_ip_protocol')::int = 1"));
            assertEquals(0, Ui2Rows.count(db, "select count(*) from topology_source_read_request where run_id = '" + runId
                    + "' and request_id <> 'S7' and setting_counts is not null"));
        }
    }

    @Test
    void anF5ClassThatWasNotCompletelyReadKeepsItsRowsAndAge() throws SQLException {
        String f5 = device("f5_bigip");
        run(f5, SourceKind.F5_BIGIP, AT, f5Read(AT));
        Instant second = AT.plus(1, ChronoUnit.DAYS);
        Snapshot before = repository.read(f5);

        RunState state = run(f5, SourceKind.F5_BIGIP, second, List.of(
                ok(Request.S5, second, new TopologyRow.Route(null, 0, "198.51.100.128/25", "IP", "192.0.2.1", null)),
                new RequestResult(Request.S6, Outcome.TIMEOUT, null, second, List.of()),
                new RequestResult(Request.S7, Outcome.TRUNCATED, null, second, List.of()),
                new RequestResult(Request.S8, Outcome.PARSER_NOT_VALIDATED, 3, second, List.of()),
                new RequestResult(Request.S9, Outcome.NO_OBJECTS_RETURNED, 0, second, List.of())));

        assertEquals(RunState.PARTIAL, state);
        Snapshot after = repository.read(f5);
        assertEquals(List.of("198.51.100.128/25"), ofRequest(after, "ts_route", "S5", "destination"));
        assertEquals(second, after.classes().get(Request.S5).readAt());
        for (Request kept : List.of(Request.S4, Request.S6, Request.S7, Request.S8, Request.S9)) {
            assertEquals(AT, after.classes().get(kept).readAt(), kept + " keeps its age");
        }
        for (String table : List.of("ts_virtual_server", "ts_backend_group", "ts_backend", "ts_binding")) {
            assertEquals(before.rows(table), after.rows(table), table);
        }
        assertEquals(ofRequest(before, "ts_route", "S6", "next_hop"), ofRequest(after, "ts_route", "S6", "next_hop"));
        String runId = repository.latestRun(f5).orElseThrow().runId();
        assertEquals(Outcome.PARSER_NOT_VALIDATED, repository.outcomes(runId).get(Request.S8));
        Map<Request, Integer> counts = repository.requestCounts(runId);
        assertEquals(3, counts.get(Request.S8), "the count the F5 page shows for a row that stored nothing");
        assertEquals(0, counts.get(Request.S9));
        assertFalse(counts.containsKey(Request.S6), "a timed out row has no count, which is not zero");
        try (var db = fixture.migrateConnection()) {
            assertEquals(1, Ui2Rows.count(db, "select count(*) from topology_source_read_request where run_id = '" + runId
                    + "' and request_id = 'S8' and object_count = 3"), "only the count of an unvalidated parser is kept");
        }
    }

    @Test
    void anF5RowOutsideItsWordsIsRefused() throws SQLException {
        String f5 = device("f5_bigip");
        List<RequestResult> refused = List.of(
                ok(Request.S1, AT, new TopologyRow.SoftwareVersion("21.1.0")),
                ok(Request.S5, AT, new TopologyRow.DeviceTableRoute(0, "192.0.2.0/24", "IP", "192.0.2.1")),
                ok(Request.S6, AT, new TopologyRow.Route(null, 0, "192.0.2.0/24", "IP", "192.0.2.1", null)),
                new RequestResult(Request.S7, Outcome.PARSER_NOT_VALIDATED, 1, AT, List.of()));
        for (RequestResult result : refused) {
            String runId = repository.startRun(ACTOR, f5, SourceKind.F5_BIGIP, AT);
            assertThrows(RuntimeException.class,
                    () -> repository.finishRun(ACTOR, runId, AT.plusSeconds(30), null, List.of(result)),
                    result.request().name());
        }
        assertTrue(repository.read(f5).classes().isEmpty());
        assertThrows(IllegalArgumentException.class,
                () -> new TopologyRow.SelfAddress("192.0.2.5", 0, "no", null, null));
        assertThrows(IllegalArgumentException.class,
                () -> repository.startRun(ACTOR, device("citrix_adc"), SourceKind.F5_BIGIP, AT));
    }

    @Test
    void theMaskedReadHasNoKeyAndNoSourceAddress() throws SQLException {
        String apic = device("cisco_apic");
        String netscaler = device("citrix_adc");
        run(apic, SourceKind.ACI_APIC, AT, apicRead(AT, "198.51.100.128/25"));
        run(netscaler, SourceKind.CITRIX_ADC, AT, netscalerRead(AT));
        var masker = new SubnetPreservingIpMasker(KEY);

        for (String id : List.of(apic, netscaler)) {
            Snapshot masked = repository.read(id).masked(masker::mask);
            String text = masked.tables().toString();
            assertFalse(masked.tables().values().stream().flatMap(List::stream)
                    .flatMap(row -> row.keySet().stream()).anyMatch(column -> column.endsWith("_key")));
            for (String address : List.of("192.0.2.", "198.51.100.", "203.0.113.")) {
                assertFalse(text.contains(address), "no source address in the masked view");
            }
        }
        assertTrue(repository.read(netscaler).masked(masker::mask).rows("ts_virtual_server").stream()
                .allMatch(row -> row.get("label").startsWith("VS-")));
    }

    @Test
    void noColumnCanHoldARawNameAndARefusedWriteChangesNothing() throws SQLException {
        String netscaler = device("citrix_adc");
        run(netscaler, SourceKind.CITRIX_ADC, AT, netscalerRead(AT));
        Sealed real = seal(Namespace.VIRTUAL_SERVER, "synthetic-vs");
        var named = new TopologyRow.VirtualServer(new Sealed(real.key(), "payroll-vip"), "LB", 0, null, null, null, null,
                null, null, null, "yes", "no", "no", "no", "no");
        String runId = repository.startRun(ACTOR, netscaler, SourceKind.CITRIX_ADC, AT.plusSeconds(60));

        assertThrows(RuntimeException.class, () -> repository.finishRun(ACTOR, runId, AT.plusSeconds(90), null,
                List.of(ok(Request.N7, AT.plusSeconds(60)), ok(Request.N9, AT.plusSeconds(60), named))));
        assertEquals(List.of("0.0.0.0/0"), destinations(netscaler), "one transaction: the other class is unchanged too");
        assertEquals(RunState.RUNNING, repository.latestRun(netscaler).orElseThrow().state());

        try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
            List<String> open = new ArrayList<>();
            try (ResultSet rs = statement.executeQuery("select c.relname || '.' || a.attname from pg_attribute a "
                    + "join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace "
                    + "where n.nspname = 'public' and c.relkind = 'r' and a.attnum > 0 and not a.attisdropped "
                    + "and (c.relname like 'ts\\_%' or c.relname like 'topology\\_source\\_%') "
                    + "and a.atttypid in ('text'::regtype, 'text[]'::regtype, 'jsonb'::regtype, 'json'::regtype, "
                    + "'bytea'::regtype, 'varchar'::regtype) "
                    + "and not exists (select 1 from pg_constraint k where k.conrelid = c.oid and k.contype in ('c', 'f') "
                    + "and a.attnum = any (k.conkey))")) {
                while (rs.next()) {
                    open.add(rs.getString(1));
                }
            }
            assertEquals(List.of(), open, "every text column is a closed word, a shape or a reference");
            for (String table : repository.read(netscaler).tables().keySet()) {
                assertEquals(0, Ui2Rows.count(db, "select count(*) from " + table + " t where to_jsonb(t)::text like "
                        + "'%synthetic-%'"), table + " holds no raw name");
            }
        }
    }
}
