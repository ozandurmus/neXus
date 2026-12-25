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
 * Topology source storage (V439) on PostgreSQL: write, replace, a partial run that keeps the earlier rows with their age, two
 * sources apart, the masked read and no column that could hold a raw name. Synthetic values only.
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
        boolean aci = request.kind() == SourceKind.ACI_APIC;
        String source = device(request.kind().vendor());
        List<RequestResult> all = aci ? apicRead(AT, "198.51.100.128/25") : netscalerRead(AT);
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
