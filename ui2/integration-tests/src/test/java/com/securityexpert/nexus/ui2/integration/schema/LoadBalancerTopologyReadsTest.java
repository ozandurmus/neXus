package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.topology.JooqLoadBalancerTopologyReads;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.ForwardingSetting;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.OwnAddress;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.RouteRow;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.ServiceRow;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.VirtualAddress;
import com.securityexpert.nexus.ui2.persistence.topology.LoadBalancerTopologyReads.VirtualServerRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.SourceKind;

/**
 * The load balancer rows the map needs, on PostgreSQL: class records with their object counts, self and subnet addresses
 * without virtual addresses, routes (configured ones only without a device table), cluster word and route domains.
 * Synthetic values only.
 */
class LoadBalancerTopologyReadsTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Instant AT = Instant.parse("2026-12-24T06:00:00Z");
    private static final TopologyNameSealer SEALER = new TopologyNameSealer("k".repeat(32).getBytes(StandardCharsets.UTF_8));

    private static Ui2PostgresFixture fixture;
    private static JooqTopologySourceRepository repository;
    private static LoadBalancerTopologyReads reads;
    private static String credential;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("load_balancer_topology_reads");
        var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new JooqTopologySourceRepository(transactions);
        reads = new JooqLoadBalancerTopologyReads(transactions);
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

    private static RequestResult ok(Request request, int objects, TopologyRow... rows) {
        return new RequestResult(request, Outcome.OK, objects, AT, List.of(rows));
    }

    private static void run(String deviceId, SourceKind kind, RequestResult... results) {
        String runId = repository.startRun(ACTOR, deviceId, kind, AT);
        repository.finishRun(ACTOR, runId, AT.plusSeconds(30), null, List.of(results));
    }

    @Test
    void onlyTheRowsTheMapNeedsAreRead() throws SQLException {
        String f5 = device("f5_bigip");
        var vlan = SEALER.seal(Namespace.VLAN, "synthetic-vlan").key();
        var group = SEALER.seal(Namespace.TRAFFIC_GROUP, "synthetic-group").key();
        run(f5, SourceKind.F5_BIGIP,
                ok(Request.S2, 1),
                ok(Request.S3, 1, new TopologyRow.RouteDomain(0, null, "yes", List.of(vlan))),
                ok(Request.S4, 2, new TopologyRow.SelfAddress("192.0.2.5/29", 0, "yes", vlan, group),
                        new TopologyRow.SelfAddress(null, null, "unknown", null, null)),
                ok(Request.S5, 1, new TopologyRow.Route(null, 0, "203.0.113.0/24", "IP", "192.0.2.2", null)),
                ok(Request.S6, 1, new TopologyRow.DeviceTableRoute(0, "198.51.100.0/25", "IP", "192.0.2.1")));

        String netscaler = device("citrix_adc");
        var pool = SEALER.seal(Namespace.SERVICE_GROUP, "synthetic-pool").key();
        var real = SEALER.seal(Namespace.REAL_SERVER, "synthetic-real-server").key();
        run(netscaler, SourceKind.CITRIX_ADC,
                ok(Request.N5, 2, new TopologyRow.Address("LB_SNIP", null, "192.0.2.12/29", 0, null),
                        new TopologyRow.Address("LB_VIP", null, "192.0.2.13/29", 0, null),
                        new TopologyRow.LbSetting(null, null, null, "no")),
                ok(Request.N7, 1, new TopologyRow.Route(null, 0, "0.0.0.0/0", "IP", "192.0.2.9", null)),
                ok(Request.N9, 1, new TopologyRow.VirtualServer(SEALER.seal(Namespace.VIRTUAL_SERVER, "synthetic-server"),
                        "LB", 0, "203.0.113.20", null, null, 1, 443, "SSL", null, "yes", "no", "no", "no", "no")),
                ok(Request.N12b, 2, new TopologyRow.Backend("MEMBER", pool, real, null, 8443, null, null),
                        new TopologyRow.Backend("MEMBER", pool, null, "203.0.113.31", 80, null, null)),
                ok(Request.N12a, 1, new TopologyRow.BackendGroup("SERVICE_GROUP",
                        SEALER.seal(Namespace.SERVICE_GROUP, "synthetic-pool"), 0, "HTTP", null)),
                ok(Request.N12d, 1, new TopologyRow.Backend("SERVER", null, real, "203.0.113.30", null, 0, "no")),
                ok(Request.N15, 1, new TopologyRow.LbSetting("yes", "yes", "no", null)));
        String unread = device("f5_bigip");

        Map<String, LoadBalancerTopologyReads.Unit> units = reads.read(List.of(f5, netscaler, unread));
        assertEquals(Set.of(f5, netscaler), units.keySet());

        LoadBalancerTopologyReads.Unit big = units.get(f5);
        assertEquals(1, big.classes().get(Request.S2).objectCount());
        assertEquals(List.of(new OwnAddress("192.0.2.5", 29, 0, "yes", vlan.hex()),
                new OwnAddress(null, null, null, "unknown")),
                big.addresses());
        assertEquals(List.of(new RouteRow(Request.S6, "198.51.100.0/25", "IP", "192.0.2.1", 0)), big.routes(),
                "with a device table the configured routes are not read");
        assertEquals(List.of(0), big.routeDomains());

        LoadBalancerTopologyReads.Unit ns = units.get(netscaler);
        assertEquals(List.of(new OwnAddress("192.0.2.12", 29, 0, null)), ns.addresses(), "no virtual address");
        assertEquals(List.of(new RouteRow(Request.N7, "0.0.0.0/0", "IP", "192.0.2.9", 0)), ns.routes());
        assertEquals(List.of("no"), ns.clusterAddress());
        assertEquals(List.of(new VirtualAddress("192.0.2.13", 0)), ns.virtualAddresses());
        assertEquals(List.of(new ForwardingSetting("yes", "no")), ns.settings());
        VirtualServerRow vserver = ns.virtualServers().get(0);
        assertEquals("203.0.113.20", vserver.address());
        assertEquals(443, vserver.port());
        assertEquals("SSL", vserver.serviceType());
        assertEquals(Set.of(new ServiceRow(0, "203.0.113.30", 8443, "HTTP"), new ServiceRow(0, "203.0.113.31", 80, "HTTP")),
                Set.copyOf(ns.services()), "a member without an address takes its server object's");

        assertEquals(big.classes(), reads.classes(List.of(f5)).get(f5));
        assertEquals(Map.of(), reads.classes(List.of(unread)));
        assertEquals(Map.of(), reads.read(List.of()));
    }
}
