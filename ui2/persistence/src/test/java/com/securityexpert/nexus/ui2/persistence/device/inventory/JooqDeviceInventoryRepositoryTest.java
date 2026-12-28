package com.securityexpert.nexus.ui2.persistence.device.inventory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockDataProvider;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * AC-1: {@link JooqDeviceInventoryRepository} round-trips a run in one
 * transaction, proved without a live PostgreSQL instance (the same jOOQ
 * {@code MockDataProvider} pattern {@code AuditedTransactionBoundaryTest}
 * already establishes).
 */
class JooqDeviceInventoryRepositoryTest {

    private static InventoryRun sampleRun() {
        InventoryAddress memberAddress = new InventoryAddress("addr-1", "192.0.2.10/24", InventoryAddress.FAMILY_IPV4,
                InventoryAddress.ROLE_MEMBER);
        InventoryAddress vip = new InventoryAddress("addr-2", "192.0.2.1/24", InventoryAddress.FAMILY_IPV4,
                InventoryAddress.ROLE_CLUSTER_VIRTUAL);
        InventoryInterface eth0 = new InventoryInterface("iface-1", "eth0", Optional.empty(),
                InventoryInterface.KIND_PHYSICAL, InventoryInterface.STATE_UP, List.of(memberAddress, vip),
                Optional.of(100));
        InventoryRoute route = new InventoryRoute("route-1", "0.0.0.0/0", Optional.of("192.0.2.254"),
                Optional.of("eth0"), InventoryRoute.PROTOCOL_DEFAULT, Optional.empty());
        InventoryContext physical = new InventoryContext(InventoryContext.PHYSICAL, List.of(eth0), List.of(route));
        InventoryHaFact haFact = new InventoryHaFact("ha-1", InventoryContext.PHYSICAL, "ACTIVE",
                Optional.of("High Availability"), InventoryHaFact.SOURCE_CP_CPHAPROB_STAT);
        GridMember member = new GridMember("member-1", "gm.example", Optional.of("192.0.2.41"), Optional.of("VNIOS"),
                Optional.of("IB-V1516"), Optional.of("VMware"), true, true, false, Optional.of("NOT_CONFIGURED"), Optional.of("WORKING"),
                Optional.of("Online"), Optional.of(16), Optional.of(48), Optional.of(8), Optional.of(9),
                List.of(new GridMember.ServiceStatus("DNS", "WORKING"), new GridMember.ServiceStatus("DHCP", "INACTIVE")));
        return new InventoryRun("run-1", "device-1", "job-1", Instant.parse("2026-09-14T00:00:00Z"), 1,
                List.of(physical), List.of(haFact), Optional.empty(), List.of(member),
                new InfobloxGridSummary(2, false, 3, true, 4, false, 5, false,
                        "[{\"network\":\"192.0.2.0/24\",\"percent\":87.5}]",
                        "[{\"member\":\"gm.example\",\"type\":\"DNS\"}]"));
    }

    @Test
    void servicesPackAsServiceEqualsStatusPairs() {
        assertEquals(List.of(new GridMember.ServiceStatus("DNS", "WORKING"), new GridMember.ServiceStatus("DHCP", "INACTIVE")),
                JooqDeviceInventoryRepository.parseServices("DNS=WORKING,DHCP=INACTIVE,broken"));
        assertEquals(List.of(), JooqDeviceInventoryRepository.parseServices(""));
    }

    /** V477: the recorder asks for the device's earlier run; these mocks have none. */
    private static MockResult[] noRows() {
        return new MockResult[] { new MockResult(0, DSL.using(SQLDialect.POSTGRES).newResult(
                DSL.field("run_id", String.class), DSL.field("not_collected", String.class))) };
    }

    @Test
    void recordRunInsertsTheRunAndEveryChildRowInOneAuditedTransaction() {
        List<String> executedSql = new ArrayList<>();
        MockDataProvider provider = ctx -> {
            executedSql.add(ctx.sql());
            return ctx.sql().startsWith("select run_id, not_collected from device_inventory_run") ? noRows()
                    : new MockResult[] { new MockResult(1, null) };
        };
        DSLContext dsl = DSL.using(new MockConnection(provider), SQLDialect.POSTGRES);
        TransactionBoundary transactionBoundary = new JooqTransactionBoundary(dsl);
        JooqDeviceInventoryRepository repository = new JooqDeviceInventoryRepository(transactionBoundary);

        repository.recordRun(sampleRun(), "system:worker", "inventory_collect_completed");

        assertTrue(executedSql.stream().anyMatch(sql -> sql.contains("insert into device_inventory_run")));
        assertEquals(1, executedSql.stream().filter(sql -> sql.contains("insert into device_interface(")).count());
        assertTrue(executedSql.stream().anyMatch(sql -> sql.contains("insert into device_interface(") && sql.contains("vlan_id")),
                "AC-4: the VLAN id column is written");
        assertTrue(executedSql.stream().anyMatch(sql -> sql.contains("insert into device_interface(")
                && sql.contains("routing_context") && sql.contains("evidence_grade")), "V184: interface columns are written");
        assertTrue(executedSql.stream().anyMatch(sql -> sql.contains("insert into device_route(") && sql.contains("is_active")
                && sql.contains("is_ecmp") && sql.contains("metric") && sql.contains("next_hop_kind")),
                "V184: route columns are written");
        assertEquals(2, executedSql.stream().filter(sql -> sql.contains("insert into device_interface_address")).count());
        assertEquals(1, executedSql.stream().filter(sql -> sql.contains("insert into device_route")).count());
        assertEquals(1, executedSql.stream().filter(sql -> sql.contains("insert into grid_member(")).count(),
                "V72: one grid_member row per member in the same audited transaction");
        assertEquals(1, executedSql.stream().filter(sql -> sql.contains("insert into infoblox_grid_summary(")).count());
        assertEquals(1, executedSql.stream().filter(sql -> sql.contains("insert into device_inventory_ha")).count(),
                "AC-4: the HA fact is written");
        assertTrue(executedSql.get(0).contains("SET LOCAL app.actor_fingerprint"),
                "the audit context is set before any child row is written");
        int marker = executedSql.indexOf("set local app.inventory_change_recorded = 'on'");
        int firstChild = java.util.stream.IntStream.range(0, executedSql.size())
                .filter(i -> executedSql.get(i).contains("insert into device_interface(")).findFirst().orElseThrow();
        assertTrue(marker >= 0 && marker < firstChild, "V477: the mark precedes the rows whose audit copy it replaces");
        assertTrue(executedSql.stream().anyMatch(sql -> sql.contains("insert into device_inventory_change(")),
                "V477: what the read changed is recorded in the same transaction");
    }

    @Test
    void contextPickerBatchesDevicesAndPreservesOpaqueContextIds() {
        var result = DSL.using(SQLDialect.POSTGRES).fetchFromStringData(
                new String[]{"device_id","context"},new String[]{"device-1","001"},
                new String[]{"device-2","physical"});
        var queries = new ArrayList<String>();
        var repository = new JooqDeviceInventoryRepository(new JooqTransactionBoundary(
                DSL.using(new MockConnection(query -> {
                    queries.add(query.sql());
                    return new MockResult[]{new MockResult(2,result)};
                }),SQLDialect.POSTGRES)));
        assertEquals(java.util.Map.of("device-1",List.of("001"),"device-2",List.of("physical")),
                repository.findLatestContextIdsByDevice());
        assertEquals(1,queries.size());
        assertTrue(queries.get(0).contains("distinct on (device_id)"));
        assertTrue(queries.get(0).contains("collected_at desc"));
        // contexts read per latest run through the run_id index (cross join lateral), not a hash of every row
        assertTrue(queries.get(0).contains("cross join lateral"));
        assertTrue(queries.get(0).contains("from device_interface i where i.run_id=l.run_id"));
        assertTrue(queries.get(0).contains("from device_route r where r.run_id=l.run_id"));
    }

    @Test
    void contextPickerReadsOnlyStoredIdentifiersWithoutExpandingInventory() {
        var create = DSL.using(SQLDialect.POSTGRES);
        var result = create.fetchFromStringData(new String[] { "context" }, new String[] { "001" });
        var queries = new ArrayList<String>();
        MockDataProvider provider = ctx -> {
            queries.add(ctx.sql());
            return new MockResult[] { new MockResult(1, result) };
        };
        var repository = new JooqDeviceInventoryRepository(new JooqTransactionBoundary(
                DSL.using(new MockConnection(provider), SQLDialect.POSTGRES)));
        assertEquals(List.of("001"), repository.findLatestContextIds("device-1"));
        assertEquals(1, queries.size());
        assertTrue(queries.get(0).contains("select context from device_interface"));
        assertTrue(queries.get(0).contains("union select context from device_route"));
    }

    @Test
    void findLatestRunReassemblesContextsInterfacesAddressesAndRoutes() {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);

        Result<Record> runResult = create.fetchFromStringData(
                new String[] { "run_id", "device_id", "job_id", "collected_at", "context_count", "virtual_systems" },
                new String[] { "run-1", "device-1", "job-1", "2026-09-14 00:00:00", "1", "vs-test (VSID 1)" });

        Result<Record> addressResult = create.fetchFromStringData(
                new String[] { "address_id", "interface_id", "address", "family", "role" },
                new String[] { "addr-1", "iface-1", "192.0.2.10/24", "ipv4", "member" },
                new String[] { "addr-2", "iface-1", "192.0.2.1/24", "ipv4", "cluster_virtual" });

        Result<Record> interfaceResult = create.fetchFromStringData(
                new String[] { "interface_id", "context", "name", "parent", "kind", "state", "vlan_id", "mac_address", "zone",
                        "routing_context", "evidence_grade" },
                new String[] { "iface-1", "physical", "eth0", null, "physical", "up", "100", "00:1c:7f:0a:0b:0c", null,
                        "VR-SYNTH-01", "RUNTIME" });

        Result<Record> routeResult = create.fetchFromStringData(
                new String[] { "route_id", "context", "destination", "next_hop", "interface", "protocol",
                        "route_table", "is_active", "is_ecmp", "metric", "next_hop_kind" },
                new String[] { "route-1", "physical", "0.0.0.0/0", "192.0.2.254", "eth0", "default", null,
                        "true", "false", "10", "IP" },
                new String[] { "route-2", "physical", "198.51.100.0/24", null, null, "static", null,
                        null, null, null, "DISCARD" });

        Result<Record> haResult = create.fetchFromStringData(
                new String[] { "ha_id", "context", "role", "cluster_mode", "source" },
                new String[] { "ha-1", "physical", "ACTIVE", "High Availability", "cp_cphaprob_stat" });

        // V72: the grid_member read comes last and answers empty for a firewall run.
        Result<Record> gridMemberResult = create.fetchFromStringData(
                new String[] { "member_id", "host_name", "vip_address", "platform", "hardware_type", "hypervisor", "grid_master",
                        "master_candidate", "ha_enabled", "ha_status", "node_status", "replication", "disk_percent", "memory_percent",
                        "cpu_percent", "db_percent", "services" });
        Result<Record> summaryResult = create.fetchFromStringData(
                new String[] { "dns_views", "dns_views_at_least", "auth_zones", "auth_zones_at_least", "dhcp_networks",
                        "dhcp_networks_at_least", "dhcp_ranges", "dhcp_ranges_at_least", "top_networks", "licenses" },
                new String[] { "2", "false", "3", "true", "4", "false", "5", "false",
                        "[{\"network\":\"192.0.2.0/24\",\"percent\":87.5}]",
                        "[{\"member\":\"gm.example\",\"type\":\"DNS\"}]" });
        List<Result<Record>> queue =
                new ArrayList<>(List.of(runResult, addressResult, interfaceResult, routeResult, haResult, gridMemberResult, summaryResult));
        MockDataProvider provider = ctx -> {
            Result<Record> next = queue.remove(0);
            return new MockResult[] { new MockResult(next.size(), next) };
        };
        DSLContext dsl = DSL.using(new MockConnection(provider), SQLDialect.POSTGRES);
        TransactionBoundary transactionBoundary = new JooqTransactionBoundary(dsl);
        JooqDeviceInventoryRepository repository = new JooqDeviceInventoryRepository(transactionBoundary);

        Optional<InventoryRun> found = repository.findLatestRun("device-1");

        assertTrue(found.isPresent());
        InventoryRun run = found.get();
        assertEquals("run-1", run.runId());
        assertEquals(Optional.of("vs-test (VSID 1)"), run.virtualSystems());
        assertEquals(1, run.contexts().size());
        InventoryContext context = run.contexts().get(0);
        assertEquals("physical", context.context());
        assertEquals(1, context.interfaces().size());
        assertEquals(2, context.interfaces().get(0).addresses().size());
        assertEquals(Optional.of(100), context.interfaces().get(0).vlanId(), "AC-4: the VLAN id round-trips");
        assertEquals(Optional.of("00:1c:7f:0a:0b:0c"), context.interfaces().get(0).macAddress(), "V148: the MAC round-trips");
        assertEquals(Optional.empty(), context.interfaces().get(0).zone(), "V148: no zone recorded stays empty");
        assertEquals(Optional.of("VR-SYNTH-01"), context.interfaces().get(0).routingContext(), "V184: routing context round-trips");
        assertEquals(Optional.of(InventoryInterface.GRADE_RUNTIME), context.interfaces().get(0).evidenceGrade());
        assertEquals(2, context.routes().size());
        InventoryRoute active = context.routes().get(0);
        assertEquals(Optional.of(true), active.active(), "V184: is_active round-trips");
        assertEquals(Optional.of(false), active.ecmp());
        assertEquals(Optional.of(10L), active.metric());
        assertEquals(Optional.of(InventoryRoute.NEXT_HOP_IP), active.nextHopKind());
        InventoryRoute discard = context.routes().get(1);
        assertEquals(Optional.empty(), discard.active(), "V184: NULL stays UNKNOWN, never false");
        assertEquals(Optional.empty(), discard.ecmp());
        assertEquals(Optional.empty(), discard.metric());
        assertEquals(Optional.of(InventoryRoute.NEXT_HOP_DISCARD), discard.nextHopKind());
        assertTrue(run.gridMembers().isEmpty(), "a firewall run carries no grid members");
        assertEquals(2, run.gridSummary().dnsViews());
        assertTrue(run.gridSummary().authZonesAtLeast());
        assertTrue(run.gridSummary().topNetworksJson().contains("192.0.2.0/24"));
        assertEquals("default", context.routes().get(0).protocol());
        assertEquals("static", context.routes().get(1).protocol());
        assertEquals(1, run.haFacts().size(), "AC-4: the HA fact round-trips");
        InventoryHaFact haFact = run.haFacts().get(0);
        assertEquals("physical", haFact.context());
        assertEquals("ACTIVE", haFact.role());
        assertEquals(Optional.of("High Availability"), haFact.clusterMode());
        assertEquals(InventoryHaFact.SOURCE_CP_CPHAPROB_STAT, haFact.source());
    }

    @Test
    void findLatestRunReturnsEmptyWhenNoRunWasEverRecorded() {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        Result<Record> emptyRunResult = create.fetchFromStringData(
                new String[] { "run_id", "device_id", "job_id", "collected_at", "context_count" });
        MockDataProvider provider = ctx -> new MockResult[] { new MockResult(0, emptyRunResult) };
        DSLContext dsl = DSL.using(new MockConnection(provider), SQLDialect.POSTGRES);
        JooqDeviceInventoryRepository repository =
                new JooqDeviceInventoryRepository(new JooqTransactionBoundary(dsl));

        assertTrue(repository.findLatestRun("device-none").isEmpty());
    }
}
