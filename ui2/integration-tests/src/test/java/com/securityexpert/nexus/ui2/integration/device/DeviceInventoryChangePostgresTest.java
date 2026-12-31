package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;

/**
 * V477 (PO decision 2026-12-28): a stored device read records what changed against the earlier read of the same device,
 * and the audit log holds those differences instead of a copy of every row. Synthetic rows only.
 */
class DeviceInventoryChangePostgresTest {

    private static final String WORKER = "system:worker";
    private static final List<String> READ_ACTIONS = List.of("inventory_completed", "nxos_switch_read", "cisco_router_read");

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static JooqDeviceInventoryRepository inventory;
    private static String credential;
    private static Instant clock = Instant.now().minus(2, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("device_inventory_change");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        inventory = new JooqDeviceInventoryRepository(tx);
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

    private record Device(String id, String job) {}

    private static Device device() throws SQLException {
        try (Connection db = fixture.appConnection()) {
            String id = Ui2Rows.insertDevice(db, credential, "ENROLLED");
            return new Device(id, Ui2Rows.insertJob(db, id));
        }
    }

    private static String store(Device device, String action, List<String> notCollected, InventoryContext... contexts) {
        clock = clock.plusSeconds(60);
        String runId = Ui2Rows.opaqueId("run");
        inventory.recordRun(new InventoryRun(runId, device.id(), device.job(), clock, contexts.length, List.of(contexts),
                List.of(), Optional.empty(), List.of(), null, notCollected), WORKER, action);
        return runId;
    }

    private static String store(Device device, InventoryContext... contexts) {
        return store(device, "inventory_completed", List.of(), contexts);
    }

    private static InventoryContext context(String name, List<InventoryInterface> interfaces, InventoryRoute... routes) {
        return new InventoryContext(name, interfaces, List.of(routes));
    }

    private static InventoryRoute route(String destination, String nextHop, String viaInterface, Long metric) {
        return new InventoryRoute(Ui2Rows.opaqueId("route"), destination, Optional.ofNullable(nextHop),
                Optional.ofNullable(viaInterface), InventoryRoute.PROTOCOL_STATIC, Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.ofNullable(metric), Optional.empty());
    }

    private static InventoryInterface port(String name, String state, InventoryAddress... addresses) {
        return new InventoryInterface(Ui2Rows.opaqueId("if"), name, Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                state, List.of(addresses));
    }

    private static InventoryAddress address(String value, String role) {
        return new InventoryAddress(Ui2Rows.opaqueId("addr"), value, InventoryAddress.FAMILY_IPV4, role);
    }

    private static InventoryAddress member(String value) {
        return address(value, InventoryAddress.ROLE_MEMBER);
    }

    private static final String UP = InventoryInterface.STATE_UP;
    private static final String DOWN = InventoryInterface.STATE_DOWN;

    private static List<String> rows(String sql) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement();
                ResultSet rs = statement.executeQuery(sql)) {
            List<String> out = new ArrayList<>();
            while (rs.next()) {
                out.add(rs.getString(1));
            }
            return out;
        }
    }

    private static long count(String sql) throws SQLException {
        return Long.parseLong(rows(sql).get(0));
    }

    /** The differences of one run as readable lines, sorted. */
    private static List<String> changes(String runId) throws SQLException {
        return rows("select concat_ws('|', change, kind, context, destination, next_hop, name, address, role, "
                + "'if=' || previous_interface || '>' || interface, 'metric=' || previous_metric || '>' || metric, "
                + "'state=' || previous_state || '>' || state, 'role=' || previous_role || '>' || role) "
                + "from device_inventory_change where run_id = '" + runId + "' order by 1");
    }

    @Test
    void aFirstReadIsOneRowWithCountsAndAnUnchangedReadIsNone() throws SQLException {
        Device device = device();
        String first = store(device, context("physical", List.of(port("eth0", UP, member("192.0.2.2/24"))),
                route("198.51.100.0/24", "192.0.2.1", "eth0", 1L), route("192.0.2.0/24", null, "eth0", null)));
        assertEquals(List.of("first_read|1|2|1|1"), rows("select concat_ws('|', change, "
                + "(kind is null and previous_run_id is null)::int, route_count, interface_count, ip_count) "
                + "from device_inventory_change where run_id = '" + first + "'"));

        String second = store(device, context("physical", List.of(port("eth0", UP, member("192.0.2.2/24"))),
                route("192.0.2.0/24", null, "eth0", null), route("198.51.100.0/24", "192.0.2.1", "eth0", 1L)));
        assertEquals(List.of(), changes(second), "new row ids and another order are no difference");
    }

    @Test
    void addedRemovedAndChangedRowsAreRecordedWithTheEarlierValues() throws SQLException {
        Device device = device();
        String first = store(device, context("physical",
                List.of(port("eth0", UP, member("192.0.2.2/24"), member("192.0.2.3/24")), port("eth1", UP)),
                route("198.51.100.0/24", "192.0.2.1", "eth0", 10L), route("203.0.113.0/24", "192.0.2.1", "eth0", 1L)));
        String second = store(device, context("physical",
                List.of(port("eth0", UP, member("192.0.2.2/24"), member("192.0.2.4/24")), port("eth1", DOWN)),
                route("198.51.100.0/24", "192.0.2.1", "eth0", 20L), route("198.51.100.128/25", "192.0.2.1", "eth0", 1L)));

        assertEquals(List.of(
                "added|address|physical|eth0|192.0.2.4/24|member",
                "added|route|physical|198.51.100.128/25|192.0.2.1",
                "changed|interface|physical|eth1|state=up>down",
                "changed|route|physical|198.51.100.0/24|192.0.2.1|if=eth0>eth0|metric=10>20",
                "removed|address|physical|eth0|192.0.2.3/24|member",
                "removed|route|physical|203.0.113.0/24|192.0.2.1"), changes(second));
        assertEquals(6, count("select count(*) from device_inventory_change where run_id = '" + second
                + "' and previous_run_id = '" + first + "' and device_id = '" + device.id() + "'"));
    }

    @Test
    void equalCostRoutesAreASetWhateverTheirOrder() throws SQLException {
        Device device = device();
        store(device, context("physical", List.of(port("eth0", UP)),
                route("198.51.100.0/24", "192.0.2.1", "eth0", 1L), route("198.51.100.0/24", "192.0.2.9", "eth1", 1L),
                route("203.0.113.0/24", "192.0.2.1", "eth0", 1L), route("203.0.113.0/24", "192.0.2.1", "eth1", 1L)));
        String reordered = store(device, context("physical", List.of(port("eth0", UP)),
                route("203.0.113.0/24", "192.0.2.1", "eth1", 1L), route("198.51.100.0/24", "192.0.2.9", "eth1", 1L),
                route("203.0.113.0/24", "192.0.2.1", "eth0", 1L), route("198.51.100.0/24", "192.0.2.1", "eth0", 1L)));
        assertEquals(List.of(), changes(reordered));

        String oneOfTheSet = store(device, context("physical", List.of(port("eth0", UP)),
                route("203.0.113.0/24", "192.0.2.1", "eth2", 1L), route("198.51.100.0/24", "192.0.2.9", "eth1", 1L),
                route("203.0.113.0/24", "192.0.2.1", "eth0", 1L), route("198.51.100.0/24", "192.0.2.1", "eth0", 1L)));
        assertEquals(List.of("changed|route|physical|203.0.113.0/24|192.0.2.1|if=eth1>eth2|metric=1>1"), changes(oneOfTheSet));
    }

    @Test
    void theSameRouteInTwoContextsIsTwoRoutes() throws SQLException {
        Device device = device();
        InventoryRoute kept = route("192.0.2.0/24", null, "eth0", null);
        store(device, context("1", List.of(), kept, route("198.51.100.0/24", "192.0.2.1", "eth0", 1L)),
                context("2", List.of(), kept(), route("198.51.100.0/24", "192.0.2.1", "eth0", 1L)));
        String second = store(device, context("1", List.of(), kept(), route("198.51.100.0/24", "192.0.2.1", "eth0", 5L)),
                context("2", List.of(), kept()));
        assertEquals(List.of("changed|route|1|198.51.100.0/24|192.0.2.1|if=eth0>eth0|metric=1>5",
                "removed|route|2|198.51.100.0/24|192.0.2.1"), changes(second));
    }

    private static InventoryRoute kept() {
        return route("192.0.2.0/24", null, "eth0", null);
    }

    @Test
    void whatOneReadDidNotCollectIsNotRemovedOrAdded() throws SQLException {
        Device device = device();
        Supplier<InventoryContext> one = () -> context("1", List.of(port("eth0", UP, member("192.0.2.2/24"),
                address("192.0.2.10/24", InventoryAddress.ROLE_CLUSTER_VIRTUAL))), kept());
        Supplier<InventoryContext> two = () -> context("2", List.of(port("eth1", UP, member("198.51.100.2/24"))),
                route("203.0.113.0/24", "198.51.100.1", "eth1", 1L));
        store(device, one.get(), two.get());

        // Context 2's reads failed (empty), context 1's cluster address read failed, context 3 is new.
        String failed = store(device, context("1", List.of(port("eth0", UP, member("192.0.2.2/24"))), kept()),
                context("2", List.of()), context("3", List.of(), kept()));
        assertEquals(List.of("not_compared|address|1|cluster_virtual", "not_compared|address|2|member",
                "not_compared|interface|2", "not_compared|route|2", "not_compared|route|3"), changes(failed));

        // The next read compares with the failed one: still nothing is "added".
        String back = store(device, one.get(), two.get());
        assertEquals(List.of("not_compared|address|1|cluster_virtual", "not_compared|address|2|member",
                "not_compared|interface|2", "not_compared|route|2", "not_compared|route|3"), changes(back));
    }

    @Test
    void interfacesThatWereNotSentOrComeFromElsewhereAreNotCompared() throws SQLException {
        Device device = device();
        Supplier<InventoryContext> full = () -> context("physical",
                List.of(port("ethernet1/1", UP, member("192.0.2.2/24"))), kept());
        store(device, full.get());
        List<String> retired = List.of("pan_show_interface_all");
        String switchedOff = store(device, "inventory_completed", retired,
                context("physical", List.of(), kept(), route("198.51.100.0/24", "192.0.2.1", null, 1L)));
        assertEquals(List.of("not_compared|address", "not_compared|interface", "not_compared|route"), changes(switchedOff),
                "another interface source also files routes differently, so nothing is compared once");

        String stillOff = store(device, "inventory_completed", retired, context("physical", List.of(), kept()));
        assertEquals(List.of("not_compared|address", "not_compared|interface",
                "removed|route|physical|198.51.100.0/24|192.0.2.1"), changes(stillOff));

        String unknownToken = store(device, "inventory_completed", List.of("a_token_of_a_later_writer"), full.get());
        assertEquals(List.of("not_compared|address", "not_compared|interface", "not_compared|route"), changes(unknownToken));

        List<String> derived = List.of("pan_show_interface_all", "pan_os_12_or_later", "pan_interfaces_from_configuration");
        store(device, "inventory_completed", derived, full.get());
        String derivedAgain = store(device, "inventory_completed", derived, context("physical",
                List.of(port("ethernet1/1", DOWN, member("192.0.2.2/24"))), kept()));
        assertEquals(List.of("changed|interface|physical|ethernet1/1|state=up>down"), changes(derivedAgain));
    }

    @Test
    void aVirtualSystemWithoutInterfacesStatementDoesNotStopTheComparison() throws SQLException {
        Device device = device();
        store(device, context("physical", List.of(port("eth0", UP, member("192.0.2.2/24"))), kept()));
        String second = store(device, "inventory_completed",
                List.of(InventoryRun.CP_VS_WITHOUT_INTERFACES_PREFIX + "clustering_stopped"),
                context("physical", List.of(port("eth0", DOWN, member("192.0.2.2/24"))), kept()));
        assertEquals(List.of("changed|interface|physical|eth0|state=up>down"), changes(second));
    }

    private static long sourceAuditRows(Device device, String operation) throws SQLException {
        // row_pk of the three source tables, joined back through the runs of this device
        String runs = "(select run_id from device_inventory_run where device_id = '" + device.id() + "')";
        return count("select count(*) from audit_log where operation = '" + operation + "' and ("
                + "(table_name = 'device_route' and row_pk in (select route_id from device_route where run_id in " + runs + ")) or "
                + "(table_name = 'device_interface' and row_pk in (select interface_id from device_interface where run_id in "
                + runs + ")) or (table_name = 'device_interface_address' and row_pk in (select a.address_id from "
                + "device_interface_address a join device_interface i using (interface_id) where i.run_id in " + runs + ")))");
    }

    private static long differenceAuditRows(Device device, String operation) throws SQLException {
        return count("select count(*) from audit_log where table_name = 'device_inventory_change' and operation = '"
                + operation + "' and coalesce(after_state, before_state) ->> 'device_id' = '" + device.id() + "'");
    }

    private static InventoryContext small(Long metric) {
        return context("physical", List.of(port("eth0", UP, member("192.0.2.2/24"))),
                route("198.51.100.0/24", "192.0.2.1", "eth0", metric));
    }

    @Test
    void aDeviceReadIsAuditedByItsDifferencesOnly() throws SQLException {
        for (String action : READ_ACTIONS) {
            Device device = device();
            store(device, action, List.of(), small(1L));
            store(device, action, List.of(), small(2L));
            assertEquals(0, sourceAuditRows(device, "INSERT"), action);
            assertEquals(2, differenceAuditRows(device, "INSERT"), action + ": first read and one changed route");
            assertEquals(2, count("select count(*) from device_inventory_change where device_id = '" + device.id() + "'"));
        }
        // the digests of the source tables, in the difference row's audit copy too
        assertEquals(0, count("select count(*) from audit_log where table_name = 'device_inventory_change' and ("
                + "after_state ->> 'destination' not like 'sha256:%' or after_state ->> 'next_hop' not like 'sha256:%' "
                + "or after_state ->> 'previous_interface' not like 'sha256:%')"));
        assertTrue(count("select count(*) from audit_log where table_name = 'device_inventory_change' "
                + "and after_state ->> 'previous_metric' = '1' and after_state ->> 'metric' = '2'") >= 1);
    }

    @Test
    void anyOtherWriteOfTheThreeTablesIsAuditedAsBefore() throws SQLException {
        Device other = device();
        store(other, "harness_collect", List.of(), small(1L));
        assertEquals(3, sourceAuditRows(other, "INSERT"), "another action keeps the full copy");

        Device device = device();
        String runId = store(device, small(1L));
        var audited = new AuditedTransactionBoundary(tx);
        // A read action without the marker (an older image after a rollback) keeps the full copy.
        String routeId = Ui2Rows.opaqueId("route");
        audited.inTransaction(WORKER, "inventory_completed", dsl -> dsl.execute("insert into device_route(route_id, "
                + "run_id, context, destination, protocol) values ({0}, {1}, 'physical', '203.0.113.0/24', 'static')",
                routeId, runId));
        assertEquals(1, count("select count(*) from audit_log where table_name = 'device_route' and operation = 'INSERT' "
                + "and row_pk = '" + routeId + "'"));
        audited.inTransaction(WORKER, "inventory_completed", dsl -> {
            dsl.execute("set local app.inventory_change_recorded = 'on'");
            dsl.execute("update device_route set metric = 7 where route_id = {0}", routeId);
            dsl.execute("delete from device_route where route_id = {0}", routeId);
            return null;
        });
        assertEquals(List.of("DELETE", "INSERT", "UPDATE"), rows("select operation from audit_log where table_name = "
                + "'device_route' and row_pk = '" + routeId + "' order by 1"));
        assertThrows(RuntimeException.class, () -> tx.inTransaction(dsl -> dsl.execute("insert into device_route(route_id, "
                + "run_id, context, destination, protocol) values ('route-without-context', {0}, 'physical', "
                + "'203.0.113.0/24', 'static')", runId)), "a write without an audit context still fails closed");

        assertTrue(new JooqDeviceRepository(tx).deleteDevice(device.id(), null, Ui2Rows.ACTOR, Ui2Rows.ACTION).deleted());
        assertEquals(0, count("select count(*) from device_inventory_change where device_id = '" + device.id() + "'"));
        assertEquals(1, differenceAuditRows(device, "DELETE"), "the removed difference row is audited");
    }

    @Test
    void theOldTriggersAreDisabledAndTheNewOnesEnabled() throws SQLException {
        List<String> expected = new ArrayList<>();
        for (String table : List.of("device_interface", "device_interface_address", "device_route")) {
            expected.add(table + "/trg_audit_" + table + "/D");
            expected.add(table + "/trg_audit_" + table + "_change/O");
            expected.add(table + "/trg_audit_" + table + "_insert/O");
        }
        assertEquals(expected.stream().sorted().toList(), rows("select c.relname || '/' || t.tgname || '/' || "
                + "t.tgenabled::text from pg_trigger t join pg_class c on c.oid = t.tgrelid where c.relname in "
                + "('device_route', 'device_interface', 'device_interface_address') and t.tgname like 'trg_audit_%'").stream()
                .sorted().toList());
    }
}
