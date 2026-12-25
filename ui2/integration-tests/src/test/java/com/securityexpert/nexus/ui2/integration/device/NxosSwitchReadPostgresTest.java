package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceSoftwareHistoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository;
import com.securityexpert.nexus.ui2.service.search.IpInventorySearch;

/**
 * V442 over real rows: a switch read is stored beside the inventory tables, a class not read keeps its earlier count and age,
 * a later difference in identity opens the warning without replacing the baseline, the switch stays out of the IP search and
 * the report freshness, and deleting it removes everything. Synthetic rows only.
 */
class NxosSwitchReadPostgresTest {

    private static String device(Connection db, String credential, String vendor) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED")
                        .replace("'harness-vendor'", "'" + vendor + "'"));
            }
            db.commit();
        } finally {
            db.setAutoCommit(true);
        }
        Ui2Rows.insertEndpoint(db, id);
        return id;
    }

    private static SwitchReadRepository.RowOutcome row(String id, String outcome, String reason, Integer items, Instant at) {
        return new SwitchReadRepository.RowOutcome(id, outcome, Optional.ofNullable(reason), Optional.ofNullable(items), 0, at);
    }

    @Test
    void aSwitchReadIsStoredKeptOutOfInventoryAndRemovedWithItsDevice() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("nxos_switch_read");
                Connection db = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            String firewall = device(db, credential, "check_point");
            String nexus = device(db, credential, "cisco_nxos");
            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var inventory = new JooqDeviceInventoryRepository(tx);
            var reads = new JooqSwitchReadRepository(tx);
            Instant first = Instant.now().minus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS);

            String routeId = Ui2Rows.opaqueId("route");
            String eigrpRouteId = Ui2Rows.opaqueId("route");
            String runId = Ui2Rows.opaqueId("run");
            String jobId = Ui2Rows.insertJob(db, nexus);
            var vlan = new InventoryInterface(Ui2Rows.opaqueId("if"), "Vlan10", Optional.empty(), InventoryInterface.KIND_VLAN,
                    InventoryInterface.STATE_UP, List.of(new InventoryAddress(Ui2Rows.opaqueId("addr"), "192.0.2.130/25",
                            InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER)));
            inventory.recordRun(new InventoryRun(runId, nexus, jobId, first, 1, List.of(new InventoryContext("VRF-TANGO",
                    List.of(vlan), List.of(new InventoryRoute(routeId, "198.51.100.0/24", Optional.of("192.0.2.1"),
                            Optional.empty(), InventoryRoute.PROTOCOL_STATIC, Optional.of("VRF-TANGO")),
                            new InventoryRoute(eigrpRouteId, "203.0.113.0/24", Optional.of("192.0.2.1"), Optional.empty(),
                                    InventoryRoute.PROTOCOL_EIGRP, Optional.of("VRF-TANGO"))))), List.of()),
                    "system:worker", "nxos_switch_read");
            reads.save(new SwitchReadRepository.Run("read-1", nexus, jobId, Optional.of(runId), first, first, "COMPLETE",
                    List.of(row("N4", "OK", null, 1, first), row("N5", "OK", null, 1, first), row("N6", "OK", null, 1, first),
                            row("N7", "OK", null, 1, first), row("N10", "OK", null, 1, first)),
                    List.of(new SwitchReadRepository.Vrf("VRF-TANGO", "up")),
                    List.of(new SwitchReadRepository.Feature("hsrp", "enabled")),
                    List.of(new SwitchReadRepository.Vdc(Optional.of("1"), "active")),
                    List.of(new SwitchReadRepository.HsrpGroup("Vlan10", 10, false, Optional.of(150), true, "active",
                            Optional.of("192.0.2.129"))),
                    List.of(new SwitchReadRepository.RouteDetail(routeId, Optional.of("static"), Optional.of(1L), Optional.empty(),
                            Optional.of(false)),
                            new SwitchReadRepository.RouteDetail(eigrpRouteId, Optional.of("eigrp"), Optional.of(90L),
                                    Optional.empty(), Optional.of(false)))), "system:worker", "nxos_switch_read");

            Instant second = first.plus(30, ChronoUnit.MINUTES);
            reads.save(new SwitchReadRepository.Run("read-2", nexus, jobId, Optional.empty(), second, second, "PARTIAL",
                    List.of(row("N4", "OK", null, 2, second), row("N6", "NOT_READ", "TIMED_OUT", null, second)),
                    List.of(new SwitchReadRepository.Vrf("VRF-ROMEO", "up"), new SwitchReadRepository.Vrf("VRF-TANGO", "up")),
                    List.of(), List.of(), List.of(), List.of()), "system:worker", "nxos_switch_read");

            // The device page reads each class from the newest run that read it (N4 from the second run, the rest from the first).
            var facts = new JooqSwitchFactsReader(tx).facts(nexus);
            assertEquals(second, facts.classes().get("N4").readAt());
            assertEquals(first, facts.classes().get("N6").readAt());
            assertEquals(List.of("VRF-ROMEO", "VRF-TANGO"), facts.vrfs().stream().map(SwitchReadRepository.Vrf::name).toList());
            assertEquals(List.of("hsrp"), facts.features().stream().map(SwitchReadRepository.Feature::feature).toList());
            assertEquals(Optional.of("192.0.2.129"), facts.hsrpGroups().get(0).virtualAddress());
            assertEquals("Vlan10", facts.interfaces().get(0).name());
            assertEquals(List.of("192.0.2.130/25"), facts.interfaces().get(0).addresses());
            var route = facts.routes().get(0);
            assertEquals("198.51.100.0/24", route.destination());
            assertEquals("static", route.source());
            assertEquals(1L, route.preference());
            assertEquals("eigrp", facts.routes().get(1).source());
            assertTrue(new JooqSwitchFactsReader(tx).facts(firewall).classes().isEmpty(), "never read is not read and empty");

            var summary = reads.summaries(List.of(nexus, firewall)).get(nexus);
            assertEquals(1, reads.summaries(List.of(nexus, firewall)).size(), "no run, no summary");
            assertEquals("PARTIAL", summary.lastRun().orElseThrow().state());
            assertEquals(Optional.of(second), summary.lastReadAt());
            var routes = summary.classes().stream().filter(c -> c.rowId().equals("N6")).findFirst().orElseThrow();
            assertEquals(first, routes.readAt(), "the class not read keeps its earlier count and age");
            assertEquals(Optional.of(1), routes.itemCount());

            // What a topology build reads (switch-nodes amendment 2026-12-24): per class the newest OK row and its facts.
            var classes = reads.latestClassReads(List.of(nexus, firewall), List.of("N4", "N6")).get(nexus);
            assertEquals("read-2", classes.get("N4").runId());
            assertEquals(new SwitchReadRepository.ClassRead("read-1", Optional.of(runId), first, 0), classes.get("N6"));
            assertEquals("Vlan10", reads.hsrpGroups("read-1").get(0).interfaceName());
            assertEquals(List.of(new SwitchReadRepository.Feature("hsrp", "enabled")), reads.features("read-1"));
            assertEquals(java.util.Map.of(routeId, "static", eigrpRouteId, "eigrp"), reads.routeSources(runId));
            assertEquals(java.util.Set.of(routeId + " static", eigrpRouteId + " eigrp"),
                    inventory.findRun(runId).orElseThrow().contexts().get(0).routes().stream()
                            .map(r -> r.routeId() + " " + r.protocol()).collect(java.util.stream.Collectors.toSet()));

            // V450: HSRP disabled is stored as NOT_APPLICABLE, is the newest read of N7 and hides the older groups.
            Instant third = second.plus(10, ChronoUnit.MINUTES);
            reads.save(new SwitchReadRepository.Run("read-3", nexus, jobId, Optional.empty(), third, third, "COMPLETE",
                    List.of(row("N7", "NOT_APPLICABLE", "FEATURE_DISABLED", null, third)),
                    List.of(), List.of(), List.of(), List.of(), List.of()), "system:worker", "nxos_switch_read");
            var withoutHsrp = new JooqSwitchFactsReader(tx).facts(nexus);
            assertTrue(withoutHsrp.hsrpGroups().isEmpty());
            assertTrue(withoutHsrp.classes().get("N7").notApplicable());
            assertEquals(third, withoutHsrp.classes().get("N7").readAt());
            assertEquals(new SwitchReadRepository.ClassRead("read-3", Optional.empty(), third, 0, true),
                    reads.latestClassReads(List.of(nexus), List.of("N7")).get(nexus).get("N7"));
            assertEquals("NOT_APPLICABLE", reads.summaries(List.of(nexus)).get(nexus).classes().stream()
                    .filter(c -> c.rowId().equals("N7")).findFirst().orElseThrow().outcome());

            var devices = new JooqDeviceRepository(tx);
            assertTrue(devices.recordIdentityMismatch(nexus, Optional.of("SYN0CHASSIS2"), Optional.empty(), "system:worker",
                    "nxos_switch_identity_mismatch"));
            assertEquals(1, Ui2Rows.count(db, "select count(*) from devices where device_id = '" + nexus
                    + "' and identity_mismatch_state = 'OPEN' and recorded_identity_primary is null"));

            // Out of Inventory: the IP search and the report freshness do not see the switch.
            assertEquals(0, Ui2Rows.count(db, IpInventorySearch.LATEST + "select count(*) from latest"));
            assertTrue(new JooqReportReadRepository(tx).newestInventory().isEmpty());
            assertTrue(new JooqDeviceSoftwareHistoryRepository(tx).changesSince(first, 10).isEmpty());

            assertEquals(1, Ui2Rows.count(db, "select count(*) where "
                    + "has_table_privilege('ui2_inventory', 'switch_read_run', 'INSERT') "
                    + "and has_table_privilege('ui2_worker_general', 'switch_route_detail', 'INSERT') "
                    + "and has_table_privilege('ui2_service', 'switch_read_row', 'SELECT') "
                    + "and not has_table_privilege('ui2_service', 'switch_read_row', 'INSERT')"));

            assertTrue(devices.deleteDevice(nexus, null, Ui2Rows.ACTOR, Ui2Rows.ACTION).deleted());
            assertEquals(0, Ui2Rows.count(db, "select (select count(*) from switch_read_run) + (select count(*) from switch_read_row)"
                    + " + (select count(*) from switch_vrf) + (select count(*) from switch_route_detail)"));
        }
    }
}
