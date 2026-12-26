package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;

/**
 * V459 over real rows: a DRAFT router is enrolled with its chassis serial, its read is stored beside the switch's tables with
 * the default table and the other tables as two classes, HSRP and VRRP groups keep their protocol, a second read replaces what
 * is shown, and a refused login holds the routers of that kind until a later login. Synthetic rows only.
 */
class CiscoRouterReadPostgresTest {

    private static final List<String> LOGIN_JOBS = List.of("device_confirm_cisco_router", "cisco_router_inventory_read",
            "router_command_trial");

    private static void write(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute(sql);
            }
            db.commit();
        } finally {
            db.setAutoCommit(true);
        }
    }

    private static String router(Connection db, String credential) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        write(db, Ui2Rows.insertDeviceSql(id, credential, "DRAFT").replace("'harness-vendor'", "'cisco_iosxr'"));
        Ui2Rows.insertEndpoint(db, id);
        return id;
    }

    private static SwitchReadRepository.RowOutcome row(String id, String outcome, String reason, Instant at) {
        return new SwitchReadRepository.RowOutcome(id, outcome, Optional.ofNullable(reason),
                SwitchReadRepository.ROW_OK.equals(outcome) ? Optional.of(1) : Optional.empty(), 0, at);
    }

    private static InventoryRoute route(String id, String destination, String table, String protocol) {
        return new InventoryRoute(id, destination, Optional.of("192.0.2.2"), Optional.empty(), protocol, Optional.of(table),
                Optional.of(true), Optional.of(false), Optional.empty(), Optional.of(InventoryRoute.NEXT_HOP_IP));
    }

    /** One stored read: a default and a VRF route, and one gateway group of each protocol. */
    private static void save(TransactionBoundary tx, String device, String jobId, String runName, Instant at,
            String defaultDestination, String otherDestination, List<SwitchReadRepository.RowOutcome> rows) {
        String runId = Ui2Rows.opaqueId("run");
        String first = Ui2Rows.opaqueId("route");
        String second = Ui2Rows.opaqueId("route");
        var port = new InventoryInterface(Ui2Rows.opaqueId("if"), "TenGigE0/0/0/1", Optional.empty(),
                InventoryInterface.KIND_PHYSICAL, InventoryInterface.STATE_UP,
                List.of(new InventoryAddress(Ui2Rows.opaqueId("addr"), "192.0.2.1/30", InventoryAddress.FAMILY_IPV4,
                        InventoryAddress.ROLE_MEMBER)));
        List<InventoryContext> contexts = new ArrayList<>();
        contexts.add(new InventoryContext("default", List.of(port),
                List.of(route(first, defaultDestination, "default", InventoryRoute.PROTOCOL_RIP))));
        List<SwitchReadRepository.RouteDetail> details = new ArrayList<>();
        details.add(new SwitchReadRepository.RouteDetail(first, Optional.of("rip"), Optional.of(120L), Optional.empty(),
                Optional.empty()));
        if (otherDestination != null) {
            contexts.add(new InventoryContext("CUST-ROMEO-01", List.of(),
                    List.of(route(second, otherDestination, "CUST-ROMEO-01", InventoryRoute.PROTOCOL_UNKNOWN))));
            details.add(new SwitchReadRepository.RouteDetail(second, Optional.of("isis"), Optional.of(115L), Optional.empty(),
                    Optional.empty()));
        }
        new JooqDeviceInventoryRepository(tx).recordRun(new InventoryRun(runId, device, jobId, at, contexts.size(), contexts,
                List.of()), "system:worker", "cisco_router_read");
        new JooqSwitchReadRepository(tx).save(new SwitchReadRepository.Run(runName, device, jobId, Optional.of(runId), at, at,
                "COMPLETE", rows, List.of(new SwitchReadRepository.Vrf("default", "unknown")), List.of(), List.of(),
                List.of(new SwitchReadRepository.HsrpGroup("TenGigE0/0/0/1", 1, false, Optional.empty(), null, "active",
                        Optional.of("192.0.2.3"), "hsrp"),
                        new SwitchReadRepository.HsrpGroup("TenGigE0/0/0/1", 2, false, Optional.empty(), null, "master",
                                Optional.empty(), "vrrp"),
                        new SwitchReadRepository.HsrpGroup("TenGigE0/0/0/1", 3, false, Optional.empty(), null, "backup",
                                Optional.empty(), "vrrp")),
                details), "system:worker", "cisco_router_read");
    }

    private static List<String> destinations(TransactionBoundary tx, String device) {
        return new JooqSwitchFactsReader(tx).facts(device).routes().stream().map(r -> r.vrf() + " " + r.destination())
                .sorted().toList();
    }

    @Test
    void aDraftRouterIsEnrolledItsReadStoredAndReplacedByTheNext() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("cisco_router_read");
                Connection db = fixture.appConnection()) {
            String device = router(db, Ui2Rows.insertCredentialReference(db));
            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            assertEquals(20, Ui2Rows.count(db, "select count(*) from gate_registry where sign_off_state = 'SIGNED_OFF' "
                    + "and platform_role_scope in ('cisco_iosxr_router_read', 'cisco_ios_router_read')"));

            var devices = new JooqDeviceRepository(tx);
            assertTrue(devices.recordConfirmSuccess(device, new DeviceConfirmFacts(Optional.empty(), Optional.of("ASR9K"),
                    Optional.of("7.3.2"), Optional.empty(), Optional.of("SYNTHSER0001"), Optional.empty(),
                    DeviceConfirmFacts.IDENTITY_MISMATCH_NONE, Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty()), "system:worker",
                    "confirm_completed"));
            assertEquals(1, Ui2Rows.count(db, "select count(*) from devices where device_id = '" + device
                    + "' and enrollment_state = 'ENROLLED' and recorded_identity_primary = 'SYNTHSER0001'"));

            String jobId = Ui2Rows.insertJob(db, device);
            Instant first = Instant.now().minus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS);
            save(tx, device, jobId, "router-read-1", first, "198.51.100.0/24", "203.0.113.0/24",
                    List.of(row("N4", "OK", null, first), row("N5", "OK", null, first), row("N6", "OK", null, first),
                            row("N7", "OK", null, first), row("N8", "OK", null, first)));
            var facts = new JooqSwitchFactsReader(tx).facts(device);
            assertEquals(List.of("CUST-ROMEO-01 203.0.113.0/24", "default 198.51.100.0/24"), destinations(tx, device));
            assertEquals(List.of("hsrp active", "vrrp master", "vrrp backup"),
                    facts.hsrpGroups().stream().map(g -> g.protocol() + " " + g.state()).toList());

            // The second read answers the default table only: it replaces that class, the other tables keep their age.
            Instant second = first.plus(10, ChronoUnit.MINUTES);
            save(tx, device, jobId, "router-read-2", second, "198.51.100.128/25", null,
                    List.of(row("N5", "OK", null, second), row("N6", "OK", null, second), row("N7", "OK", null, second),
                            row("N8", "NOT_READ", "XR9_TABLE_INCOMPLETE", second)));
            assertEquals(List.of("CUST-ROMEO-01 203.0.113.0/24", "default 198.51.100.128/25"), destinations(tx, device));
            var partial = new JooqSwitchFactsReader(tx).facts(device);
            assertEquals(first, partial.classes().get("N8").readAt());
            assertEquals(second, partial.classes().get("N6").readAt());

            Instant third = second.plus(10, ChronoUnit.MINUTES);
            save(tx, device, jobId, "router-read-3", third, "192.0.2.64/26", "192.0.2.128/26",
                    List.of(row("N4", "OK", null, third), row("N5", "OK", null, third), row("N6", "OK", null, third),
                            row("N7", "OK", null, third), row("N8", "OK", null, third)));
            assertEquals(List.of("CUST-ROMEO-01 192.0.2.128/26", "default 192.0.2.64/26"), destinations(tx, device));
            assertEquals(3, new JooqSwitchFactsReader(tx).facts(device).hsrpGroups().size(), "not appended");
            assertEquals(Optional.of(third), new JooqSwitchReadRepository(tx).summaries(List.of(device)).get(device)
                    .lastReadAt());
        }
    }

    @Test
    void onlyADraftRouterCanHaveItsKindCorrected() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("cisco_router_kind");
                Connection db = fixture.appConnection()) {
            String device = router(db, Ui2Rows.insertCredentialReference(db));
            var devices = new JooqDeviceRepository(new JooqTransactionBoundary(
                    DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));

            assertTrue(devices.correctDraftRouterKind(device, "cisco_iosxr", "cisco_ios", "system:worker",
                    "cisco_router_kind_corrected"));
            write(db, "update devices set enrollment_state = 'ENROLLED' where device_id = '" + device + "'");
            assertFalse(devices.correctDraftRouterKind(device, "cisco_ios", "cisco_iosxr", "system:worker",
                    "cisco_router_kind_corrected"));
            assertEquals(1, Ui2Rows.count(db, "select count(*) from devices where device_id = '" + device
                    + "' and vendor_hint = 'cisco_ios'"));
        }
    }

    /** A login job of a router; {@code loggedIn} null: it made no login attempt. */
    private static String job(Connection db, String device, String state, String reason, Boolean loggedIn, Integer minute)
            throws SQLException {
        String id = Ui2Rows.opaqueId("job");
        write(db, "INSERT INTO jobs(job_id, job_type, target_kind, target_device_id, submitted_by_actor_fingerprint, state, "
                + "action_class, idempotency_key, terminal_reason, finished_at) VALUES ('" + id + "', "
                + "'cisco_router_inventory_read', 'device', '" + device + "', '" + Ui2Rows.ACTOR + "', '" + state + "', 'read', '"
                + id + "', " + (reason == null ? "null" : "'" + reason + "'") + ", "
                + (minute == null ? "null" : "now() + interval '" + minute + " minutes'") + ")");
        if (loggedIn != null) {
            write(db, "INSERT INTO job_step_attempt(attempt_id, job_id, lease_epoch, step_index, step_kind, action_class, "
                    + "matched_expectation) VALUES ('" + Ui2Rows.opaqueId("att") + "', '" + id + "', 1, 0, 'iosxr_router_xr1', "
                    + "'read', " + loggedIn + ")");
        }
        return id;
    }

    @Test
    void aRefusedLoginHoldsTheRoutersOfThatKindUntilALaterLogin() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("cisco_router_hold");
                Connection db = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            String one = router(db, credential);
            String two = router(db, credential);
            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var hold = RouterLoginHold.of(tx, LOGIN_JOBS, List.of("REQUESTED", "CLAIMED", "EXECUTING"));

            job(db, one, "COMPLETED", "CISCO_ROUTER_READ_COMPLETE", true, -10);
            assertFalse(hold.held("cisco_iosxr"));
            assertFalse(hold.active("cisco_iosxr"));
            String queued = job(db, two, "REQUESTED", null, null, null);
            assertTrue(hold.active("cisco_iosxr"));
            assertFalse(hold.refusedSinceSubmitted(queued));

            job(db, one, "FAILED", "AUTH_FAILED", false, 1);
            assertTrue(hold.held("cisco_iosxr"));
            assertFalse(hold.held("cisco_ios"), "the other kind is not held");
            assertTrue(hold.refusedSinceSubmitted(queued));

            job(db, two, "FAILED", "CONNECTION_CLOSED_BEFORE_PASSWORD", false, 2);
            assertTrue(hold.held("cisco_iosxr"), "a connection that reached no login says nothing");

            job(db, two, "COMPLETED", "CISCO_ROUTER_READ_PARTIAL", true, 3);
            assertFalse(hold.held("cisco_iosxr"));
        }
    }
}
