package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.ManagerReadPauseRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.platform.ManagerReadsPaused;

/**
 * V458 on real PostgreSQL: while a manager's reads are paused no job row aimed at it or reading it can be created, the
 * gateways are untouched, a job queued before the pause is seen by the claim check, and resume changes nothing else.
 */
class ManagerReadsPausePostgresTest {

    private static final List<String> DEVICE_JOBS = List.of("cp_inventory_collect", "cp_config_collect",
            "cp_health_collect", "cp_mds_export_backup", "cp_system_log_collect", "cp_change_feed_collect",
            "cp_policy_hit_count_collect");

    @Test
    void thePauseRefusesEveryReadOfTheManagerAndOnlyOfTheManager() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("manager_reads_pause")) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var audited = new AuditedTransactionBoundary(tx);
            String credential;
            String manager;
            String gateway;
            try (var connection = fixture.appConnection()) {
                credential = Ui2Rows.insertCredentialReference(connection);
                manager = Ui2Rows.insertDevice(connection, credential, "ENROLLED");
                gateway = Ui2Rows.insertDevice(connection, credential, "ENROLLED");
            }
            String managerId = manager;
            audited.inTransaction(Ui2Rows.ACTOR, "fixture.manager", db -> {
                db.execute("update devices set vendor_hint = 'check_point', role = 'management_server' where device_id = {0}",
                        managerId);
                db.execute("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) "
                        + "values ('ep-manager', {0}, 'https_api', 'https://192.0.2.10:443')", managerId);
                return db.execute("insert into discovery_run(run_id, vendor, management_address, credential_reference_id, "
                        + "requested_by_actor_fingerprint, state) values ('run-1', 'check_point', '192.0.2.10', {0}, {1}, "
                        + "'REQUESTED')", credential, Ui2Rows.ACTOR);
            });
            var jobs = new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE);
            var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
            var pauses = new ManagerReadPauseRepository(tx);
            jobs.insertRequestedIfAbsent("queued-before", "queued-before", "cp_inventory_collect", manager, "read",
                    "cp_inventory_collect", Ui2Rows.ACTOR, "fixture").orElseThrow();
            assertFalse(leases.managerReadsPaused("queued-before"));
            String before = deviceRows(fixture);

            assertTrue(pauses.pause(manager, "policy clone", Ui2Rows.ACTOR));
            assertFalse(pauses.pause(manager, "a second reason", Ui2Rows.ACTOR), "the first pause stays");

            for (String job : DEVICE_JOBS) {
                assertThrows(ManagerReadsPaused.class, () -> jobs.insertRequestedIfAbsent(job, job, job, managerId,
                        "read", job, Ui2Rows.ACTOR, "fixture"), job);
                jobs.insertRequestedIfAbsent("gw-" + job, "gw-" + job, job, gateway, "read", job, Ui2Rows.ACTOR,
                        "fixture").orElseThrow();
                assertFalse(leases.managerReadsPaused("gw-" + job), job);
            }
            // Policy collection and discovery name the manager by its address, never by a device id.
            for (String job : List.of("cp_policy_collect", "cp_mds_discovery")) {
                assertThrows(ManagerReadsPaused.class, () -> jobs.insertRequestedIfAbsentForRun(job, job, job, "run-1",
                        "read", job, Ui2Rows.ACTOR, "fixture"), job);
            }
            assertTrue(leases.managerReadsPaused("queued-before"), "the worker's check before contact");
            assertEquals(List.of("queued-before"), pauses.openJobIds(manager));
            var state = pauses.managers();
            assertEquals(1, state.size(), "only the management server is a manager");
            assertEquals("policy clone", state.get(0).reason());
            assertEquals(Ui2Rows.ACTOR, state.get(0).pausedBy());

            // A script run that targets the manager is refused by its own guard; for a gateway target the guard is silent
            // and the incomplete row fails on its own constraints instead.
            assertEquals("NXMRP", scriptRunState(fixture, manager));
            assertEquals("23502", scriptRunState(fixture, gateway));

            // Every module role may ask, none but the service may read the table.
            try (var connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement()) {
                statement.execute("SET ROLE ui2_worker_general");
                statement.execute("select ui2_job_manager_reads_paused('queued-before')");
                statement.execute("select ui2_manager_reads_paused('" + manager + "', null)");
                assertEquals("42501", assertThrows(SQLException.class,
                        () -> statement.execute("select 1 from manager_read_pause")).getSQLState());
            }

            assertTrue(pauses.resume(manager, Ui2Rows.ACTOR));
            assertFalse(pauses.resume(manager, Ui2Rows.ACTOR));
            assertEquals(before, deviceRows(fixture), "no switch of any device changed");
            assertFalse(leases.managerReadsPaused("queued-before"));
            jobs.insertRequestedIfAbsentForRun("after", "after", "cp_policy_collect", "run-1", "read",
                    "cp_policy_collect", Ui2Rows.ACTOR, "fixture").orElseThrow();
            try (var connection = fixture.adminDatabaseConnection()) {
                assertEquals(2, Ui2Rows.countAuditRows(connection, "manager_read_pause", manager), "pause and resume");
            }
        }
    }

    private static String deviceRows(Ui2PostgresFixture fixture) throws SQLException {
        try (var connection = fixture.adminDatabaseConnection(); var statement = connection.createStatement();
                var rows = statement.executeQuery("select string_agg(to_jsonb(d)::text, ',' order by device_id) from devices d")) {
            rows.next();
            return rows.getString(1);
        }
    }

    private static String scriptRunState(Ui2PostgresFixture fixture, String target) throws SQLException {
        try (var connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement()) {
            return assertThrows(SQLException.class, () -> statement.execute(
                    "insert into script_run(job_id, egress_device_targets) values ('no-job', array['" + target + "'])"))
                    .getSQLState();
        }
    }
}
