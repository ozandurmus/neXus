package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.CollectionEngineRows;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqSystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.service.device.diagnostic.RouterTrialJobs;

/**
 * V456 over real rows: the twenty gate rows, the job's module, the stored results of both router kinds, one trial at a time
 * and what admission reads from the stored jobs. Synthetic rows only.
 */
class RouterCommandTrialPostgresTest {

    private static String router(Connection db, String credential, String vendor) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        audited(db, Ui2Rows.insertDeviceSql(id, credential, "ENROLLED").replace("'harness-vendor'", "'" + vendor + "'"));
        return id;
    }

    private static void audited(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute(sql);
            }
            db.commit();
        } catch (SQLException failure) {
            db.rollback();
            throw failure;
        } finally {
            db.setAutoCommit(true);
        }
    }

    private static void execute(Connection db, String job) throws SQLException {
        audited(db, "update jobs set state='CLAIMED', lease_worker_id='general-synthetic', lease_epoch=1, "
                + "lease_expires_at=now()+interval '10 minutes' where job_id='" + job + "'");
        audited(db, "update jobs set state='EXECUTING' where job_id='" + job + "'");
    }

    private static String scalar(Connection db, String sql) throws SQLException {
        try (var statement = db.createStatement(); var result = statement.executeQuery(sql)) {
            assertTrue(result.next());
            return result.getString(1);
        }
    }

    @Test
    void theTrialIsStoredForBothKindsRunsOneAtATimeAndItsLastReasonIsReadBack() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("router_command_trial");
                Connection db = fixture.migrateConnection()) {
            assertEquals("diagnostics", scalar(db, "select ui2_job_module('router_command_trial')"));
            assertEquals("20", scalar(db, "select count(*) from gate_registry where (gate_id like 'iosxr_read_%' "
                    + "or gate_id like 'ios_read_%') and sign_off_state='MEASUREMENT_ONLY' and action_class='read'"));

            String credential = Ui2Rows.insertCredentialReference(db);
            String xr = router(db, credential, "cisco_iosxr");
            String ios = router(db, credential, "cisco_ios");
            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var jobs = RouterTrialJobs.of(tx);
            var measurements = new JooqSystemLogMeasurementRepository(tx);
            assertFalse(jobs.running());
            assertEquals(Optional.empty(), jobs.newestReason("cisco_iosxr"));

            String first = CollectionEngineRows.insertJobWithCapability(db, xr, "router_command_trial");
            assertTrue(jobs.running());
            assertThrows(SQLException.class,
                    () -> CollectionEngineRows.insertJobWithCapability(db, ios, "router_command_trial"), "one at a time");

            execute(db, first);
            String summary = "{\"status\":\"MEASURED\",\"outcome\":\"OK\",\"elapsedMs\":5,\"bytes\":9,\"lineCount\":1,"
                    + "\"shapes\":[{\"shape\":\"<w> <n>\",\"count\":1}],\"otherShapeLines\":0,\"shapesWithheld\":false}";
            assertTrue(measurements.record(first, 1, xr, "cisco_iosxr", "iosxr_read_xr1", summary));
            assertTrue(measurements.record(first, 1, xr, "cisco_iosxr", "iosxr_read_xr8",
                    "{\"status\":\"UNKNOWN\",\"outcome\":\"SIZE_UNKNOWN\"}"));
            assertThrows(RuntimeException.class,
                    () -> measurements.record(first, 1, xr, "cisco_iosxr", "ios_read_io1", summary), "another kind's row");
            assertEquals(2, measurements.list(Optional.of(xr), Optional.of("cisco_iosxr"), Optional.empty(), 100).size());

            audited(db, "update jobs set state='FAILED', terminal_reason='AUTH_FAILED' where job_id='" + first + "'");
            assertFalse(jobs.running());
            assertEquals(Optional.of("AUTH_FAILED"), jobs.newestReason("cisco_iosxr"));
            assertEquals(Optional.empty(), jobs.newestReason("cisco_ios"), "the other kind is not held");

            String second = CollectionEngineRows.insertJobWithCapability(db, ios, "router_command_trial");
            execute(db, second);
            assertTrue(measurements.record(second, 1, ios, "cisco_ios", "ios_read_io7", summary));
            audited(db, "update jobs set state='COMPLETED', terminal_reason='ROUTER_TRIAL_RECORDED' where job_id='" + second + "'");
            assertEquals(Optional.of("ROUTER_TRIAL_RECORDED"), jobs.newestReason("cisco_ios"));
            assertEquals(Optional.of("AUTH_FAILED"), jobs.newestReason("cisco_iosxr"));

            // A start that was turned away contacted no router: the hold stays.
            String rejected = CollectionEngineRows.insertJobWithCapability(db, xr, "router_command_trial");
            audited(db, "update jobs set state='CLAIMED', lease_worker_id='general-synthetic', lease_epoch=1, "
                    + "lease_expires_at=now()+interval '10 minutes' where job_id='" + rejected + "'");
            audited(db, "update jobs set state='REJECTED', terminal_reason='ROUTER_TRIAL_GATE_NOT_KNOWN' where job_id='"
                    + rejected + "'");
            assertEquals(Optional.of("AUTH_FAILED"), jobs.newestReason("cisco_iosxr"));

            // Nor did a connection closed before the password was sent: it is not a login, so the hold stays.
            String closed = CollectionEngineRows.insertJobWithCapability(db, xr, "router_command_trial");
            execute(db, closed);
            audited(db, "update jobs set state='FAILED', terminal_reason='CONNECTION_CLOSED_BEFORE_LOGIN' where job_id='"
                    + closed + "'");
            assertEquals(Optional.of("AUTH_FAILED"), jobs.newestReason("cisco_iosxr"));
        }
    }
}
