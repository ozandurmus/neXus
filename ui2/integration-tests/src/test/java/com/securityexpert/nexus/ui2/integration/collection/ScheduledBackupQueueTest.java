package com.securityexpert.nexus.ui2.integration.collection;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.ScheduledBackupQueueRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;
import com.securityexpert.nexus.ui2.service.device.backup.MdsExportEligibility;

/** The missed-window sweep, the oldest-backup history and the MDS export eligibility against real PostgreSQL. */
class ScheduledBackupQueueTest {

    private static final String BACKUP = "cp_gateway_backup";
    private static final String MDS = "cp_mds_export";
    private static final String SCHEDULER = ScheduledBackupWindowPolicy.ACTOR;
    private static final String MDS_SCHEDULER = ScheduledBackupWindowPolicy.MDS_ACTOR;

    private static Instant at(String local) {
        return LocalDateTime.parse(local).atZone(JobWindowPolicy.ZONE_ID).toInstant();
    }

    @Test void sweepEndsOnlyNeverClaimedSchedulerJobsOfClosedWindowsAndDeletesNothing() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("backup_window_sweep")) {
            var tx = tx(fixture);
            String device = device(fixture);
            insert(fixture, "missed-gateway", BACKUP, SCHEDULER, "2026-12-05T02:00:05", "REQUESTED", 0, device, null);
            insert(fixture, "missed-mds", MDS, MDS_SCHEDULER, "2026-12-06T02:30:00", "REQUESTED", 0, device, null);
            insert(fixture, "manual", BACKUP, Ui2Rows.ACTOR, "2026-12-05T02:00:05", "REQUESTED", 0, device, null);
            insert(fixture, "claimed-once", BACKUP, SCHEDULER, "2026-12-05T02:00:05", "REQUESTED", 1, device, null);
            insert(fixture, "running", BACKUP, SCHEDULER, "2026-12-05T02:00:05", "EXECUTING", 1, device, null);
            insert(fixture, "other-type", "cp_inventory_collect", SCHEDULER, "2026-12-05T02:00:05", "REQUESTED", 0, device, null);
            insert(fixture, "open-window", BACKUP, SCHEDULER, "2026-12-23T02:00:05", "REQUESTED", 0, device, null);
            var repository = new ScheduledBackupQueueRepository(tx);

            // 02:30 on 12-23: tonight's window is open, so the newest closed one ended 12-22 04:00.
            int ended = repository.endMissedWindows(
                    ScheduledBackupWindowPolicy.lastClosedWindowEnd(at("2026-12-23T02:30:00")));

            assertEquals(2, ended);
            var rows = tx.inTransaction(db -> db.fetch("select job_id, state, terminal_reason, finished_at from jobs"));
            assertEquals(7, rows.size());
            for (var row : rows) {
                String id = row.get("job_id", String.class);
                boolean missed = id.equals("missed-gateway") || id.equals("missed-mds");
                if (missed) {
                    assertEquals("CANCELLED", row.get("state", String.class), id);
                    assertEquals("BACKUP_WINDOW_MISSED", row.get("terminal_reason", String.class), id);
                    assertNotNull(row.get("finished_at"), id);
                } else {
                    assertNotEquals("CANCELLED", row.get("state", String.class), id);
                }
            }
            assertEquals(0, repository.endMissedWindows(at("2026-12-22T04:00:00")));

            // Tonight's unclaimed job stays claimable until 04:00 and is ended only from then on.
            assertEquals(0, repository.endMissedWindows(
                    ScheduledBackupWindowPolicy.lastClosedWindowEnd(at("2026-12-23T03:59:59"))));
            assertEquals(1, repository.endMissedWindows(
                    ScheduledBackupWindowPolicy.lastClosedWindowEnd(at("2026-12-23T04:00:00"))));
        }
    }

    @Test void historyIsTheNewestCompletedFleetBackupPerDevice() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("backup_history")) {
            String first = device(fixture);
            String failedOnly = device(fixture);
            insert(fixture, "old", BACKUP, SCHEDULER, "2026-12-10T02:00:00", "COMPLETED", 1, first, "2026-12-10T02:10:00");
            insert(fixture, "new", BACKUP, Ui2Rows.ACTOR, "2026-12-20T09:00:00", "COMPLETED", 1, first, "2026-12-20T09:10:00");
            insert(fixture, "failed", BACKUP, SCHEDULER, "2026-12-21T02:00:00", "FAILED", 1, failedOnly, "2026-12-21T02:10:00");

            Map<String, Instant> history = new ScheduledBackupQueueRepository(tx(fixture)).lastSuccessfulBackups();

            assertEquals(Map.of(first, at("2026-12-20T09:10:00")), history);
        }
    }

    @Test void aDeadScheduledRowNoLongerBlocksTheMdsExportButALiveOneDoes() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("backup_mds_eligibility")) {
            var tx = tx(fixture);
            String server = device(fixture);
            new AuditedTransactionBoundary(tx).inTransaction(Ui2Rows.ACTOR, "fixture.server", db -> db.execute(
                    "update devices set role='management_server', vendor_hint='check_point', backup_target=true "
                            + "where device_id={0}", server));
            insert(fixture, "dead", MDS, MDS_SCHEDULER, "2026-12-06T02:30:00", "REQUESTED", 0, server, null);
            var eligibility = new MdsExportEligibility(tx);
            Instant dayStart = at("2026-12-23T00:00:00");

            assertEquals(java.util.Set.of(server), eligibility.dueTargets(dayStart));

            insert(fixture, "manual-waiting", BACKUP, Ui2Rows.ACTOR, "2026-12-06T10:00:00", "REQUESTED", 0, server, null);
            assertTrue(eligibility.dueTargets(dayStart).isEmpty());
            new AuditedTransactionBoundary(tx).inTransaction(Ui2Rows.ACTOR, "fixture.end", db -> db.execute(
                    "update jobs set state='CANCELLED' where job_id='manual-waiting'"));
            insert(fixture, "tonight", BACKUP, SCHEDULER, "2026-12-23T02:00:00", "REQUESTED", 0, server, null);
            assertTrue(eligibility.dueTargets(dayStart).isEmpty());
        }
    }

    private static JooqTransactionBoundary tx(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static String device(Ui2PostgresFixture fixture) throws Exception {
        try (var connection = fixture.appConnection()) {
            return Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
        }
    }

    private static void insert(Ui2PostgresFixture fixture, String id, String type, String actor, String submitted,
            String state, int leaseEpoch, String device, String finished) {
        new AuditedTransactionBoundary(tx(fixture)).inTransaction(Ui2Rows.ACTOR, "fixture.job", db -> db.execute(
                "insert into jobs(job_id, job_type, capability_id, target_device_id, target_kind, "
                        + "submitted_by_actor_fingerprint, submitted_at, idempotency_key, action_class, state, "
                        + "lease_epoch, finished_at) values ({0}, {1}, {1}, {2}, 'device', {3}, {4}, {0}, 'read', {5}, "
                        + "{6}, {7}::timestamptz)",
                id, type, device, actor, Timestamp.from(at(submitted)), state, leaseEpoch,
                finished == null ? null : at(finished).toString()));
    }
}
