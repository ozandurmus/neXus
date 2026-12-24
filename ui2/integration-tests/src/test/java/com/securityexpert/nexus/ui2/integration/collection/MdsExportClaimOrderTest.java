package com.securityexpert.nexus.ui2.integration.collection;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimStatementText;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;

/**
 * HOST-A 2026-12-24: the scheduled MDS exports of 02:30 sorted behind every gateway backup of 02:00, were never claimed
 * and ended as missed backups. The real claim statement now takes them before the waiting backups, and nothing else moves.
 * The backup window bounds are bound wide open, so the test does not depend on the time of day. Synthetic rows only.
 */
class MdsExportClaimOrderTest {

    private static final String BACKUP = "cp_gateway_backup";
    private static final String MDS = ScheduledBackupWindowPolicy.MDS_EXPORT;
    private static final String SCHEDULER = ScheduledBackupWindowPolicy.ACTOR;
    private static final String MDS_SCHEDULER = ScheduledBackupWindowPolicy.MDS_ACTOR;
    private static final int GATEWAYS = 12;

    @Test void scheduledExportsAreClaimedNextAfterTheHigherClassesAndBackupsKeepTheirOrder() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("mds_export_claim_order")) {
            // Inserted last gateway first: the order comes from submitted_at, not from the table.
            for (int i = GATEWAYS - 1; i >= 0; i--) {
                insert(fixture, gateway(i), BACKUP, SCHEDULER, "02:00:" + String.format("%02d", i), device(fixture));
            }
            insert(fixture, "export-first", MDS, MDS_SCHEDULER, "02:30:00", device(fixture));
            insert(fixture, "export-second", MDS, MDS_SCHEDULER, "02:30:01", device(fixture));
            insert(fixture, "export-manual", MDS, Ui2Rows.ACTOR, "02:30:02", device(fixture));
            insert(fixture, "discovery", "cp_discovery_enumerate", Ui2Rows.ACTOR, "02:41:00", device(fixture));
            insert(fixture, "configuration", "cp_configuration_collect", Ui2Rows.ACTOR, "02:42:00", device(fixture));
            insert(fixture, "inventory", "cp_inventory_collect", Ui2Rows.ACTOR, "02:43:00", device(fixture));
            insert(fixture, "diagnostic", "diagnostic_read", Ui2Rows.ACTOR, "02:44:00", device(fixture));
            insert(fixture, "failover", "cp_cluster_failover", Ui2Rows.ACTOR, "02:45:00", device(fixture));

            var expected = new ArrayList<>(List.of("failover", "diagnostic", "inventory", "configuration", "discovery",
                    "export-first", "export-second"));
            for (int i = 0; i < GATEWAYS; i++) expected.add(gateway(i));
            // The manual export is not promoted: it keeps its place by submission time behind the 02:00 backups.
            expected.add("export-manual");

            var claimed = new ArrayList<String>();
            for (Optional<String> next = claim(fixture); next.isPresent(); next = claim(fixture)) {
                claimed.add(next.get());
                finish(fixture, next.get());
            }
            assertEquals(expected, claimed);
        }
    }

    @Test void anExportNeverRunsBesideAnotherJobOfTheSameServer() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("mds_export_claim_serial")) {
            String server = device(fixture);
            insert(fixture, "running", BACKUP, Ui2Rows.ACTOR, "01:00:00", server);
            assertEquals(Optional.of("running"), claim(fixture));
            insert(fixture, "gateway", BACKUP, SCHEDULER, "02:00:00", device(fixture));
            insert(fixture, "export", MDS, MDS_SCHEDULER, "02:30:00", server);

            assertEquals(Optional.of("gateway"), claim(fixture), "the export waits while its server has an active job");
            assertEquals(Optional.empty(), claim(fixture));
            finish(fixture, "running");
            assertEquals(Optional.of("export"), claim(fixture));
        }
    }

    private static String gateway(int index) {
        return "gateway-" + String.format("%02d", index);
    }

    private static Instant at(String time) {
        return LocalDateTime.parse("2026-12-24T" + time).atZone(JobWindowPolicy.ZONE_ID).toInstant();
    }

    private static AuditedTransactionBoundary audited(Ui2PostgresFixture fixture) {
        return new AuditedTransactionBoundary(new JooqTransactionBoundary(
                DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    private static String device(Ui2PostgresFixture fixture) throws Exception {
        try (var connection = fixture.appConnection()) {
            return Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
        }
    }

    private static void insert(Ui2PostgresFixture fixture, String id, String type, String actor, String time,
            String device) {
        String actionClass = type.endsWith("_failover") ? "operational-state-change" : "read";
        audited(fixture).inTransaction(Ui2Rows.ACTOR, "fixture.job", db -> db.execute(
                "insert into jobs(job_id, job_type, capability_id, target_device_id, target_kind, "
                        + "submitted_by_actor_fingerprint, submitted_at, idempotency_key, action_class, state) "
                        + "values ({0}, {1}, {1}, {2}, 'device', {3}, {4}, {0}, {5}, 'REQUESTED')",
                id, type, device, actor, Timestamp.from(at(time)), actionClass));
    }

    private static Optional<String> claim(Ui2PostgresFixture fixture) {
        var open = LocalDateTime.parse("2000-01-01T00:00:00").atOffset(ZoneOffset.UTC);
        var close = LocalDateTime.parse("2999-01-01T00:00:00").atOffset(ZoneOffset.UTC);
        String eligible = String.join(",", BACKUP, MDS, "cp_discovery_enumerate", "cp_configuration_collect",
                "cp_inventory_collect", "diagnostic_read", "cp_cluster_failover");
        return audited(fixture).inTransaction(Ui2Rows.ACTOR, "fixture.claim", db -> db
                .fetch(ClaimStatementText.SQL, "general-first", "600", eligible, close, open, close,
                        String.join(",", ScheduledBackupWindowPolicy.FLEET_JOB_TYPES), SCHEDULER, MDS_SCHEDULER, MDS,
                        close, close)
                .stream().findFirst().map(row -> row.get("job_id", String.class)));
    }

    private static void finish(Ui2PostgresFixture fixture, String jobId) {
        audited(fixture).inTransaction(Ui2Rows.ACTOR, "fixture.finish",
                db -> db.execute("update jobs set state = 'COMPLETED' where job_id = {0}", jobId));
    }
}
