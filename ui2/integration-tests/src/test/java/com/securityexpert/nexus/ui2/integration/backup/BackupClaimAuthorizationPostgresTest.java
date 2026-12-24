package com.securityexpert.nexus.ui2.integration.backup;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorizationRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqBackupJobAuthorizationRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.platform.LocalPrincipalFingerprint;
import com.securityexpert.nexus.ui2.platform.RoleToken;

/**
 * BK-12 / BW-4 against PostgreSQL: the facts commit with the job, never change, and the standing function answers
 * from the live bindings and identities -- also for the backup worker's own role, which may read neither.
 */
class BackupClaimAuthorizationPostgresTest {

    private static <T> T mutate(Ui2PostgresFixture fixture, Function<DSLContext, T> work) {
        return new AuditedTransactionBoundary(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)))
                .inTransaction(Ui2Rows.ACTOR, "synthetic_backup_authorization_test", work);
    }

    private static String identity(Ui2PostgresFixture fixture, String id) {
        mutate(fixture, dsl -> dsl.execute("insert into local_credentials(local_identity_id,local_identity_name,verifier,salt,"
                + "algorithm_id,memory_cost_kib,time_cost,parallelism,enabled,created_by_actor_fingerprint,password_set_at) "
                + "values({0},{1},decode('00','hex'),decode('00','hex'),'argon2id',1,1,1,true,{2},now())", id, "synthetic-" + id,
                Ui2Rows.ACTOR));
        return LocalPrincipalFingerprint.forLocalIdentity(id);
    }

    private static String binding(Ui2PostgresFixture fixture, String role) {
        String id = UUID.randomUUID().toString();
        mutate(fixture, dsl -> dsl.execute("insert into role_bindings(binding_id,role_token,group_reference_encrypted,"
                + "group_reference_key_id,created_by_actor_fingerprint) values({0},{1},decode('00','hex'),'synthetic-key',{2})",
                id, role, Ui2Rows.ACTOR));
        return id;
    }

    @Test
    void theFactsCommitWithTheJobStayUnchangedAndAreJudgedFromLiveBindings() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("backup_claim_authorization")) {
            var boundary = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var jobs = new JooqJobRecordDao(boundary, JobWindowTestPolicy.PERMISSIVE);
            var repository = new JooqBackupJobAuthorizationRepository(boundary);
            String device;
            try (var connection = fixture.appConnection()) {
                device = Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
            }
            String actor = identity(fixture, "backup-admin-a");
            String held = binding(fixture, RoleToken.BACKUP_ADMIN);
            String otherRole = binding(fixture, RoleToken.REPLAY_VIEWER);

            String jobId = "job-" + UUID.randomUUID();
            assertEquals(Optional.of(jobId), jobs.insertRequestedIfAbsent(jobId, "key-" + jobId, "pan_device_state_backup",
                    device, "recovery-write", "pan_device_state_backup", actor, "synthetic_backup_request",
                    BackupJobAuthorization.person("synthetic change window", "ui2_local", held)));
            assertEquals(Optional.of(new BackupJobAuthorizationRepository.Recorded("PERSON", actor, "ui2_local", held)),
                    repository.find(jobId));
            assertEquals(Optional.empty(), repository.find("job-without-facts"));
            assertThrows(RuntimeException.class, () -> mutate(fixture, dsl ->
                    dsl.execute("update backup_job_authorization set binding_id=null where job_id={0}", jobId)));
            assertThrows(RuntimeException.class, () -> mutate(fixture, dsl ->
                    dsl.execute("delete from backup_job_authorization where job_id={0}", jobId)));
            try (Connection connection = fixture.appConnection()) {
                assertTrue(Ui2Rows.countAuditRows(connection, "backup_job_authorization", jobId) >= 1);
            }

            assertEquals("HELD", repository.requesterStanding(actor, "ui2_local", held));
            assertEquals("ROLE_NOT_HELD", repository.requesterStanding(actor, "ui2_local", otherRole));
            assertEquals("NOT_RECORDED", repository.requesterStanding(actor, null, null));
            assertWorkerRolesMayAsk(fixture, actor, held, jobId);

            mutate(fixture, dsl -> dsl.execute("update local_credentials set enabled=false where local_identity_id={0}",
                    "backup-admin-a"));
            assertEquals("IDENTITY_DISABLED", repository.requesterStanding(actor, "ui2_local", held));
            mutate(fixture, dsl -> dsl.execute("update local_credentials set enabled=true where local_identity_id={0}",
                    "backup-admin-a"));
            mutate(fixture, dsl -> dsl.execute("update role_bindings set revoked_at=now(),revoked_by_actor_fingerprint={1} "
                    + "where binding_id={0}", held, Ui2Rows.ACTOR));
            assertEquals("ROLE_NOT_HELD", repository.requesterStanding(actor, "ui2_local", held));
        }
    }

    private static void assertWorkerRolesMayAsk(Ui2PostgresFixture fixture, String actor, String binding, String jobId)
            throws SQLException {
        try (Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement()) {
            for (String role : new String[] {"ui2_backup", "ui2_worker_general"}) {
                statement.execute("SET ROLE " + role);
                try (var rows = statement.executeQuery("select ui2_backup_requester_standing('" + actor + "','ui2_local','"
                        + binding + "') from backup_job_authorization where job_id='" + jobId + "'")) {
                    assertTrue(rows.next(), role);
                    assertEquals("HELD", rows.getString(1), role);
                } finally {
                    statement.execute("RESET ROLE");
                }
            }
        }
    }
}
