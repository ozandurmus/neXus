package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChunkGarbageCollector;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyUnitCheckpointCleanup;

/** PO 2026-12-28: the checkpoints of jobs that ended more than 7 days ago go; every other checkpoint stays. */
class PolicyUnitCheckpointCleanupTest {

    private static final List<String> ENDED = List.of("COMPLETED", "FAILED", "REJECTED", "CANCELLED", "RECONCILED");
    private static final List<String> OTHER = List.of("REQUESTED", "OUTCOME_UNKNOWN");

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.create("policy_checkpoint_cleanup");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        for (String job : List.of("ck-completed", "ck-failed", "ck-rejected", "ck-cancelled", "ck-reconciled",
                "ck-requested", "ck-outcome_unknown", "ck-young", "ck-unfinished", "ck-running")) {
            new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE).insertRequestedIfAbsentForRun(job, "key-" + job,
                    "cp_policy_collect", "run-" + job, "read", "cp_policy_collect", "synthetic-actor", "policy_collect")
                    .orElseThrow();
        }
    }

    @AfterAll
    static void close() {
        if (fixture != null) fixture.close();
    }

    @BeforeEach
    void empty() {
        sql("delete from policy_unit_checkpoint");
        sql("update jobs set state = 'REQUESTED', finished_at = null where job_id like 'ck-%'");
    }

    private static PolicyUnitCheckpointCleanup cleanup(int batchRows, int maxBatches) {
        return new PolicyUnitCheckpointCleanup(tx, new PolicyChunkGarbageCollector.Settings(
                PolicyChunkGarbageCollector.MIN_SAFETY_AGE, batchRows, maxBatches, Duration.ZERO, Duration.ofSeconds(30)),
                ENDED);
    }

    @Test
    void onlyRowsOfJobsEndedMoreThanSevenDaysAgoGo() {
        for (String state : ENDED) job("ck-" + state.toLowerCase(), state, "now() - interval '8 days'");
        for (String state : OTHER) job("ck-" + state.toLowerCase(), state, "now() - interval '8 days'");
        job("ck-young", "COMPLETED", "now() - interval '6 days'");
        job("ck-unfinished", "FAILED", "null");
        for (String state : ENDED) checkpoints("ck-" + state.toLowerCase(), 2);
        for (String state : OTHER) checkpoints("ck-" + state.toLowerCase(), 1);
        checkpoints("ck-young", 1);
        checkpoints("ck-unfinished", 1);
        long audited = auditRows();

        var run = cleanup(5_000, 10).runOnce();

        assertEquals(10, run.deleted());
        assertEquals(List.of("ck-outcome_unknown", "ck-requested", "ck-unfinished", "ck-young"), jobsWithCheckpoints());
        assertEquals(audited, auditRows(), "a removed checkpoint, and so its snapshot, is not copied into audit_log");
        assertEquals(0, cleanup(5_000, 10).runOnce().deleted());
    }

    @Test
    void aRowWhoseJobIsMissingStays() throws SQLException {
        // The foreign key forbids such a row; it is dropped in this per-class database to prove the statement keeps it.
        try (Connection admin = fixture.adminDatabaseConnection(); Statement statement = admin.createStatement()) {
            statement.execute("alter table policy_unit_checkpoint drop constraint if exists policy_unit_checkpoint_job_id_fkey");
        }
        checkpoints("ck-no-such-job", 1);

        assertEquals(0, cleanup(5_000, 10).runOnce().deleted());
        assertEquals(List.of("ck-no-such-job"), jobsWithCheckpoints());
    }

    @Test
    void aRunDeletesAtMostAThousandRowsPerBatchAndABoundedNumberOfBatches() {
        job("ck-completed", "COMPLETED", "now() - interval '8 days'");
        checkpoints("ck-completed", 2_005);

        var first = cleanup(5_000, 1).runOnce();
        assertEquals(1, first.batches());
        assertEquals(PolicyUnitCheckpointCleanup.MAX_BATCH_ROWS, first.deleted());

        var second = cleanup(5_000, 10).runOnce();
        assertEquals(2, second.batches(), "a short batch ends the run");
        assertEquals(1_005, second.deleted());
        assertEquals(List.of(), jobsWithCheckpoints());
    }

    @Test
    void aRunningPolicyCollectionSkipsTheRun() {
        job("ck-completed", "COMPLETED", "now() - interval '8 days'");
        checkpoints("ck-completed", 1);
        sql("update jobs set state = 'EXECUTING', lease_epoch = 1, lease_expires_at = now() + interval '1 hour' "
                + "where job_id = 'ck-running'");

        var run = cleanup(5_000, 10).runOnce();

        assertTrue(run.skipped());
        assertEquals(List.of("ck-completed"), jobsWithCheckpoints());
    }

    // ------------------------------------------------------------------ helpers

    private static void sql(String statement) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(statement));
    }

    private static void job(String job, String state, String finishedAt) {
        sql("update jobs set state = '" + state + "', finished_at = " + finishedAt + " where job_id = '" + job + "'");
    }

    private static void checkpoints(String job, int count) {
        sql("insert into policy_unit_checkpoint(job_id, unit_ref, source_version, snapshot, complete) "
                + "select '" + job + "', 'unit-' || n, 'v1', '{}'::jsonb, true from generate_series(1, " + count + ") n");
    }

    private static List<String> jobsWithCheckpoints() {
        return tx.inTransaction(db -> db.fetch("select distinct job_id collate \"C\" as job_id from policy_unit_checkpoint "
                + "order by 1").getValues(0, String.class));
    }

    private static long auditRows() {
        try (Connection admin = fixture.adminDatabaseConnection(); Statement statement = admin.createStatement();
                var result = statement.executeQuery("select count(*) from audit_log")) {
            result.next();
            return result.getLong(1);
        } catch (SQLException failure) {
            throw new IllegalStateException(failure);
        }
    }
}
