package com.securityexpert.nexus.ui2.integration.collection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.Statement;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.CollectionEngineRows;
import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.jobs.executor.JobReconciler;
import com.securityexpert.nexus.ui2.jobs.lease.PersistenceJobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * Every half-done write is found after a crash: the real {@link JobReconciler} and the real expiry queries against a
 * real PostgreSQL, over the durable rows a dead worker leaves behind. A write is an attempt of a non-read action class
 * whose mutation boundary was crossed.
 */
class HalfDoneWriteExpiryTest {

    private static final String WRITE = ActionClass.CLASS_1_RECOVERY_WRITE.id();
    private static final String READ = ActionClass.CLASS_0_READ.id();
    private static final String PLAIN = "cp_inventory_collect";
    private static final String FAILOVER = "cp_cluster_failover";

    private static Ui2PostgresFixture fixture;
    private static JobReconciler reconciler;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("half_done_write_expiry");
        var boundary = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        reconciler = new JobReconciler(
                new PersistenceJobLeaseRepository(new JooqJobLeaseDao(boundary, JobWindowTestPolicy.PERMISSIVE)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    @Test
    void allWritesAnsweredThenWorkerDiedEndsFailedAndIsNeverRequeued() throws Exception {
        String job = deadJob(PLAIN, false);
        attempt(job, WRITE, true);
        attempt(job, READ, true);

        reconciler.reconcileOnce();
        reconciler.reconcileOnce();

        assertEquals("FAILED", state(job));
        assertTrue(reason(job).startsWith("stopped_partway:"), reason(job));
    }

    @Test
    void cancelledWithAnUnansweredWriteEndsOutcomeUnknown() throws Exception {
        String job = deadJob(PLAIN, true);
        attempt(job, WRITE, false);

        reconciler.reconcileOnce();

        assertEquals("OUTCOME_UNKNOWN", state(job));
    }

    @Test
    void jobsWithoutAnUnansweredOrAnsweredWriteAreAsBefore() throws Exception {
        String cancelledAnswered = deadJob(PLAIN, true);
        attempt(cancelledAnswered, WRITE, true);
        String cancelledRead = deadJob(PLAIN, true);
        attempt(cancelledRead, READ, false);
        String answeredReads = deadJob(PLAIN, false);
        attempt(answeredReads, READ, true);

        reconciler.reconcileOnce();

        assertEquals("CANCELLED", state(cancelledAnswered));
        assertEquals("CANCELLED", state(cancelledRead));
        assertEquals("EXECUTING", state(answeredReads));
    }

    @Test
    void failoverJobsAreAsBefore() throws Exception {
        String answered = deadJob(FAILOVER, false);
        attempt(answered, WRITE, true);
        String cancelled = deadJob(FAILOVER, true);
        attempt(cancelled, WRITE, false);

        reconciler.reconcileOnce();

        assertEquals("EXECUTING", state(answered));
        assertEquals("CANCELLED", state(cancelled));
    }

    /** An {@code EXECUTING} job whose lease has expired, as a dead worker leaves it. */
    private static String deadJob(String capability, boolean cancelRequested) throws Exception {
        try (Connection db = fixture.appConnection()) {
            String device = Ui2Rows.insertDevice(db, Ui2Rows.insertCredentialReference(db), "ENROLLED");
            String job = CollectionEngineRows.insertJobWithCapability(db, device, capability);
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute("update jobs set state = 'EXECUTING', lease_worker_id = 'general-worker-a', "
                        + "lease_epoch = 1, lease_expires_at = now() - interval '1 minute', cancel_requested = "
                        + cancelRequested + " where job_id = '" + job + "'");
            }
            db.commit();
            return job;
        }
    }

    private static void attempt(String job, String actionClass, boolean answered) throws Exception {
        try (Connection db = fixture.appConnection()) {
            CollectionEngineRows.insertJobStepAttempt(db, job, 1L, actionClass, true, answered);
        }
    }

    private static String state(String job) throws Exception {
        try (Connection db = fixture.appConnection()) {
            return CollectionEngineRows.jobState(db, job);
        }
    }

    private static String reason(String job) throws Exception {
        try (Connection db = fixture.appConnection();
                var rows = db.createStatement().executeQuery(
                        "select coalesce(terminal_reason, '') from jobs where job_id = '" + job + "'")) {
            rows.next();
            return rows.getString(1);
        }
    }
}
