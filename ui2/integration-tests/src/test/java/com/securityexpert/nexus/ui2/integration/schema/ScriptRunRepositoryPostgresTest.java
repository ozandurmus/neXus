package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.jooq.SQLDialect;
import org.jooq.exception.DataAccessException;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.script.JooqScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository.RunLease;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ScriptExecutionJob;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Real-PostgreSQL proof of the run side of {@link JooqScriptRepository} (V258): admission and the scheduled-slot fence
 * (also under concurrency), dispatch epochs, run completion and its closed-set constraints, the last-finished and
 * newest-first reads, the 30-day output retention, the broker-availability read and the audit rows
 * ({@code SCRIPT_EXECUTION_CONTRACT.md} sections 3.3 and 3.4). {@code ScriptExecutionSchemaTest} already proves one
 * happy path (one admission, one duplicate slot, epoch 1 and a repeat of it, one completion, one retention clear); this
 * class covers the rest. One database for the class, one script per test, so the tests are order-independent; the
 * retention test uses its own early dates because the retention reads are not scoped to a script.
 */
class ScriptRunRepositoryPostgresTest {

    private static final String RUNNER_ACTOR = "system:script_runner";
    private static final String SCHEDULER_ACTOR = "system:script_scheduler";
    private static final String RETENTION_ACTOR = "system:script_retention";
    private static final String RUN_ACTION = "script_run";
    private static final String SHA = "d".repeat(64);
    private static final Instant BASE = Instant.parse("2026-11-20T10:00:00Z");

    private static Ui2PostgresFixture fixture;
    private static JooqScriptRepository repo;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("script_run_repository");
        repo = newRepo();
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static JooqScriptRepository newRepo() {
        return new JooqScriptRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    // ------------------------------------------------------------------ seeding helpers

    /** A script at version 1 with the three declared lists the run copies; {@code enabled} as given. */
    private static String createScript(String suffix, boolean enabled) {
        String id = "script-run-" + suffix;
        ScriptRecord script = new ScriptRecord(
                id, "nightly-audit-" + suffix, "sh", 1, enabled, Optional.empty(), 300,
                List.of("192.0.2.10:443"), List.of("dev-1"), List.of("cred-ref-1"),
                "syslog", "role:operator", Ui2Rows.ACTOR, BASE, BASE);
        ScriptVersionRecord version = new ScriptVersionRecord(
                id, 1, SHA, 42L, "script_body/" + id + "/" + SHA + ".enc", "key-1", new byte[32],
                List.of(), List.of("cred-ref-1"), List.of("dev-1"), Ui2Rows.ACTOR, BASE);
        repo.create(script, version, Ui2Rows.ACTOR, ActionRegistry.SCRIPT_WRITE);
        return id;
    }

    private static Optional<ScriptRunRecord> admitManual(String jobId, String scriptId, Instant requestedAt) {
        return repo.admitRun(jobId, scriptId, 1, "MANUAL", Optional.empty(), "role:operator",
                List.of("192.0.2.10:443"), List.of("dev-1"), List.of("cred-ref-1"), requestedAt,
                Ui2Rows.ACTOR, RUN_ACTION);
    }

    private static Optional<ScriptRunRecord> admitScheduled(String jobId, String scriptId, Instant slot,
            Instant requestedAt) {
        return newRepo().admitRun(jobId, scriptId, 1, "SCHEDULED", Optional.of(slot), "role:operator",
                List.of("192.0.2.10:443"), List.of("dev-1"), List.of("cred-ref-1"), requestedAt,
                SCHEDULER_ACTOR, RUN_ACTION);
    }

    private static boolean dispatch(String jobId, long epoch, Instant at) {
        return repo.beginDispatch(jobId, epoch, "sess-" + epoch, List.of("cred-ref-1"), at, RUNNER_ACTOR);
    }

    private static boolean complete(String jobId, String state, String outcome, Instant finishedAt,
            Optional<String> tail, Optional<String> artefactRef, byte[] wrappedKey) {
        return repo.completeRun(jobId, state, outcome, finishedAt, 3000L, "COMPLETED".equals(state) ? 0 : 2,
                12, 3, false, true, artefactRef,
                artefactRef.map(r -> "key-1"), wrappedKey, artefactRef.map(r -> SHA), artefactRef.map(r -> 15L),
                tail, List.of("dev-1"), List.of("cred-ref-1"), Optional.empty(), RUNNER_ACTOR);
    }

    /** Runs one statement as a committed, audited transaction on a plain JDBC connection (the migrate role). */
    private static void jdbc(String sql, Object... params) throws SQLException {
        try (Connection c = fixture.migrateConnection()) {
            c.setAutoCommit(false);
            Ui2Rows.setAuditContext(c, Ui2Rows.ACTOR, "harness.seed");
            try (PreparedStatement ps = c.prepareStatement(sql)) {
                for (int i = 0; i < params.length; i++) {
                    ps.setObject(i + 1, params[i] instanceof Instant t ? Timestamp.from(t) : params[i]);
                }
                ps.executeUpdate();
            }
            c.commit();
        }
    }

    private static long count(String sql) throws SQLException {
        try (Connection c = fixture.migrateConnection()) {
            return Ui2Rows.count(c, sql);
        }
    }

    private static String lit(String s) {
        return "'" + s.replace("'", "''") + "'";
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    /** Asserts the exception chain holds a SQLException with the given SQLState (23514 = check_violation). */
    private static void assertSqlState(String state, Throwable thrown) {
        for (Throwable t = thrown; t != null; t = t.getCause()) {
            if (t instanceof SQLException e && state.equals(e.getSQLState())) {
                return;
            }
        }
        throw new AssertionError("no SQLException with SQLState " + state + " in " + thrown, thrown);
    }

    // ------------------------------------------------------------------ 1. admission

    @Test
    void manualAdmissionWritesOneJobRowAndOneRequestedRunAndRefusesTheSameJobIdTwice() throws SQLException {
        String scriptId = createScript("adm", false);
        String jobId = "job-adm-1";

        ScriptRunRecord run = admitManual(jobId, scriptId, BASE.plusSeconds(5)).orElseThrow();
        assertEquals("REQUESTED", run.state());
        assertEquals("MANUAL", run.triggerKind());
        assertEquals("role:operator", run.runAs());
        assertEquals(Ui2Rows.ACTOR, run.requestedBy());
        assertEquals(List.of("192.0.2.10:443"), run.egressDeclared());
        assertEquals(List.of("dev-1"), run.egressDeviceTargets());
        assertEquals(List.of("cred-ref-1"), run.credentialRefsUsed());
        assertTrue(run.scheduledSlot().isEmpty());

        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
            ResultSet job = st.executeQuery("SELECT job_type, capability_id, target_kind, target_ref, "
                    + "target_device_id, state, idempotency_key, action_class, submitted_by_actor_fingerprint "
                    + "FROM jobs WHERE job_id = " + lit(jobId));
            assertTrue(job.next());
            assertEquals(ScriptExecutionJob.CAPABILITY, job.getString("job_type"));
            assertEquals(ScriptExecutionJob.CAPABILITY, job.getString("capability_id"));
            assertEquals(ScriptExecutionJob.TARGET_KIND, job.getString("target_kind"));
            assertEquals(scriptId + "@1", job.getString("target_ref"));
            assertNull(job.getString("target_device_id"));
            assertEquals("REQUESTED", job.getString("state"));
            assertEquals("script_run:" + jobId, job.getString("idempotency_key"));
            assertEquals("read", job.getString("action_class"));
            assertEquals(Ui2Rows.ACTOR, job.getString("submitted_by_actor_fingerprint"));

            ResultSet row = st.executeQuery("SELECT script_id, version, state, trigger_kind, scheduled_slot, run_as, "
                    + "requested_by, egress_declared, egress_device_targets, credential_refs_used, outcome, "
                    + "started_at, finished_at, dispatch_epoch FROM script_run WHERE job_id = " + lit(jobId));
            assertTrue(row.next());
            assertEquals(scriptId, row.getString("script_id"));
            assertEquals(1, row.getInt("version"));
            assertEquals("REQUESTED", row.getString("state"));
            assertEquals("MANUAL", row.getString("trigger_kind"));
            assertNull(row.getTimestamp("scheduled_slot"));
            assertEquals("role:operator", row.getString("run_as"));
            assertEquals(Ui2Rows.ACTOR, row.getString("requested_by"));
            assertArrayEquals(new String[] {"192.0.2.10:443"}, (String[]) row.getArray("egress_declared").getArray());
            assertArrayEquals(new String[] {"dev-1"}, (String[]) row.getArray("egress_device_targets").getArray());
            assertArrayEquals(new String[] {"cred-ref-1"}, (String[]) row.getArray("credential_refs_used").getArray());
            assertNull(row.getString("outcome"));
            assertNull(row.getTimestamp("started_at"));
            assertNull(row.getTimestamp("finished_at"));
            assertNull(row.getObject("dispatch_epoch"));
        }

        // The jobs primary key refuses the same job id; the whole admission rolls back (no second row, run untouched).
        DataAccessException refused = assertThrows(DataAccessException.class,
                () -> admitManual(jobId, scriptId, BASE.plusSeconds(6)));
        assertSqlState("23505", refused);
        assertEquals(1, count("SELECT count(*) FROM jobs WHERE job_id = " + lit(jobId)));
        assertEquals(1, count("SELECT count(*) FROM script_run WHERE job_id = " + lit(jobId)));
        assertEquals(BASE.plusSeconds(5), repo.findRunByJobId(jobId).orElseThrow().requestedAt());
    }

    // ------------------------------------------------------------------ 2. slot fence

    @Test
    void slotFenceAdmitsEachSlotOnceAndRefusesOlderSlotsAndDisabledScripts() throws SQLException {
        String scriptId = createScript("fence", true);
        Instant t0 = Instant.parse("2026-11-20T02:00:00Z");
        Instant t1 = Instant.parse("2026-11-21T02:00:00Z");
        Instant t2 = Instant.parse("2026-11-22T02:00:00Z");
        assertTrue(repo.findLastScheduledSlot(scriptId).isEmpty());

        ScriptRunRecord first = admitScheduled("job-fence-1", scriptId, t1, t1.plusSeconds(1)).orElseThrow();
        assertEquals("SCHEDULED", first.triggerKind());
        assertEquals(Optional.of(t1), first.scheduledSlot());
        assertEquals(Optional.of(t1), repo.findLastScheduledSlot(scriptId));
        assertEquals("script_schedule:" + scriptId + ":" + t1, idempotencyKey("job-fence-1"));
        assertEquals(1, count("SELECT count(*) FROM jobs WHERE target_ref = " + lit(scriptId + "@1")));

        // The same slot again and an older slot are fenced: empty, and no job or run row is left behind.
        assertTrue(admitScheduled("job-fence-dup", scriptId, t1, t1.plusSeconds(2)).isEmpty());
        assertTrue(admitScheduled("job-fence-old", scriptId, t0, t1.plusSeconds(3)).isEmpty());
        assertEquals(0, count("SELECT count(*) FROM jobs WHERE job_id IN ('job-fence-dup', 'job-fence-old')"));
        assertEquals(0, count("SELECT count(*) FROM script_run WHERE job_id IN ('job-fence-dup', 'job-fence-old')"));
        assertEquals(Optional.of(t1), repo.findLastScheduledSlot(scriptId));

        // A newer slot is admitted and moves the fence.
        assertTrue(admitScheduled("job-fence-2", scriptId, t2, t2.plusSeconds(1)).isPresent());
        assertEquals(Optional.of(t2), repo.findLastScheduledSlot(scriptId));
        assertEquals(2, count("SELECT count(*) FROM script_run WHERE script_id = " + lit(scriptId)));

        // A disabled script is never admitted on a schedule, whatever the slot.
        String disabledId = createScript("fence-off", false);
        assertTrue(admitScheduled("job-fence-off", disabledId, t2, t2.plusSeconds(1)).isEmpty());
        assertTrue(repo.findLastScheduledSlot(disabledId).isEmpty());
        assertEquals(0, count("SELECT count(*) FROM jobs WHERE job_id = 'job-fence-off'"));
    }

    @Test
    void twoConnectionsClaimingTheSameNewSlotAtOnceAdmitExactlyOneRun() throws Exception {
        String scriptId = createScript("race", true);
        Instant slot = Instant.parse("2026-11-23T02:00:00Z");
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch go = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<Optional<ScriptRunRecord>>> results = new ArrayList<>();
            for (int i = 1; i <= 2; i++) {
                String jobId = "job-race-" + i;
                Callable<Optional<ScriptRunRecord>> claim = () -> {
                    ready.countDown();
                    assertTrue(go.await(30, TimeUnit.SECONDS));
                    return admitScheduled(jobId, scriptId, slot, slot.plusSeconds(1));
                };
                results.add(pool.submit(claim));
            }
            assertTrue(ready.await(30, TimeUnit.SECONDS));
            go.countDown();
            int admitted = 0;
            for (Future<Optional<ScriptRunRecord>> f : results) {
                if (f.get(60, TimeUnit.SECONDS).isPresent()) {
                    admitted++;
                }
            }
            assertEquals(1, admitted, "exactly one of two concurrent claims of one slot is admitted");
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, count("SELECT count(*) FROM jobs WHERE idempotency_key = "
                + lit("script_schedule:" + scriptId + ":" + slot)));
        assertEquals(1, count("SELECT count(*) FROM script_run WHERE script_id = " + lit(scriptId)));
        assertEquals(Optional.of(slot), repo.findLastScheduledSlot(scriptId));
    }

    private static String idempotencyKey(String jobId) throws SQLException {
        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
            ResultSet rs = st.executeQuery("SELECT idempotency_key FROM jobs WHERE job_id = " + lit(jobId));
            assertTrue(rs.next());
            return rs.getString(1);
        }
    }

    // ------------------------------------------------------------------ 3. dispatch epochs and the run lease

    @Test
    void beginDispatchMovesRequestedToRunningPerEpochAndNeverOnAFinishedRun() throws SQLException {
        String scriptId = createScript("disp", false);
        String jobId = "job-disp-1";
        admitManual(jobId, scriptId, BASE.plusSeconds(1)).orElseThrow();

        assertTrue(repo.beginDispatch(jobId, 1L, "sess-a", List.of("cred-ref-1"), BASE.plusSeconds(2), RUNNER_ACTOR));
        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
            ResultSet rs = st.executeQuery("SELECT state, session_id, dispatch_epoch, started_at, credential_refs_used "
                    + "FROM script_run WHERE job_id = " + lit(jobId));
            assertTrue(rs.next());
            assertEquals("RUNNING", rs.getString("state"));
            assertEquals("sess-a", rs.getString("session_id"));
            assertEquals(1L, rs.getLong("dispatch_epoch"));
            assertEquals(BASE.plusSeconds(2), instant(rs.getTimestamp("started_at")));
            assertArrayEquals(new String[] {"cred-ref-1"}, (String[]) rs.getArray("credential_refs_used").getArray());
        }

        // The same epoch never dispatches twice, and a lower one is no newer; the row keeps epoch 1 and its session.
        assertFalse(repo.beginDispatch(jobId, 1L, "sess-b", List.of(), BASE.plusSeconds(3), RUNNER_ACTOR));
        assertFalse(repo.beginDispatch(jobId, 0L, "sess-b", List.of(), BASE.plusSeconds(3), RUNNER_ACTOR));
        assertEquals(Optional.of("sess-a"), repo.findRunByJobId(jobId).orElseThrow().sessionId());

        // A higher epoch (a re-claimed lease) dispatches again, still RUNNING, with the new session.
        assertTrue(repo.beginDispatch(jobId, 2L, "sess-c", List.of("cred-ref-1"), BASE.plusSeconds(4), RUNNER_ACTOR));
        ScriptRunRecord epoch2 = repo.findRunByJobId(jobId).orElseThrow();
        assertEquals("RUNNING", epoch2.state());
        assertEquals(Optional.of("sess-c"), epoch2.sessionId());
        assertEquals(Optional.of(BASE.plusSeconds(4)), epoch2.startedAt());
        assertEquals(2L, count("SELECT dispatch_epoch FROM script_run WHERE job_id = " + lit(jobId)));

        // A finished run is never dispatched again, even at a higher epoch.
        assertTrue(complete(jobId, "COMPLETED", "SUCCESS", BASE.plusSeconds(10), Optional.of("ok"), Optional.empty(),
                null));
        assertFalse(repo.beginDispatch(jobId, 3L, "sess-d", List.of(), BASE.plusSeconds(11), RUNNER_ACTOR));
        ScriptRunRecord done = repo.findRunByJobId(jobId).orElseThrow();
        assertEquals("COMPLETED", done.state());
        assertEquals(Optional.of("sess-c"), done.sessionId());
        assertEquals(2L, count("SELECT dispatch_epoch FROM script_run WHERE job_id = " + lit(jobId)));

        // An unknown job id updates nothing.
        assertFalse(repo.beginDispatch("job-disp-none", 1L, "sess-x", List.of(), BASE, RUNNER_ACTOR));
    }

    @Test
    void findRunLeaseJoinsTheJobLeaseColumnsToTheRunStateAndDispatchEpoch() throws SQLException {
        String scriptId = createScript("lease", false);
        String jobId = "job-lease-1";
        admitManual(jobId, scriptId, BASE.plusSeconds(1)).orElseThrow();

        // Before any claim: lease_epoch is its default 0, no worker, no dispatch yet.
        RunLease fresh = repo.findRunLease(jobId).orElseThrow();
        assertEquals(jobId, fresh.jobId());
        assertEquals("REQUESTED", fresh.jobState());
        assertEquals(0L, fresh.leaseEpoch());
        assertNull(fresh.leaseWorkerId());
        assertEquals("REQUESTED", fresh.runState());
        assertTrue(fresh.dispatchEpoch().isEmpty());
        assertTrue(fresh.sessionId().isEmpty());

        // The broker claim as plain JDBC: lease columns and state CLAIMED (module row has no owner yet, so the fence
        // admits the claim for worker ids of the script_runner role).
        String worker = "script_runner-int-1";
        jdbc("UPDATE jobs SET state = 'CLAIMED', lease_worker_id = ?, lease_epoch = 3, "
                + "lease_expires_at = now() + interval '60 seconds' WHERE job_id = ?", worker, jobId);
        assertTrue(dispatch(jobId, 3L, BASE.plusSeconds(2)));

        RunLease claimed = repo.findRunLease(jobId).orElseThrow();
        assertEquals("CLAIMED", claimed.jobState());
        assertEquals(3L, claimed.leaseEpoch());
        assertEquals(worker, claimed.leaseWorkerId());
        assertEquals("RUNNING", claimed.runState());
        assertEquals(Optional.of(3L), claimed.dispatchEpoch());
        assertEquals(Optional.of("sess-3"), claimed.sessionId());

        assertTrue(repo.findRunLease("job-lease-none").isEmpty());
        assertTrue(repo.findRunLease(" ").isEmpty());
        assertTrue(repo.findRunLease(null).isEmpty());
    }

    // ------------------------------------------------------------------ 4. completion

    @Test
    void completeRunClosesARunningRunOnceAndASecondCallChangesNothing() throws SQLException {
        String scriptId = createScript("done", false);
        String jobId = "job-done-1";
        admitManual(jobId, scriptId, BASE.plusSeconds(1)).orElseThrow();
        assertTrue(dispatch(jobId, 1L, BASE.plusSeconds(2)));
        byte[] wrapped = new byte[32];
        wrapped[0] = 7;
        Instant finished = BASE.plusSeconds(20);

        assertTrue(repo.completeRun(jobId, "FAILED", "FAILURE", finished, 18000L, 2, 120, 30, true, false,
                Optional.of("script_output/" + scriptId + "/" + SHA + ".enc"), Optional.of("key-1"), wrapped,
                Optional.of(SHA), Optional.of(150L), Optional.of("synthetic tail"),
                List.of("dev-2"), List.of("cred-ref-2"), Optional.of("exit_code_2"), RUNNER_ACTOR));

        ScriptRunRecord stored = repo.findRunByJobId(jobId).orElseThrow();
        assertEquals("FAILED", stored.state());
        assertEquals(Optional.of("FAILURE"), stored.outcome());
        assertEquals(Optional.of(finished), stored.finishedAt());
        assertEquals(Optional.of(18000L), stored.durationMs());
        assertEquals(Optional.of(2), stored.exitCode());
        assertEquals(120, stored.stdoutBytes());
        assertEquals(30, stored.stderrBytes());
        assertTrue(stored.stdoutTruncated());
        assertFalse(stored.stderrTruncated());
        assertEquals(Optional.of("script_output/" + scriptId + "/" + SHA + ".enc"), stored.outputArtefactRef());
        assertEquals(Optional.of("key-1"), stored.outputKeyId());
        assertArrayEquals(wrapped, stored.outputWrappedDataKey());
        assertEquals(Optional.of(SHA), stored.outputSha256());
        assertEquals(Optional.of(150L), stored.outputSizeBytes());
        assertEquals(Optional.of("synthetic tail"), stored.outputTail());
        assertEquals(List.of("dev-2"), stored.egressDeviceTargets());
        assertEquals(List.of("cred-ref-2"), stored.credentialRefsUsed());
        assertEquals(List.of("192.0.2.10:443"), stored.egressDeclared(), "the declared egress is never rewritten");
        assertEquals(Optional.of("exit_code_2"), stored.failureReason());

        // A second completion (any state) finds no REQUESTED/RUNNING row: false, and the stored row is unchanged.
        assertFalse(repo.completeRun(jobId, "COMPLETED", "SUCCESS", finished.plusSeconds(5), 1L, 0, 1, 1, false, false,
                Optional.empty(), Optional.empty(), null, Optional.empty(), Optional.empty(), Optional.of("other"),
                List.of(), List.of(), Optional.empty(), RUNNER_ACTOR));
        ScriptRunRecord again = repo.findRunByJobId(jobId).orElseThrow();
        assertEquals(stored.state(), again.state());
        assertEquals(stored.outcome(), again.outcome());
        assertEquals(stored.finishedAt(), again.finishedAt());
        assertEquals(stored.durationMs(), again.durationMs());
        assertEquals(stored.exitCode(), again.exitCode());
        assertEquals(stored.stdoutBytes(), again.stdoutBytes());
        assertEquals(stored.stderrBytes(), again.stderrBytes());
        assertEquals(stored.stdoutTruncated(), again.stdoutTruncated());
        assertEquals(stored.stderrTruncated(), again.stderrTruncated());
        assertEquals(stored.outputTail(), again.outputTail());
        assertEquals(stored.egressDeviceTargets(), again.egressDeviceTargets());
        assertEquals(stored.credentialRefsUsed(), again.credentialRefsUsed());
        assertEquals(stored.failureReason(), again.failureReason());
    }

    @Test
    void completeRunAcceptsANullTailAndAnExactly4096OctetTailButRefusesOneOctetMore() throws SQLException {
        String scriptId = createScript("tail", false);
        String longId = "job-tail-long";
        admitManual(longId, scriptId, BASE.plusSeconds(1)).orElseThrow();
        assertTrue(dispatch(longId, 1L, BASE.plusSeconds(2)));

        // 4097 octets: the CHECK refuses it, the transaction rolls back and the run is still RUNNING and unfinished.
        DataAccessException refused = assertThrows(DataAccessException.class, () -> complete(longId, "COMPLETED",
                "SUCCESS", BASE.plusSeconds(5), Optional.of("x".repeat(4097)), Optional.empty(), null));
        assertSqlState("23514", refused);
        ScriptRunRecord running = repo.findRunByJobId(longId).orElseThrow();
        assertEquals("RUNNING", running.state());
        assertTrue(running.outcome().isEmpty());
        assertTrue(running.finishedAt().isEmpty());
        assertTrue(running.outputTail().isEmpty());

        // The limit is in octets, not characters: 1366 three-octet characters are 4098 octets and are refused too.
        String wide = "€".repeat(1366);
        assertEquals(4098, wide.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
        assertThrows(DataAccessException.class, () -> complete(longId, "COMPLETED", "SUCCESS", BASE.plusSeconds(5),
                Optional.of(wide), Optional.empty(), null));
        assertEquals("RUNNING", repo.findRunByJobId(longId).orElseThrow().state());

        // Exactly 4096 octets is stored whole.
        assertTrue(complete(longId, "COMPLETED", "SUCCESS", BASE.plusSeconds(6), Optional.of("y".repeat(4096)),
                Optional.empty(), null));
        assertEquals(4096, repo.findRunByJobId(longId).orElseThrow().outputTail().orElseThrow().length());

        // A NULL tail is accepted.
        String nullId = "job-tail-null";
        admitManual(nullId, scriptId, BASE.plusSeconds(10)).orElseThrow();
        assertTrue(dispatch(nullId, 1L, BASE.plusSeconds(11)));
        assertTrue(complete(nullId, "COMPLETED", "SUCCESS", BASE.plusSeconds(12), Optional.empty(), Optional.empty(),
                null));
        ScriptRunRecord nullTail = repo.findRunByJobId(nullId).orElseThrow();
        assertEquals("COMPLETED", nullTail.state());
        assertTrue(nullTail.outputTail().isEmpty());
        assertNull(nullTail.outputWrappedDataKey());
    }

    @Test
    void completeRunRefusesAnOutOfRangeByteCountAndLeavesTheRunRunning() throws SQLException {
        String scriptId = createScript("caps", false);
        String jobId = "job-caps-1";
        admitManual(jobId, scriptId, BASE.plusSeconds(1)).orElseThrow();
        assertTrue(dispatch(jobId, 1L, BASE.plusSeconds(2)));

        // The 256 KiB capture cap is a CHECK on both streams.
        assertThrows(DataAccessException.class, () -> repo.completeRun(jobId, "COMPLETED", "SUCCESS",
                BASE.plusSeconds(3), 1L, 0, ScriptExecutionJob.MAX_STREAM_BYTES + 1, 0, false, false, Optional.empty(),
                Optional.empty(), null, Optional.empty(), Optional.empty(), Optional.empty(), List.of(), List.of(),
                Optional.empty(), RUNNER_ACTOR));
        assertThrows(DataAccessException.class, () -> repo.completeRun(jobId, "COMPLETED", "SUCCESS",
                BASE.plusSeconds(3), 1L, 0, 0, ScriptExecutionJob.MAX_STREAM_BYTES + 1, false, false, Optional.empty(),
                Optional.empty(), null, Optional.empty(), Optional.empty(), Optional.empty(), List.of(), List.of(),
                Optional.empty(), RUNNER_ACTOR));
        assertEquals("RUNNING", repo.findRunByJobId(jobId).orElseThrow().state());

        // Exactly 256 KiB on both streams is stored as given, with the truncation flags.
        assertTrue(repo.completeRun(jobId, "COMPLETED", "SUCCESS", BASE.plusSeconds(4), 1L, 0,
                ScriptExecutionJob.MAX_STREAM_BYTES, ScriptExecutionJob.MAX_STREAM_BYTES, true, true, Optional.empty(),
                Optional.empty(), null, Optional.empty(), Optional.empty(), Optional.empty(), List.of(), List.of(),
                Optional.empty(), RUNNER_ACTOR));
        ScriptRunRecord stored = repo.findRunByJobId(jobId).orElseThrow();
        assertEquals(262144, stored.stdoutBytes());
        assertEquals(262144, stored.stderrBytes());
        assertTrue(stored.stdoutTruncated());
        assertTrue(stored.stderrTruncated());
    }

    // ------------------------------------------------------------------ 5. last finished run and newest-first read

    @Test
    void findLastFinishedRunReturnsTheLatestFinishedAndNeverAnUnfinishedRun() throws SQLException {
        String scriptId = createScript("last", false);
        assertTrue(repo.findLastFinishedRun(scriptId).isEmpty());
        assertTrue(repo.findLastFinishedRun(" ").isEmpty());

        // One REQUESTED, one RUNNING, two finished (the later request finishes first).
        admitManual("job-last-requested", scriptId, BASE.plusSeconds(50)).orElseThrow();
        admitManual("job-last-running", scriptId, BASE.plusSeconds(40)).orElseThrow();
        assertTrue(dispatch("job-last-running", 1L, BASE.plusSeconds(41)));
        admitManual("job-last-old", scriptId, BASE.plusSeconds(10)).orElseThrow();
        assertTrue(dispatch("job-last-old", 1L, BASE.plusSeconds(11)));
        admitManual("job-last-new", scriptId, BASE.plusSeconds(20)).orElseThrow();
        assertTrue(dispatch("job-last-new", 1L, BASE.plusSeconds(21)));
        assertTrue(complete("job-last-new", "FAILED", "FAILURE", BASE.plusSeconds(30), Optional.empty(),
                Optional.empty(), null));
        assertTrue(complete("job-last-old", "COMPLETED", "SUCCESS", BASE.plusSeconds(60), Optional.empty(),
                Optional.empty(), null));

        ScriptRunRecord last = repo.findLastFinishedRun(scriptId).orElseThrow();
        assertEquals("job-last-old", last.jobId(), "the latest finished_at wins, not the latest request");
        assertEquals("COMPLETED", last.state());
        assertEquals(Optional.of(BASE.plusSeconds(60)), last.finishedAt());

        // A still-later REQUESTED or RUNNING run never displaces it.
        admitManual("job-last-later", scriptId, BASE.plusSeconds(90)).orElseThrow();
        assertTrue(dispatch("job-last-later", 1L, BASE.plusSeconds(91)));
        assertEquals("job-last-old", repo.findLastFinishedRun(scriptId).orElseThrow().jobId());

        // Another script's finished run is not returned for this script.
        String otherId = createScript("last-other", false);
        assertTrue(repo.findLastFinishedRun(otherId).isEmpty());
    }

    @Test
    void findLastFinishedRunBreaksAFinishedAtTieByTheHigherJobId() throws SQLException {
        String scriptId = createScript("tie", false);
        Instant finished = BASE.plusSeconds(30);
        for (String jobId : List.of("job-tie-a", "job-tie-c", "job-tie-b")) {
            admitManual(jobId, scriptId, BASE.plusSeconds(1)).orElseThrow();
            assertTrue(dispatch(jobId, 1L, BASE.plusSeconds(2)));
            assertTrue(complete(jobId, "COMPLETED", "SUCCESS", finished, Optional.empty(), Optional.empty(), null));
        }
        assertEquals("job-tie-c", repo.findLastFinishedRun(scriptId).orElseThrow().jobId());
    }

    @Test
    void findRunsByScriptIdOrdersNewestRequestFirstAndHonoursTheLimit() throws SQLException {
        String scriptId = createScript("list", false);
        String otherId = createScript("list-other", false);
        admitManual("job-list-2", scriptId, BASE.plusSeconds(20)).orElseThrow();
        admitManual("job-list-1", scriptId, BASE.plusSeconds(10)).orElseThrow();
        admitManual("job-list-4", scriptId, BASE.plusSeconds(40)).orElseThrow();
        admitManual("job-list-3", scriptId, BASE.plusSeconds(30)).orElseThrow();
        // Same request instant: the higher job id comes first.
        admitManual("job-list-3b", scriptId, BASE.plusSeconds(30)).orElseThrow();
        admitManual("job-list-other", otherId, BASE.plusSeconds(99)).orElseThrow();

        assertEquals(List.of("job-list-4", "job-list-3b", "job-list-3", "job-list-2", "job-list-1"),
                repo.findRunsByScriptId(scriptId, 10).stream().map(ScriptRunRecord::jobId).toList());
        assertEquals(List.of("job-list-4", "job-list-3b"),
                repo.findRunsByScriptId(scriptId, 2).stream().map(ScriptRunRecord::jobId).toList());
        assertEquals(1, repo.findRunsByScriptId(scriptId, 1).size());
        assertTrue(repo.findRunsByScriptId(scriptId, 0).isEmpty());
        assertEquals(List.of("job-list-other"),
                repo.findRunsByScriptId(otherId, 10).stream().map(ScriptRunRecord::jobId).toList());
    }

    // ------------------------------------------------------------------ 6. retention

    /**
     * The retention reads are not scoped to a script, so this test works in early 2026 while every other test works in
     * November 2026: a cutoff of 2026-01-30 can only ever list this test's runs.
     */
    @Test
    void retentionListsOnlyFinishedRunsOlderThanTheCutoffOldestFirstAndClearsOutputKeepingTheLedgerRow()
            throws SQLException {
        String scriptId = createScript("ret", false);
        Instant now = Instant.parse("2026-03-01T00:00:00Z");
        Instant cutoff = now.minusSeconds(30L * 24 * 3600);
        Instant d31 = now.minusSeconds(31L * 24 * 3600);
        Instant d32 = now.minusSeconds(32L * 24 * 3600);
        Instant d33 = now.minusSeconds(33L * 24 * 3600);
        byte[] wrapped = new byte[32];
        wrapped[1] = 9;

        // Three runs finished 31, 32 and 33 days ago with an artefact, a wrapped key and a tail.
        for (var spec : List.of(new Object[] {"job-ret-31", d31}, new Object[] {"job-ret-33", d33},
                new Object[] {"job-ret-32", d32})) {
            String jobId = (String) spec[0];
            Instant finished = (Instant) spec[1];
            admitManual(jobId, scriptId, finished.minusSeconds(30)).orElseThrow();
            assertTrue(dispatch(jobId, 1L, finished.minusSeconds(20)));
            assertTrue(complete(jobId, "COMPLETED", "SUCCESS", finished, Optional.of("synthetic tail"),
                    Optional.of("script_output/" + scriptId + "/" + jobId + ".enc"), wrapped));
        }
        // Inside the cutoff (29 days) and exactly at the cutoff: not listed (the comparison is strict).
        for (var spec : List.of(new Object[] {"job-ret-29", now.minusSeconds(29L * 24 * 3600)},
                new Object[] {"job-ret-30", cutoff})) {
            String jobId = (String) spec[0];
            Instant finished = (Instant) spec[1];
            admitManual(jobId, scriptId, finished.minusSeconds(30)).orElseThrow();
            assertTrue(dispatch(jobId, 1L, finished.minusSeconds(20)));
            assertTrue(complete(jobId, "COMPLETED", "SUCCESS", finished, Optional.of("synthetic tail"),
                    Optional.of("script_output/" + scriptId + "/" + jobId + ".enc"), wrapped));
        }
        // An old finished run with no output at all: nothing to prune, not listed.
        admitManual("job-ret-bare", scriptId, d32.minusSeconds(30)).orElseThrow();
        assertTrue(dispatch("job-ret-bare", 1L, d32.minusSeconds(20)));
        assertTrue(complete("job-ret-bare", "FAILED", "FAILURE", d32, Optional.empty(), Optional.empty(), null));
        // An old run still RUNNING that already holds a tail: the state filter keeps it out.
        admitManual("job-ret-running", scriptId, d33.minusSeconds(30)).orElseThrow();
        assertTrue(dispatch("job-ret-running", 1L, d33.minusSeconds(20)));
        jdbc("UPDATE script_run SET output_tail = 'synthetic tail' WHERE job_id = 'job-ret-running'");

        assertEquals(List.of("job-ret-33", "job-ret-32", "job-ret-31"), listedJobIds(cutoff, 10));
        assertEquals(List.of("job-ret-33", "job-ret-32"), listedJobIds(cutoff, 2));
        assertEquals(List.of("job-ret-33"), listedJobIds(cutoff, 1));
        assertTrue(repo.findRunsWithOutputOlderThan(cutoff, 0).isEmpty());
        assertEquals(Optional.of("script_output/" + scriptId + "/job-ret-33.enc"),
                repo.findRunsWithOutputOlderThan(cutoff, 1).get(0).outputArtefactRef());

        ScriptRunRecord before = repo.findRunByJobId("job-ret-32").orElseThrow();
        assertTrue(repo.clearExpiredRunOutput("job-ret-32", RETENTION_ACTOR));
        ScriptRunRecord after = repo.findRunByJobId("job-ret-32").orElseThrow();
        assertTrue(after.outputArtefactRef().isEmpty());
        assertTrue(after.outputKeyId().isEmpty());
        assertNull(after.outputWrappedDataKey());
        assertTrue(after.outputTail().isEmpty());
        // The ledger row, its outcome and its counts survive the clear.
        assertEquals(before.state(), after.state());
        assertEquals(before.outcome(), after.outcome());
        assertEquals(before.finishedAt(), after.finishedAt());
        assertEquals(before.durationMs(), after.durationMs());
        assertEquals(before.exitCode(), after.exitCode());
        assertEquals(before.stdoutBytes(), after.stdoutBytes());
        assertEquals(before.stderrBytes(), after.stderrBytes());
        assertEquals(before.stdoutTruncated(), after.stdoutTruncated());
        assertEquals(before.stderrTruncated(), after.stderrTruncated());
        assertEquals(before.outputSha256(), after.outputSha256());
        assertEquals(before.outputSizeBytes(), after.outputSizeBytes());
        assertEquals(before.egressDeclared(), after.egressDeclared());
        assertEquals(before.credentialRefsUsed(), after.credentialRefsUsed());
        assertEquals(List.of("job-ret-33", "job-ret-31"), listedJobIds(cutoff, 10));

        // A second clear finds nothing to clear; an unknown or blank id likewise.
        assertFalse(repo.clearExpiredRunOutput("job-ret-32", RETENTION_ACTOR));
        assertFalse(repo.clearExpiredRunOutput("job-ret-none", RETENTION_ACTOR));
        assertFalse(repo.clearExpiredRunOutput(" ", RETENTION_ACTOR));

        // A run whose tail alone is left is still listed (artefact ref null, tail present) and clears.
        jdbc("UPDATE script_run SET output_artefact_ref = NULL, output_key_id = NULL, output_wrapped_data_key = NULL "
                + "WHERE job_id = 'job-ret-31'");
        var tailOnly = repo.findRunsWithOutputOlderThan(cutoff, 10).stream()
                .filter(e -> e.jobId().equals("job-ret-31")).findFirst().orElseThrow();
        assertTrue(tailOnly.outputArtefactRef().isEmpty());
        assertTrue(repo.clearExpiredRunOutput("job-ret-31", RETENTION_ACTOR));
        assertEquals(List.of("job-ret-33"), listedJobIds(cutoff, 10));
        // The in-window and the still-running runs were never touched.
        assertTrue(repo.findRunByJobId("job-ret-29").orElseThrow().outputTail().isPresent());
        assertTrue(repo.findRunByJobId("job-ret-30").orElseThrow().outputTail().isPresent());
        assertTrue(repo.findRunByJobId("job-ret-running").orElseThrow().outputTail().isPresent());
    }

    private static List<String> listedJobIds(Instant cutoff, int limit) {
        return repo.findRunsWithOutputOlderThan(cutoff, limit).stream()
                .map(e -> e.jobId()).toList();
    }

    // ------------------------------------------------------------------ 7. broker availability

    @Test
    void runnerAvailableNeedsAnOwnerInstanceAndAHeartbeatInsideSixtySeconds() throws SQLException {
        String where = " WHERE module = " + lit(ScriptExecutionJob.MODULE);
        try {
            // V258 seeds the module row with no owner and no heartbeat.
            assertEquals(1, count("SELECT count(*) FROM module_runtime_control" + where));
            assertFalse(repo.runnerAvailable());

            jdbc("UPDATE module_runtime_control SET owner_instance = 'script_runner-int-1', "
                    + "owner_heartbeat_at = now() - interval '5 seconds'" + where);
            assertTrue(repo.runnerAvailable());

            jdbc("UPDATE module_runtime_control SET owner_heartbeat_at = now() - interval '120 seconds'" + where);
            assertFalse(repo.runnerAvailable(), "a stale heartbeat is no broker");

            jdbc("UPDATE module_runtime_control SET owner_instance = NULL, "
                    + "owner_heartbeat_at = now() - interval '1 seconds'" + where);
            assertFalse(repo.runnerAvailable(), "a heartbeat without an owner is no broker");

            // No row for the module at all.
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                st.execute("ALTER TABLE module_runtime_control DISABLE TRIGGER USER");
                try {
                    st.execute("DELETE FROM module_runtime_control" + where);
                } finally {
                    st.execute("ALTER TABLE module_runtime_control ENABLE TRIGGER USER");
                }
            }
            assertFalse(repo.runnerAvailable());
        } finally {
            // Restore the seeded row so the other tests (and the fence trigger on claims) see the V258 state.
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                st.execute("INSERT INTO module_runtime_control(module, effective_owner, fallback_enabled, last_reason) "
                        + "VALUES ('script_runner', 'script_runner', FALSE, 'harness restore') "
                        + "ON CONFLICT (module) DO UPDATE SET owner_instance = NULL, owner_heartbeat_at = NULL");
            }
        }
    }

    // ------------------------------------------------------------------ 8. audit

    @Test
    void everyRunMutationLeavesAnAuditRowWithTheActorPassedInAndNoOutputText() throws SQLException {
        String scriptId = createScript("aud", false);
        String jobId = "job-aud-1";
        String marker = "synthetic-audit-marker-tail";
        try (Connection c = fixture.migrateConnection()) {
            assertEquals(0, Ui2Rows.countAuditRows(c, "script_run", jobId));
            assertEquals(0, Ui2Rows.countAuditRows(c, "jobs", jobId));
        }

        admitManual(jobId, scriptId, BASE.plusSeconds(1)).orElseThrow();
        assertAudit(jobId, 1, "INSERT", Ui2Rows.ACTOR, RUN_ACTION);
        try (Connection c = fixture.migrateConnection()) {
            assertEquals(1, Ui2Rows.countAuditRows(c, "jobs", jobId));
        }

        assertTrue(dispatch(jobId, 1L, BASE.plusSeconds(2)));
        assertAudit(jobId, 2, "UPDATE", RUNNER_ACTOR, ScriptExecutionJob.CAPABILITY);

        assertTrue(complete(jobId, "COMPLETED", "SUCCESS", BASE.plusSeconds(9), Optional.of(marker),
                Optional.of("script_output/" + scriptId + "/" + SHA + ".enc"), new byte[32]));
        assertAudit(jobId, 3, "UPDATE", RUNNER_ACTOR, ScriptExecutionJob.CAPABILITY);

        // A refused second completion changes nothing, so it adds no audit row.
        assertFalse(complete(jobId, "FAILED", "FAILURE", BASE.plusSeconds(10), Optional.empty(), Optional.empty(),
                null));
        try (Connection c = fixture.migrateConnection()) {
            assertEquals(3, Ui2Rows.countAuditRows(c, "script_run", jobId));
        }

        // The inline tail never reaches the audit table (redaction tier 2 on script_run.output_tail).
        assertEquals(0, count("SELECT count(*) FROM audit_log WHERE table_name = 'script_run' AND row_pk = "
                + lit(jobId) + " AND (coalesce(before_state::text, '') LIKE " + lit("%" + marker + "%")
                + " OR coalesce(after_state::text, '') LIKE " + lit("%" + marker + "%") + ")"));

        // Retention clear is audited under the retention actor and its own action id.
        assertTrue(repo.clearExpiredRunOutput(jobId, RETENTION_ACTOR));
        assertAudit(jobId, 4, "UPDATE", RETENTION_ACTOR, "script_output_retention_prune");
    }

    /** The audit rows of a run are, in order, one per mutation; asserts the count and the newest row's actor/action. */
    private static void assertAudit(String jobId, int expectedRows, String operation, String actor, String action)
            throws SQLException {
        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
            assertEquals(expectedRows, Ui2Rows.countAuditRows(c, "script_run", jobId));
            ResultSet rs = st.executeQuery("SELECT operation, actor_fingerprint, action_id FROM audit_log "
                    + "WHERE table_name = 'script_run' AND row_pk = " + lit(jobId) + " ORDER BY audit_id DESC LIMIT 1");
            assertTrue(rs.next());
            assertEquals(operation, rs.getString("operation"));
            assertEquals(actor, rs.getString("actor_fingerprint"));
            assertEquals(action, rs.getString("action_id"));
            assertNotNull(rs.getString("operation"));
        }
    }
}
