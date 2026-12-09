package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;

/**
 * V377 on a real database: a scheduled (automatic, root) policy request that meets an active job of its source is held in
 * policy_scheduled_run_hold, never lost; FULL is never lowered; a manual request holds nothing; the drain starts exactly one
 * job with the held mode once the source is free, drops the hold of a vanished or ineligible source and expires an old one.
 * Every instant is injected: the repository's window clock is fixed at 00:05 Europe/Istanbul (inside the 00:00 window) and
 * the drain's {@code now} is a parameter.
 */
class PolicyScheduledRunHoldTest {
    private static final Instant T0 = Instant.parse("2026-12-10T21:05:00Z"); // 00:05 Istanbul, window 00:00-01:00
    private static final String ACTOR = "synthetic-actor";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyCollectionRepository repository;
    private static String credential;
    private static int counter;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.create("policy_scheduled_run_hold");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new PolicyCollectionRepository(tx, JobWindowTestPolicy.at(T0.toString()));
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    @BeforeEach
    void noHoldsFromAnEarlierTest() { write("delete from policy_scheduled_run_hold"); }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "policy_scheduled_run_hold_fixture", db -> db.execute(sql, bindings));
    }

    private static long count(String sql, Object... bindings) {
        return tx.inTransaction(db -> db.fetchOne(sql, bindings).get(0, Long.class));
    }

    /** An enrolled Check Point management server with a finished discovery run, as {@code sources()} reads it. */
    private static String source(String vendor) {
        String id = "src-" + (++counter);
        String address = "198.51.100." + counter;
        write("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, disabled, "
            + "credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) "
            + "values ({0}, {1}, 'manual', true, 'ENROLLED', false, {2}, 'management_server', 'NONE', 'NONE')", id, vendor, credential);
        write("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values ({0}, {1}, 'ssh_exec', {2})",
            "ep-" + id, id, address);
        write("insert into discovery_run(run_id, vendor, management_address, credential_reference_id, requested_by_actor_fingerprint, "
            + "state, started_at, finished_at) values ({0}, {1}, {2}, {3}, {4}, 'FINISHED', now(), now())",
            "run-" + id, vendor, address, credential, PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR);
        return id;
    }

    private static String source() { return source("check_point"); }

    /** A job in a terminal state (COMPLETED): the source is free. */
    private static void finishJobs(String sourceId) {
        write("update jobs set state = 'COMPLETED' where job_id in (select job_id from policy_collection_request where source_id = {0})", sourceId);
    }

    private static long jobs(String sourceId) { return count("select count(*) from policy_collection_request where source_id = {0}", sourceId); }

    private static String busy(String sourceId) {
        return repository.enqueue(sourceId, "", false, ACTOR, Mode.FULL).orElseThrow();
    }

    @Test void aBusySourceHoldsTheAutomaticRootRequestInsteadOfDroppingIt() {
        String id = source();
        busy(id);
        var admission = repository.enqueueOrHold(id, "", true, ACTOR, Mode.CHANGED_ONLY, T0);
        assertTrue(admission.held()); assertTrue(admission.jobId().isEmpty());
        assertEquals(1, jobs(id), "no second job is queued while the source is busy");
        assertEquals(1, count("select count(*) from policy_scheduled_run_hold where source_id = {0}", id));
        var hold = repository.hold(id).orElseThrow();
        assertEquals(Mode.CHANGED_ONLY, hold.mode()); assertEquals(T0, hold.heldAt()); assertEquals(T0, hold.mergedAt());
        // enqueue(...) itself, the call afterDiscovery makes, holds too and still answers empty.
        String other = source(); busy(other);
        assertTrue(repository.enqueue(other, "", true, ACTOR, Mode.FULL).isEmpty());
        assertEquals(Mode.FULL, repository.hold(other).orElseThrow().mode());
    }

    @Test void fullIsStickyAndNeverLoweredAndFullAfterChangedOnlyBecomesFull() {
        String id = source(); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.CHANGED_ONLY, T0);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0.plusSeconds(60));
        var promoted = repository.hold(id).orElseThrow();
        assertEquals(Mode.FULL, promoted.mode()); assertEquals(T0, promoted.heldAt(), "held_at is kept");
        assertEquals(T0.plusSeconds(60), promoted.mergedAt());
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.CHANGED_ONLY, T0.plusSeconds(120));
        var kept = repository.hold(id).orElseThrow();
        assertEquals(Mode.FULL, kept.mode(), "a later CHANGED_ONLY never lowers a FULL hold");
        assertEquals(T0, kept.heldAt()); assertEquals(T0.plusSeconds(120), kept.mergedAt());
        assertEquals(1, count("select count(*) from policy_scheduled_run_hold where source_id = {0}", id), "one row per source");
    }

    @Test void aHoldOfAnEarlierWindowIsReplacedNotMergedInto() {
        String id = source(); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0);
        Instant nextWindow = T0.plus(Duration.ofHours(6));
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.CHANGED_ONLY, nextWindow);
        var hold = repository.hold(id).orElseThrow();
        assertEquals(Mode.CHANGED_ONLY, hold.mode(), "yesterday's FULL does not outlive its window"); assertEquals(nextWindow, hold.heldAt());
    }

    @Test void aManualOrUnheldBusyRequestHoldsNothing() {
        String id = source(); busy(id);
        assertTrue(repository.enqueue(id, "", false, ACTOR, Mode.FULL).isEmpty());
        var manual = repository.enqueueOrHold(id, "", false, ACTOR, Mode.FULL, T0);
        assertFalse(manual.held()); assertTrue(manual.jobId().isEmpty());
        var noClock = repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, null);
        assertFalse(noClock.held());
        assertEquals(0, count("select count(*) from policy_scheduled_run_hold"));
        assertEquals(1, jobs(id));
    }

    @Test void aFreeSourceQueuesTheJobAndHoldsNothing() {
        String id = source();
        var admission = repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0);
        assertTrue(admission.jobId().isPresent()); assertFalse(admission.held());
        assertEquals(0, count("select count(*) from policy_scheduled_run_hold"));
    }

    @Test void theDrainStartsExactlyOneJobWithTheHeldModeOnceTheSourceIsFreeAndRemovesTheHold() {
        String id = source(); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.CHANGED_ONLY, T0);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0.plusSeconds(30));
        var whileBusy = repository.drainHeldScheduledRuns(T0.plusSeconds(60));
        assertEquals(new PolicyCollectionRepository.DrainCounts(0, 1, 0, 0), whileBusy);
        assertEquals(1, jobs(id)); assertTrue(repository.hold(id).isPresent(), "the hold waits while the job runs");
        finishJobs(id);
        var started = repository.drainHeldScheduledRuns(T0.plusSeconds(90));
        assertEquals(new PolicyCollectionRepository.DrainCounts(1, 0, 0, 0), started);
        assertEquals(2, jobs(id)); assertTrue(repository.hold(id).isEmpty());
        assertEquals(1, count("select count(*) from policy_collection_request p join jobs j on j.job_id = p.job_id where p.source_id = {0} "
            + "and j.state = 'REQUESTED' and p.automatic and p.mode = 'FULL' and p.domain_ref = ''", id));
        assertEquals(1, count("select count(*) from policy_collection_request p join jobs j on j.job_id = p.job_id where p.source_id = {0} "
            + "and j.state = 'REQUESTED' and j.target_ref = {1} and j.capability_id = 'cp_policy_collect'", id, "run-" + id),
            "the ordinary typed job, against the source's current discovery run");
        assertFalse(repository.drainHeldScheduledRuns(T0.plusSeconds(120)).any(), "a second pass finds nothing to do");
        assertEquals(2, jobs(id));
    }

    @Test void twoThreadsDrainingTheSameHoldStartOneJob() throws Exception {
        String id = source(); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.CHANGED_ONLY, T0);
        finishJobs(id);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<PolicyCollectionRepository.DrainCounts>> results = new ArrayList<>();
            for (int i = 0; i < 2; i++) results.add(pool.submit((Callable<PolicyCollectionRepository.DrainCounts>) () -> {
                go.await(); return repository.drainHeldScheduledRuns(T0.plusSeconds(30));
            }));
            go.countDown();
            int started = 0;
            for (var result : results) started += result.get(30, java.util.concurrent.TimeUnit.SECONDS).started();
            assertEquals(1, started);
        } finally { pool.shutdownNow(); }
        assertEquals(2, jobs(id)); assertTrue(repository.hold(id).isEmpty());
    }

    @Test void aVanishedOrIneligibleSourceDropsItsHold() {
        String disabled = source(); busy(disabled);
        repository.enqueueOrHold(disabled, "", true, ACTOR, Mode.FULL, T0);
        finishJobs(disabled);
        write("update devices set disabled = true where device_id = {0}", disabled);
        String gone = source(); busy(gone);
        repository.enqueueOrHold(gone, "", true, ACTOR, Mode.FULL, T0);
        finishJobs(gone);
        write("update endpoints set address_ref = 'unrelated' where device_id = {0}", gone);
        var counts = repository.drainHeldScheduledRuns(T0.plusSeconds(30));
        assertEquals(new PolicyCollectionRepository.DrainCounts(0, 0, 0, 2), counts);
        assertEquals(0, count("select count(*) from policy_scheduled_run_hold"));
        assertEquals(1, jobs(disabled)); assertEquals(1, jobs(gone), "nothing was started for either");
    }

    @Test void aDeletedSourceTakesItsHoldWithIt() {
        String id = source();
        write("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ({0}, 'FULL', now(), now())", id);
        write("delete from endpoints where device_id = {0}", id);
        write("delete from devices where device_id = {0}", id);
        assertEquals(0, count("select count(*) from policy_scheduled_run_hold where source_id = {0}", id));
        assertFalse(repository.drainHeldScheduledRuns(T0).any());
    }

    @Test void aHoldOlderThanOneJobWindowExpiresAndTheNextWindowsRunSupersedesIt() {
        String id = source(); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0);
        finishJobs(id);
        var late = repository.drainHeldScheduledRuns(T0.plus(Duration.ofMinutes(61)));
        assertEquals(new PolicyCollectionRepository.DrainCounts(0, 0, 1, 0), late);
        assertEquals(1, jobs(id)); assertTrue(repository.hold(id).isEmpty());
    }

    @Test void aYoungHoldWhoseAdmissionWindowHasClosedEndsTheSameWay() {
        String id = source(); busy(id);
        Instant late = T0.plus(Duration.ofMinutes(50)); // 00:55, five minutes before the window closes
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, late);
        finishJobs(id);
        var counts = repository.drainHeldScheduledRuns(late.plus(Duration.ofMinutes(15))); // 01:10: younger than a window, window closed
        assertEquals(new PolicyCollectionRepository.DrainCounts(0, 0, 1, 0), counts);
        assertEquals(1, jobs(id));
    }

    @Test void aMissingGateVendorKeepsItsHoldAndStartsNothing() {
        String id = source(); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0);
        finishJobs(id);
        var counts = repository.drainHeldScheduledRuns(T0.plusSeconds(30), Set.of("palo_alto"));
        assertFalse(counts.any()); assertEquals(1, jobs(id)); assertTrue(repository.hold(id).isPresent());
        assertEquals(1, repository.drainHeldScheduledRuns(T0.plusSeconds(60)).started(), "the vendor's gates proved: it starts");
    }

    @Test void thePanoramaHoldStartsAFullJobWithItsOwnCapability() {
        String id = source("palo_alto"); busy(id);
        repository.enqueueOrHold(id, "", true, ACTOR, Mode.FULL, T0);
        finishJobs(id);
        assertEquals(1, repository.drainHeldScheduledRuns(T0.plusSeconds(30)).started());
        assertEquals(1, count("select count(*) from policy_collection_request p join jobs j on j.job_id = p.job_id where p.source_id = {0} "
            + "and j.state = 'REQUESTED' and j.capability_id = 'pan_policy_collect' and p.mode = 'FULL'", id));
    }

    // ------------------------------------------------------------------ the migration itself

    @Test void theTableHasItsColumnsChecksAndTheTwoModeWords() throws SQLException {
        try (Connection db = fixture.appConnection()) {
            assertEquals(4, Ui2Rows.count(db, "select count(*) from information_schema.columns where table_name = 'policy_scheduled_run_hold' "
                + "and column_name in ('source_id','mode','held_at','merged_at') and is_nullable = 'NO'"));
            assertEquals(1, Ui2Rows.count(db, "select count(*) from pg_constraint where conrelid = 'policy_scheduled_run_hold'::regclass and contype = 'p'"));
            assertEquals(2, Ui2Rows.count(db, "select count(*) from pg_constraint where conrelid = 'policy_scheduled_run_hold'::regclass "
                + "and conname in ('ck_policy_scheduled_run_hold_mode','ck_policy_scheduled_run_hold_merged_after_held')"));
            assertEquals(1, Ui2Rows.count(db, "select count(*) from pg_constraint where conrelid = 'policy_scheduled_run_hold'::regclass and contype = 'f'"));
        }
        String id = source();
        for (String bad : new String[] {
                "insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ('" + id + "', 'PARTIAL', now(), now())",
                "insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ('" + id + "', 'full', now(), now())",
                "insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ('" + id + "', 'FULL', now(), now() - interval '1 minute')",
                "insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ('no-such-device', 'FULL', now(), now())",
                "insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ('" + id + "', NULL, now(), now())"}) {
            assertThrows(RuntimeException.class, () -> write(bad), bad);
        }
        for (String word : new String[] {"CHANGED_ONLY", "FULL"}) {
            write("delete from policy_scheduled_run_hold");
            write("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ({0}, {1}, now(), now())", id, word);
        }
        assertThrows(RuntimeException.class, () -> write("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ({0}, 'FULL', now(), now())", id),
            "one row per source");
    }

    @Test void theFileRunsTwiceInsideOneRolledBackTransactionAndAWriteIsAudited() throws Exception {
        String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V377__policy_scheduled_run_hold.sql"));
        try (Connection migrate = fixture.migrateConnection()) {
            migrate.setAutoCommit(false);
            try (Statement s = migrate.createStatement()) {
                s.execute(sql); s.execute(sql);
            } finally { migrate.rollback(); }
        }
        String id = source();
        write("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ({0}, 'FULL', now(), now())", id);
        try (Connection db = fixture.appConnection()) {
            assertTrue(Ui2Rows.count(db, "select count(*) from audit_log where table_name = 'policy_scheduled_run_hold' and row_pk = '" + id + "'") >= 1);
        }
    }

    @Test void theWorkerRoleWritesTheHoldTheServiceReadsAndAnOutsiderCannot() throws SQLException {
        String id = source();
        try (Connection admin = fixture.adminDatabaseConnection()) {
            admin.setAutoCommit(false);
            try (Statement statement = admin.createStatement()) {
                for (String role : List.of("ui2_worker_general", "ui2_policy")) {
                    statement.execute("SET ROLE " + role);
                    Ui2Rows.setAuditContext(admin, ACTOR, "policy_scheduled_run_hold_role_check");
                    assertEquals(1, statement.executeUpdate("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ('" + id + "', 'FULL', now(), now())"));
                    assertEquals(1, statement.executeUpdate("update policy_scheduled_run_hold set mode = 'FULL' where source_id = '" + id + "'"));
                    assertEquals(1, statement.executeUpdate("delete from policy_scheduled_run_hold where source_id = '" + id + "'"));
                    statement.execute("RESET ROLE");
                }
                statement.execute("SET ROLE ui2_service");
                try (var rows = statement.executeQuery("select count(*) from policy_scheduled_run_hold")) { assertTrue(rows.next()); }
                assertThrows(SQLException.class, () -> statement.executeUpdate("delete from policy_scheduled_run_hold"), "the service only reads");
            } finally { admin.rollback(); }
        }
    }
}
