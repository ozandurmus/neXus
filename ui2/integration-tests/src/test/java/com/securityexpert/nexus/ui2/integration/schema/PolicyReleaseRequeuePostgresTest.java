package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobCancellationRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobStepAttemptDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;

/**
 * A policy read that a release stops, on a real database: the put-back mark is written while the module drains and is
 * seen by the next lease epoch; a cancel-requested read is not put back; the restarted automatic read is not throttled by
 * the domain stamps it wrote itself.
 */
class PolicyReleaseRequeuePostgresTest {
    private static final List<String> TYPES = List.of("cp_policy_collect");
    private static final Duration LEASE = Duration.ofMinutes(10);
    private static final String ACTOR = "synthetic-actor";
    private static final int MARK_STEP = -30_000;
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyCollectionRepository repository;
    private static EndpointAdmissionRepository admission;
    private static JooqJobLeaseDao leases;
    private static JooqJobStepAttemptDao attempts;
    private static String credential;
    private static int counter;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.create("policy_release_requeue");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new PolicyCollectionRepository(tx, JobWindowTestPolicy.PERMISSIVE);
        admission = new EndpointAdmissionRepository(tx);
        leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
        attempts = new JooqJobStepAttemptDao(tx);
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "policy_release_requeue_fixture", db -> db.execute(sql, bindings));
    }

    private static boolean bool(String sql, Object... bindings) {
        return tx.<Boolean>inTransaction(db -> db.fetchOne(sql, bindings).get(0, Boolean.class));
    }

    private static void release(String sql) throws SQLException {
        try (Connection connection = fixture.migrateConnection()) {
            connection.setAutoCommit(false);
            Ui2Rows.setAuditContext(connection, "synthetic-release", "module_release");
            try (var statement = connection.createStatement()) {
                statement.execute("select pg_advisory_xact_lock(294611)");
                statement.executeUpdate(sql);
            }
            connection.commit();
        }
    }

    /** An enrolled Check Point management server whose discovery run a person started. */
    private static String source() {
        String id = "src-" + (++counter);
        String address = "198.51.100." + counter;
        write("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, disabled, "
            + "credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) "
            + "values ({0}, 'check_point', 'manual', true, 'ENROLLED', false, {1}, 'management_server', 'NONE', 'NONE')", id, credential);
        write("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values ({0}, {1}, 'ssh_exec', {2})",
            "ep-" + id, id, address);
        write("insert into discovery_run(run_id, vendor, management_address, credential_reference_id, requested_by_actor_fingerprint, "
            + "state, started_at, finished_at) values ({0}, 'check_point', {1}, {2}, {3}, 'FINISHED', now(), now())",
            "run-" + id, address, credential, ACTOR);
        return id;
    }

    private static long claimAndStart(String jobId) {
        var claim = leases.claimNext("general-pod-a", TYPES, LEASE).orElseThrow();
        assertEquals(jobId, claim.jobId());
        assertTrue(leases.transitionState(jobId, claim.leaseEpoch(), "CLAIMED", "EXECUTING", "system:worker", "job_execute"));
        return claim.leaseEpoch();
    }

    private static EndpointAdmissionRepository.Owner owner(String jobId, long epoch) {
        return new EndpointAdmissionRepository.Owner(jobId, epoch, null, 0, "general", "general-pod-a",
            tx.<Long>inTransaction(db -> db.fetchOne("select lease_owner_generation from jobs where job_id={0}", jobId)
                .get(0, Long.class)), "POLICY", false);
    }

    @Test void thePutBackMarkIsWrittenDuringADrainAndSeenByTheNextClaim() throws SQLException {
        String job = repository.enqueue(source(), "", false, ACTOR, Mode.FULL).orElseThrow();
        long epoch = claimAndStart(job);
        assertFalse(admission.drainRequested(owner(job, epoch)));
        release("update module_runtime_control set drain_requested=true,drain_generation=drain_generation+1 where module='general'");
        assertTrue(admission.drainRequested(owner(job, epoch)));
        String mark = attempts.insertPreContact(job, epoch, MARK_STEP, "POLICY_RELEASE_REQUEUE", "read", 1);
        assertNotNull(mark);
        assertTrue(attempts.writeOutcome(mark, epoch, "MATCHED", null, true, null, null, null));
        admission.defer(job, epoch);
        assertTrue(bool("select state='REQUESTED' from jobs where job_id={0}", job));
        release("update module_runtime_control set drain_requested=false where module='general'");
        write("update jobs set admission_not_before=null where job_id={0}", job); // Skip the 10 s back-off.
        long second = claimAndStart(job);
        assertTrue(second > epoch);
        assertEquals(1, attempts.findByJobAndStep(job, MARK_STEP).size());
        write("update jobs set state='COMPLETED' where job_id={0}", job);
    }

    @Test void aCancelRequestedReadIsNeverPutBack() {
        String job = repository.enqueue(source(), "", false, ACTOR, Mode.FULL).orElseThrow();
        long epoch = claimAndStart(job);
        assertEquals("EXECUTING", new JobCancellationRepository(tx).request(job, ACTOR).orElseThrow());
        admission.defer(job, epoch);
        assertTrue(bool("select state='EXECUTING' and admission_deferrals=0 from jobs where job_id={0}", job));
        // What the claim loop does next.
        assertTrue(leases.transitionState(job, epoch, "EXECUTING", "CANCELLED", "system:worker", "job_cancel_finish"));
    }

    @Test void aRestartedAutomaticReadIsNotThrottledByItsOwnDomainStamp() {
        String source = source();
        write("insert into policy_collection_domain(source_id, domain_ref, attempted_at) values ({0}, 'domain-before', now() - interval '1 hour')",
            source);
        String job = repository.enqueue(source, "", true, ACTOR, Mode.CHANGED_ONLY).orElseThrow();
        var request = repository.request(job).orElseThrow();
        assertTrue(request.throttledAutomatic());
        assertTrue(repository.beginDomain(request, "domain-own"));
        assertTrue(repository.beginDomain(request.withLease(2), "domain-own"), "its own stamp does not throttle it");
        assertFalse(repository.beginDomain(request, "domain-before"), "an earlier read's stamp still does");
        write("update jobs set state='COMPLETED' where job_id={0}", job);
        String next = repository.enqueue(source, "", true, ACTOR, Mode.CHANGED_ONLY).orElseThrow();
        assertFalse(repository.beginDomain(repository.request(next).orElseThrow(), "domain-own"), "a later job is throttled as before");
        write("update jobs set state='COMPLETED' where job_id={0}", next);
    }
}
