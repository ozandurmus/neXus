package com.securityexpert.nexus.ui2.integration.failover;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.*;
import com.securityexpert.nexus.ui2.persistence.failover.*;
import org.jooq.DSLContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/**
 * V297 on real PostgreSQL (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md): a FortiGate single-address unit binds its one
 * device through approval, run, admission and dispatch; a send whose session dropped is recorded SESSION_DROPPED_AFTER_SEND
 * and is confirmed only by the role observation; an unconfirmed one ends OUTCOME_UNKNOWN with an incident. No worker
 * transport or device is constructed.
 */
class FgtFailoverExecutionPersistenceTest {
    private record Execution(String run, String job, long epoch, String member) {}

    private static JooqCpFailoverRepository repository(Ui2PostgresFixture fixture) {
        return new JooqCpFailoverRepository(new JooqTransactionBoundary(
            DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)), true, JobWindowTestPolicy.PERMISSIVE);
    }
    private static <T> T mutate(Ui2PostgresFixture fixture, Function<DSLContext, T> work) {
        return new AuditedTransactionBoundary(new JooqTransactionBoundary(
            DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES))).inTransaction(Ui2Rows.ACTOR, "synthetic_fgt_test", work);
    }
    /** One enrolled FortiGate gateway with no corroborated peer: the unit is named by its device. */
    private static String single(Ui2PostgresFixture fixture) throws Exception {
        try (var connection = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(connection);
            String device = Ui2Rows.insertDevice(connection, credential, "ENROLLED");
            Ui2Rows.insertEndpoint(connection, device);
            mutate(fixture, dsl -> dsl.execute("update devices set vendor_hint='fortinet',role='gateway',cluster_member_ref=null "
                + "where device_id={0}", device));
            return device;
        }
    }
    private static JooqCpFailoverRepository.Decision request(JooqCpFailoverRepository repo, String ref, String device) {
        var request = repo.createRequestApproval(java.util.UUID.randomUUID().toString(), ref, null, ref, Set.of(device),
            Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600), "Synthetic FortiGate pilot", Ui2Rows.ACTOR,
            "fortinet", JooqCpFailoverRepository.ADMIN_SINGLE);
        return repo.requestBound(ref, null, Instant.now(), Ui2Rows.ACTOR, device, true, "fortinet", Set.of(device),
            request.approval().id(), request.revision(), request.executionNonce(), true, request.policy());
    }
    private static Execution executing(Ui2PostgresFixture fixture, JooqCpFailoverRepository repo, String ref, String device) {
        var decision = request(repo, ref, device);
        assertEquals("ADMITTED", decision.code());
        mutate(fixture, dsl -> dsl.execute("update module_runtime_control set owner_instance='general-synthetic',"
            + "owner_heartbeat_at=now() where module='general'"));
        var leases = new com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao(
            new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)), JobWindowTestPolicy.PERMISSIVE);
        var job = leases.claimNext("general-synthetic", List.of(JooqCpFailoverRepository.FGT_FAILOVER_JOB), Duration.ofMinutes(10)).orElseThrow();
        assertTrue(leases.transitionState(job.jobId(), job.leaseEpoch(), "CLAIMED", "EXECUTING", Ui2Rows.ACTOR, "synthetic_start"));
        assertEquals("ADMITTED", repo.mutationAdmission(decision.runId(), ref, null, "fortinet", Set.of(device), false, job.jobId(), job.leaseEpoch()));
        assertTrue(repo.workerState(decision.runId(), job.leaseEpoch(), "FAILING_OVER", "FAILING_OVER", null, null, null));
        return new Execution(decision.runId(), job.jobId(), job.leaseEpoch(), device);
    }
    private static String column(Ui2PostgresFixture fixture, String sql, String id) {
        return mutate(fixture, dsl -> dsl.fetchOne(sql, id).get(0, String.class));
    }

    @Test void aDroppedSessionAfterTheSendIsSentAndTheObservedRolesConfirmIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_failover_dropped_confirmed")) {
            var repo = repository(fixture);
            String device = single(fixture), ref = "fgt-single|" + device;
            var e = executing(fixture, repo, ref, device);
            assertEquals("[\"" + device + "\"]", column(fixture, "select target_member_ids::text from failover_run where run_id={0}", e.run()));
            assertEquals("fgt_cluster_failover", column(fixture, "select capability_id from jobs where job_id={0}", e.job()));
            assertEquals("failover", column(fixture, "select ui2_job_module({0})", "fgt_cluster_failover"));
            var intent = repo.prepareDispatch(e.run(), e.epoch(), 0, device, "fgt_failover_reset_uptime", "operational-state-change");
            assertEquals(JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED,
                repo.dispatchDelivery(intent, () -> JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED));
            assertEquals("SESSION_DROPPED_AFTER_SEND", column(fixture, "select delivery from failover_dispatch_intent where nonce={0}", intent.nonce()));
            assertFalse(repo.finished(e.run()), "a dropped session is not a failure: the run goes on to observe the roles");
            assertTrue(repo.workerState(e.run(), e.epoch(), "FAILING_OVER", "CONFIRMING", null, null, null));
            assertTrue(repo.confirmDispatch(intent));
            assertEquals("CONFIRMED", column(fixture, "select observation from failover_dispatch_intent where nonce={0}", intent.nonce()));
            assertTrue(repo.workerState(e.run(), e.epoch(), "DONE", "DONE", "SUCCEEDED", null, "NO_PROBLEMS_FOUND"));
            assertEquals("SUCCEEDED", repo.detail(e.run()).orElseThrow().run().outcome());
            assertEquals(Integer.valueOf(0), mutate(fixture, dsl -> dsl.fetchCount(DSL.table("failover_quarantine"))));
        }
    }

    @Test void anUnconfirmedSendEndsOutcomeUnknownWithAnIncidentOnTheDevice() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_failover_not_confirmed")) {
            var repo = repository(fixture);
            String device = single(fixture), ref = "fgt-single|" + device;
            var e = executing(fixture, repo, ref, device);
            var intent = repo.prepareDispatch(e.run(), e.epoch(), 0, device, "fgt_failover_reset_uptime", "operational-state-change");
            repo.dispatchDelivery(intent, () -> JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED);
            assertTrue(repo.workerState(e.run(), e.epoch(), "STOPPED", "STOPPED", "FAILED", null, "SENT_NOT_CONFIRMED"));
            var run = repo.detail(e.run()).orElseThrow().run();
            assertEquals("OUTCOME_UNKNOWN", run.outcome());
            assertEquals("SENT_NOT_CONFIRMED", run.message());
            assertEquals(Integer.valueOf(1), mutate(fixture, dsl -> dsl.fetchCount(DSL.table("failover_quarantine"))));
            assertEquals("OPEN_INCIDENT", request(repo, ref, device).code());
        }
    }

    @Test void theBoundaryStaysTwoMembersForEveryOtherUnit() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_failover_guard")) {
            var repo = repository(fixture);
            String device = single(fixture), ref = "fgt-single|" + device;
            var admitted = request(repo, ref, device);
            assertEquals("ADMITTED", admitted.code());
            // A one-member run is only the FortiGate unit its reference names.
            for (String[] row : List.of(new String[] {"check_point", ref}, new String[] {"fortinet", "fgt-single|other"},
                    new String[] {"fortinet", "unit-x"})) {
                var refused = assertThrows(org.jooq.exception.DataAccessException.class, () -> mutate(fixture, dsl -> dsl.execute(
                    "insert into failover_run(run_id,cluster_ref,approval_id,requested_by,scheduled_for,state,step,vendor,target_member_ids) "
                        + "select {0},{1},approval_id,requested_by,now(),'PLANNED','PLANNED',{2},target_member_ids from failover_run where run_id={3}",
                    java.util.UUID.randomUUID().toString(), row[1], row[0], admitted.runId())));
                assertTrue(refused.getMessage().contains("TARGET_NOT_BOUND") || refused.getMessage().contains("check constraint")
                    || refused.getMessage().contains("violates"), refused.getMessage());
            }
            // A disabled device is no member: the request is refused before any run.
            mutate(fixture, dsl -> dsl.execute("update devices set disabled=true where device_id={0}", device));
            assertThrows(IllegalArgumentException.class, () -> request(repo, ref, device));
        }
    }

    @Test void theExecutionSwitchIsSeededOffAndChangesAreAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_failover_switch")) {
            var store = new JooqFgtFailoverExecutionSwitch(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertFalse(store.enabled());
            assertEquals("migration:V297", store.read().orElseThrow().updatedBy());
            long audits = mutate(fixture, dsl -> dsl.fetchOne("select count(*) from audit_log").get(0, Long.class));
            var on = store.set("synthetic-security-admin", true, "FortiGate pilot 2026-12-02").orElseThrow();
            assertTrue(on.enabled());
            assertTrue(store.enabled());
            assertTrue(mutate(fixture, dsl -> dsl.fetchOne("select count(*) from audit_log").get(0, Long.class)) > audits);
            assertThrows(IllegalArgumentException.class, () -> store.set("synthetic-security-admin", false, "short"));
            assertEquals("SIGNED_OFF", column(fixture, "select sign_off_state from gate_registry where gate_id={0}", "fgt_failover_reset_uptime"));
            assertEquals("operational-state-change", column(fixture, "select action_class from gate_registry where gate_id={0}", "fgt_failover_reset_uptime"));
            assertTrue(column(fixture, "select max_frequency from gate_registry where gate_id={0}", "fgt_get_system_ha_status")
                .contains("FortiGate failover run (PO 2026-12-02)"));
        }
    }
}
