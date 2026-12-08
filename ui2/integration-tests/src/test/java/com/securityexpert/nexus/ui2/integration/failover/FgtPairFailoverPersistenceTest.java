package com.securityexpert.nexus.ui2.integration.failover;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.*;
import com.securityexpert.nexus.ui2.persistence.failover.*;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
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
 * FortiGate two-member pair on real PostgreSQL (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md Amendment A1, V209, V297,
 * V299): the serial-corroborated {@code fgt-ha|} pair binds BOTH members through approval, run, admission and dispatch; an
 * unconfirmed send quarantines both members and blocks a later run on either; the raw-reference rule refuses a pair whose rows
 * do not both carry the reference or whose pair identity is not recorded. Synthetic rows only; no worker transport or device.
 */
class FgtPairFailoverPersistenceTest {
    private static final String REF = "fgt-ha|0123456789abcdef";
    private record Pair(String a, String b) { Set<String> both() { return Set.of(a, b); } }
    private record Execution(String run, String job, long epoch) {}

    private static JooqCpFailoverRepository repository(Ui2PostgresFixture fixture) {
        return new JooqCpFailoverRepository(new JooqTransactionBoundary(
            DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)), true, JobWindowTestPolicy.PERMISSIVE);
    }
    private static <T> T mutate(Ui2PostgresFixture fixture, Function<DSLContext, T> work) {
        return new AuditedTransactionBoundary(new JooqTransactionBoundary(
            DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES))).inTransaction(Ui2Rows.ACTOR, "synthetic_fgt_pair_test", work);
    }
    /** Two enrolled FortiGate gateways whose own rows carry the pair reference, with the pair identity recorded. */
    private static Pair pair(Ui2PostgresFixture fixture, boolean identityRecorded) throws Exception {
        try (var connection = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(connection);
            String a = Ui2Rows.insertDevice(connection, credential, "ENROLLED");
            Ui2Rows.insertEndpoint(connection, a);
            String b = Ui2Rows.insertDevice(connection, credential, "ENROLLED");
            Ui2Rows.insertEndpoint(connection, b);
            mutate(fixture, dsl -> dsl.execute("update devices set vendor_hint='fortinet',role='gateway',cluster_member_ref={0} "
                + "where device_id in ({1},{2})", REF, a, b));
            if (identityRecorded)
                mutate(fixture, dsl -> dsl.execute("insert into ha_pair_identity(cluster_member_ref,vendor,unit_serial_low,unit_serial_high,"
                    + "recorded_by,last_state) values ({0},'fortinet','FGT60F0000000001','FGT60F0000000002','synthetic','MATCH')", REF));
            return a.compareTo(b) < 0 ? new Pair(a, b) : new Pair(b, a);
        }
    }
    private static JooqCpFailoverRepository.Decision request(JooqCpFailoverRepository repo, Pair p) {
        var request = repo.createRequestApproval(java.util.UUID.randomUUID().toString(), REF, null, REF, p.both(),
            Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600), "Synthetic FortiGate pair pilot", Ui2Rows.ACTOR,
            "fortinet", JooqCpFailoverRepository.ADMIN_SINGLE);
        return repo.requestBound(REF, null, Instant.now(), Ui2Rows.ACTOR, p.a(), true, "fortinet", p.both(),
            request.approval().id(), request.revision(), request.executionNonce(), true, request.policy());
    }
    private static Execution executing(Ui2PostgresFixture fixture, JooqCpFailoverRepository repo, Pair p) {
        var decision = request(repo, p);
        assertEquals("ADMITTED", decision.code());
        mutate(fixture, dsl -> dsl.execute("update module_runtime_control set owner_instance='general-synthetic',"
            + "owner_heartbeat_at=now() where module='general'"));
        var leases = new com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao(
            new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)), JobWindowTestPolicy.PERMISSIVE);
        var job = leases.claimNext("general-synthetic", List.of(JooqCpFailoverRepository.FGT_FAILOVER_JOB), Duration.ofMinutes(10)).orElseThrow();
        assertTrue(leases.transitionState(job.jobId(), job.leaseEpoch(), "CLAIMED", "EXECUTING", Ui2Rows.ACTOR, "synthetic_start"));
        assertEquals("ADMITTED", repo.mutationAdmission(decision.runId(), REF, null, "fortinet", p.both(), false, job.jobId(), job.leaseEpoch()));
        assertTrue(repo.workerState(decision.runId(), job.leaseEpoch(), "FAILING_OVER", "FAILING_OVER", null, null, null));
        return new Execution(decision.runId(), job.jobId(), job.leaseEpoch());
    }
    private static String column(Ui2PostgresFixture fixture, String sql, String id) {
        return mutate(fixture, dsl -> dsl.fetchOne(sql, id).get(0, String.class));
    }

    @Test void theRawReferenceRuleResolvesBothMembersOnlyWhenBothRowsCarryTheReferenceAndTheIdentityIsRecorded() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_pair_raw_reference")) {
            Pair p = pair(fixture, false);
            assertEquals(List.of(), mutate(fixture, dsl -> JooqDeviceRepository.fortigatePair(dsl, REF)), "no pair identity recorded");
            mutate(fixture, dsl -> dsl.execute("insert into ha_pair_identity(cluster_member_ref,vendor,unit_serial_low,unit_serial_high,"
                + "recorded_by,last_state) values ({0},'fortinet','FGT60F0000000001','FGT60F0000000002','synthetic','MATCH')", REF));
            assertEquals(List.of(p.a(), p.b()), mutate(fixture, dsl -> JooqDeviceRepository.fortigatePair(dsl, REF)));
            assertEquals(List.of(), mutate(fixture, dsl -> JooqDeviceRepository.fortigatePair(dsl, "fgt-single|" + p.a())));
            mutate(fixture, dsl -> dsl.execute("update devices set cluster_member_ref=null where device_id={0}", p.b()));
            assertEquals(List.of(), mutate(fixture, dsl -> JooqDeviceRepository.fortigatePair(dsl, REF)), "one row alone never makes a pair");
        }
    }

    @Test void aPairRunBindsBothMembersAndAConfirmedSwitchSucceeds() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_pair_confirmed")) {
            var repo = repository(fixture);
            Pair p = pair(fixture, true);
            var e = executing(fixture, repo, p);
            String targets = column(fixture, "select target_member_ids::text from failover_run where run_id={0}", e.run());
            assertTrue(targets.contains(p.a()) && targets.contains(p.b()), "both members are bound to the run");
            assertEquals("fgt_cluster_failover", column(fixture, "select capability_id from jobs where job_id={0}", e.job()));
            var intent = repo.prepareDispatch(e.run(), e.epoch(), 0, p.b(), "fgt_failover_reset_uptime", "operational-state-change");
            assertEquals(JooqCpFailoverRepository.Delivery.REPLIED,
                repo.dispatchDelivery(intent, () -> JooqCpFailoverRepository.Delivery.REPLIED));
            assertTrue(repo.workerState(e.run(), e.epoch(), "FAILING_OVER", "CONFIRMING", null, null, null));
            assertTrue(repo.confirmDispatch(intent));
            assertTrue(repo.workerState(e.run(), e.epoch(), "DONE", "DONE", "SUCCEEDED", null, "NO_PROBLEMS_FOUND"));
            assertEquals("SUCCEEDED", repo.detail(e.run()).orElseThrow().run().outcome());
            // PO 2026-12-03 item 2: the ledger time of that switch is information for a warning, never a refusal.
            assertTrue(repo.secondsSinceLastFgtSwitch(List.of(p.a(), p.b())).isPresent());
        }
    }

    @Test void anUnconfirmedSendQuarantinesBothMembersAndBlocksALaterRunOnEither() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_pair_not_confirmed")) {
            var repo = repository(fixture);
            Pair p = pair(fixture, true);
            var e = executing(fixture, repo, p);
            var intent = repo.prepareDispatch(e.run(), e.epoch(), 0, p.a(), "fgt_failover_reset_uptime", "operational-state-change");
            repo.dispatchDelivery(intent, () -> JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED);
            assertTrue(repo.workerState(e.run(), e.epoch(), "STOPPED", "STOPPED", "FAILED", null, "SENT_NOT_CONFIRMED"));
            assertEquals("OUTCOME_UNKNOWN", repo.detail(e.run()).orElseThrow().run().outcome());
            assertTrue(mutate(fixture, dsl -> dsl.fetchCount(DSL.table("failover_quarantine"))) >= 1);
            assertEquals("OPEN_INCIDENT", request(repo, p).code());
        }
    }

    @Test void aPairWithoutItsRecordedIdentityIsNeverAdmittedForAFailover() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_pair_not_corroborated")) {
            var repo = repository(fixture);
            Pair p = pair(fixture, false);
            assertThrows(RuntimeException.class, () -> request(repo, p));
            assertEquals(Integer.valueOf(0), mutate(fixture, dsl -> dsl.fetchCount(DSL.table("jobs"),
                DSL.field("capability_id").eq(JooqCpFailoverRepository.FGT_FAILOVER_JOB))));
        }
    }

    @Test void v299OnlyAppendsTextToTheRowsTheRunAlreadyUses() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("fgt_pair_gate_texts")) {
            for (String gate : List.of("fgt_get_system_status", "fgt_get_system_ha_status", "fgt_show_full_configuration_system_ha"))
                assertTrue(column(fixture, "select max_frequency from gate_registry where gate_id={0}", gate)
                    .contains("FortiGate pair (Amendment A1, PO 2026-12-03)"), gate);
            assertTrue(column(fixture, "select session_reuse_rule from gate_registry where gate_id={0}", "fgt_failover_reset_uptime")
                .contains("current primary's own address"));
            assertEquals("SIGNED_OFF", column(fixture, "select sign_off_state from gate_registry where gate_id={0}", "fgt_failover_reset_uptime"));
            assertEquals("diagnose sys ha reset-uptime", column(fixture,
                "select canonical_command_key from gate_registry where gate_id={0}", "fgt_failover_reset_uptime"));
        }
    }
}
