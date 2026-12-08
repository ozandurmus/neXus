package com.securityexpert.nexus.ui2.integration.failover;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository.RevokeResult;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;

/**
 * PO decision 2026-12-01 item 3b: an approval is withdrawn only before a run starts, and the server enforces it.
 * A run or a sequence that already consumed the approval (or its chassis parent) refuses the withdrawal with
 * {@code ALREADY_USED}, and a withdrawal racing a start lets exactly one of them win. Synthetic rows only; no executor.
 */
class CpFailoverRevokeTest {
    private static final String CLUSTER = "CLS-TEST-REVOKE";
    private static final String ACTOR = Ui2Rows.ACTOR;

    private record Unit(JooqCpFailoverRepository repository, JooqTransactionBoundary boundary, String device, String peer) {
        Set<String> members() { return Set.of(device, peer); }
    }

    private static Unit unit(Ui2PostgresFixture fixture) throws Exception {
        String device, peer;
        try (var connection = fixture.appConnection()) {
            device = Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
            Ui2Rows.insertEndpoint(connection, device);
            peer = Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
            Ui2Rows.insertEndpoint(connection, peer);
            new AuditedTransactionBoundary(new JooqTransactionBoundary(DSL.using(connection, SQLDialect.POSTGRES)))
                .inTransaction(ACTOR, "synthetic_enrollment", dsl -> dsl.execute(
                    "update devices set vendor_hint='check_point',role='gateway',cluster_member_ref={0}", CLUSTER));
        }
        var boundary = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        return new Unit(new JooqCpFailoverRepository(boundary, true, JobWindowTestPolicy.PERMISSIVE), boundary, device, peer);
    }

    private static JooqCpFailoverRepository.RequestApproval approve(Unit u, String vs) {
        return u.repository().createRequestApproval(UUID.randomUUID().toString(), CLUSTER, vs, CLUSTER, u.members(),
            Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600), "Synthetic approval", ACTOR, "check_point",
            JooqCpFailoverRepository.ADMIN_SINGLE);
    }
    private static JooqCpFailoverRepository.Decision start(Unit u, JooqCpFailoverRepository.RequestApproval a) {
        return u.repository().requestBound(CLUSTER, a.approval().vsId(), Instant.now(), ACTOR, u.device(), false, "check_point",
            u.members(), a.approval().id(), a.revision(), a.executionNonce(), true, a.policy());
    }
    private static java.time.OffsetDateTime revokedAt(Unit u, String approvalId) {
        return u.boundary().inTransaction(dsl -> dsl.fetchOne("select revoked_at from failover_approval where approval_id={0}",
            approvalId).get("revoked_at", java.time.OffsetDateTime.class));
    }
    private static int count(Unit u, String sql, Object... binds) {
        return u.boundary().inTransaction(dsl -> dsl.fetchOne(sql, binds).get(0, Integer.class));
    }

    @Test
    void anApprovalWithNoRunIsWithdrawnOnceAndAnUnknownIdIsNotFound() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_revoke_free")) {
            var u = unit(fixture);
            var approval = approve(u, null);
            assertEquals(RevokeResult.REVOKED, u.repository().revoke(approval.approval().id(), ACTOR));
            assertNotNull(revokedAt(u, approval.approval().id()));
            assertEquals(RevokeResult.ALREADY_REVOKED, u.repository().revoke(approval.approval().id(), ACTOR));
            assertEquals(RevokeResult.NOT_FOUND, u.repository().revoke(UUID.randomUUID().toString(), ACTOR));
            assertEquals("APPROVAL_REVOKED", start(u, approval).code(), "a withdrawn approval starts nothing");
            assertEquals(0, count(u, "select count(*) from failover_run where approval_id={0}", approval.approval().id()));
        }
    }

    @Test
    void anApprovalConsumedByARunInAnyStateRefusesTheWithdrawalAndStaysUnrevoked() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_revoke_run")) {
            var u = unit(fixture);
            for (String state : List.of("PLANNED", "PRECHECK", "FAILING_OVER", "SWITCHED", "POSTCHECK", "RETURNING", "DONE", "STOPPED")) {
                var approval = approve(u, null);
                var decision = start(u, approval);
                assertEquals("ADMITTED", decision.code(), state);
                if (!"PLANNED".equals(state)) u.repository().state(decision.runId(), state, state, null, null, null);
                assertEquals(RevokeResult.ALREADY_USED, u.repository().revoke(approval.approval().id(), ACTOR), state);
                assertNull(revokedAt(u, approval.approval().id()), "a refused withdrawal changes nothing: " + state);
                // The refusal is stable: asking again answers the same.
                assertEquals(RevokeResult.ALREADY_USED, u.repository().revoke(approval.approval().id(), ACTOR), state);
                u.repository().state(decision.runId(), "DONE", "DONE", "SYNTHETIC", null, null);
            }
        }
    }

    @Test
    void aSequenceAndItsDerivedApprovalsRefuseTheWithdrawalThroughEitherId() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_revoke_sequence")) {
            var u = unit(fixture);
            var steps = List.of(new JooqCpFailoverRepository.SequenceStep("12",
                UUID.nameUUIDFromBytes((CLUSTER + ":12").getBytes(StandardCharsets.UTF_8)).toString()));
            var chassis = u.repository().createRequestApproval(UUID.randomUUID().toString(), CLUSTER, null,
                UUID.nameUUIDFromBytes(CLUSTER.getBytes(StandardCharsets.UTF_8)).toString(), u.members(),
                Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600), "Synthetic approval", ACTOR, "check_point",
                JooqCpFailoverRepository.ADMIN_SINGLE, JooqCpFailoverRepository.OPERATION_ALL_VIRTUAL_SYSTEMS);
            var decision = u.repository().requestSequence(CLUSTER, ACTOR, u.device(), u.members(), chassis.approval().id(),
                chassis.revision(), chassis.executionNonce(), true, chassis.policy(), steps, null, false);
            assertEquals("ADMITTED", decision.code());
            String child = u.boundary().inTransaction(dsl -> dsl.fetchOne("select approval_id from failover_run where run_id={0}",
                decision.runId()).get(0, String.class));
            assertEquals(RevokeResult.ALREADY_USED, u.repository().revoke(chassis.approval().id(), ACTOR));
            assertEquals(RevokeResult.ALREADY_USED, u.repository().revoke(child, ACTOR));
            assertNull(revokedAt(u, chassis.approval().id()));
            assertNull(revokedAt(u, child));

            // A derived approval whose own run was never created is still bound to its chassis parent's sequence.
            String orphan = UUID.randomUUID().toString();
            new AuditedTransactionBoundary(u.boundary()).inTransaction(ACTOR, "synthetic_child_row", dsl -> dsl.execute(
                "insert into failover_approval(approval_id,cluster_ref,vs_id,window_from,window_until,reason,approved_by,approved_at,"
                    + "vendor,request_revision,unit_ref,member_set_revision,target_member_ids,operation,policy,policy_version,"
                    + "initiated_by,execution_nonce,warning_confirmed_at,parent_approval_id) "
                    + "select {0},cluster_ref,'99',window_from,window_until,reason,approved_by,approved_at,vendor,1,{1},"
                    + "member_set_revision,target_member_ids,'FAILOVER',policy,policy_version,initiated_by,{2},clock_timestamp(),"
                    + "approval_id from failover_approval where approval_id={3}",
                orphan, UUID.randomUUID().toString(), UUID.randomUUID().toString(), chassis.approval().id()));
            assertEquals(RevokeResult.ALREADY_USED, u.repository().revoke(orphan, ACTOR));
            assertNull(revokedAt(u, orphan));
        }
    }

    @Test
    void aWithdrawalAfterTheRequestConsumedTheApprovalAndTheOtherOrderBothRefuse() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_revoke_orders")) {
            var u = unit(fixture);
            var first = approve(u, null);
            var run = start(u, first);
            assertEquals("ADMITTED", run.code());
            assertEquals(RevokeResult.ALREADY_USED, u.repository().revoke(first.approval().id(), ACTOR), "request first, then revoke");
            u.repository().state(run.runId(), "DONE", "DONE", "SYNTHETIC", null, null);

            var second = approve(u, null);
            assertEquals(RevokeResult.REVOKED, u.repository().revoke(second.approval().id(), ACTOR));
            assertEquals("APPROVAL_REVOKED", start(u, second).code(), "revoke first, then request");
        }
    }

    @Test
    void aWithdrawalRacingAStartLetsExactlyOneWin() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_revoke_race")) {
            var u = unit(fixture);
            int startWon = 0, revokeWon = 0;
            for (int round = 0; round < 12; round++) {
                var approval = approve(u, null);
                var gate = new CountDownLatch(1);
                try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
                    var revoke = pool.submit(() -> { gate.await(); return u.repository().revoke(approval.approval().id(), ACTOR); });
                    var request = pool.submit(() -> { gate.await(); return start(u, approval); });
                    gate.countDown();
                    RevokeResult revoked = revoke.get(20, TimeUnit.SECONDS);
                    var decision = request.get(20, TimeUnit.SECONDS);
                    boolean revokeWins = revoked == RevokeResult.REVOKED;
                    boolean startWins = "ADMITTED".equals(decision.code());
                    assertTrue(revokeWins ^ startWins, "exactly one wins: " + revoked + " / " + decision.code());
                    if (revokeWins) {
                        revokeWon++;
                        assertEquals("APPROVAL_REVOKED", decision.code());
                        assertEquals(0, count(u, "select count(*) from failover_run where approval_id={0}", approval.approval().id()));
                    } else {
                        startWon++;
                        assertEquals(RevokeResult.ALREADY_USED, revoked);
                        assertNull(revokedAt(u, approval.approval().id()));
                        u.repository().state(decision.runId(), "DONE", "DONE", "SYNTHETIC", null, null);
                    }
                }
            }
            assertEquals(12, startWon + revokeWon);
        }
    }
}
