package com.securityexpert.nexus.ui2.integration.collection;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimStatementText;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;

/**
 * Live 2026-12-12: a failover job queued behind the midnight collection wave waited about four minutes for a worker and
 * its approval window ended first. The claim statement now sorts failover execution jobs first and keeps one of the ten
 * global slots for them, so a full worker plus a queued collection backlog still hands the failover job to the next claim.
 * Synthetic rows only; no executor, no device transport.
 */
class FailoverClaimPriorityTest {
    private static final Duration LEASE = Duration.ofMinutes(10);
    private static final String ROUTINE = "cp_policy_collect";
    private static final String INVENTORY = "pan_inventory_collect";

    @ParameterizedTest
    @ValueSource(strings = {"cp_cluster_failover", "pan_cluster_failover", "fgt_cluster_failover"})
    void fullWorkerWithCollectionBacklogStillClaimsTheFailoverJobFirst(String failover) throws Exception {
        assertTrue(ClaimStatementText.FAILOVER_EXECUTION_JOB_TYPES.contains(failover));
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_claim_priority")) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var jobs = new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE);
            var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
            List<String> all = List.of(ROUTINE, INVENTORY, failover);

            // A routine wave fills the worker: nine collections run; the tenth slot is the failover family's.
            for (int i = 0; i < 12; i++) jobs.insertRequestedIfAbsentForRun("routine-" + i, "routine-" + i, ROUTINE,
                    "synthetic-run", "read", ROUTINE, Ui2Rows.ACTOR, "fixture").orElseThrow();
            List<String> running = new ArrayList<>();
            for (int i = 0; i < 9; i++) running.add(leases.claimNext("general-" + i, List.of(ROUTINE), LEASE).orElseThrow().jobId());
            assertEquals(9, running.size());
            assertTrue(leases.claimNext("general-9", List.of(ROUTINE), LEASE).isEmpty(),
                    "a routine job never takes the slot kept for a failover job");

            // A collection backlog queued before the failover job, on devices of its own (older submitted_at).
            for (int i = 0; i < 5; i++) {
                String device = insertDevice(fixture);
                jobs.insertRequestedIfAbsent("inventory-" + i, "inventory-" + i, INVENTORY, device, "read", INVENTORY,
                        Ui2Rows.ACTOR, "fixture").orElseThrow();
            }
            String target = insertDevice(fixture);
            jobs.insertRequestedIfAbsent("failover", "failover", failover, target, "operational-state-change", failover,
                    Ui2Rows.ACTOR, "fixture").orElseThrow();

            assertEquals("failover", leases.claimNext("general-9", all, LEASE).orElseThrow().jobId(),
                    "the failover job is claimed ahead of the older collection backlog on a full worker");
            assertTrue(leases.claimNext("general-10", all, LEASE).isEmpty(), "ten active jobs: nothing more is claimed");
            try (var db = fixture.appConnection()) {
                assertEquals(10L, Ui2Rows.count(db, "select count(*) from jobs where state in ('CLAIMED','EXECUTING')"));
                assertEquals(5L, Ui2Rows.count(db, "select count(*) from jobs where state='REQUESTED' and job_id like 'inventory-%'"));
            }
        }
    }

    @Test
    void withFreeSlotsTheFailoverJobStillPrecedesAnOlderBacklog() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("failover_claim_order")) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var jobs = new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE);
            var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
            for (int i = 0; i < 3; i++) {
                String device = insertDevice(fixture);
                jobs.insertRequestedIfAbsent("inventory-" + i, "inventory-" + i, INVENTORY, device, "read", INVENTORY,
                        Ui2Rows.ACTOR, "fixture").orElseThrow();
            }
            jobs.insertRequestedIfAbsentForRun("routine", "routine", ROUTINE, "synthetic-run", "read", ROUTINE,
                    Ui2Rows.ACTOR, "fixture").orElseThrow();
            String target = insertDevice(fixture);
            jobs.insertRequestedIfAbsent("failover", "failover", "cp_cluster_failover", target, "operational-state-change",
                    "cp_cluster_failover", Ui2Rows.ACTOR, "fixture").orElseThrow();
            List<String> all = List.of(INVENTORY, ROUTINE, "cp_cluster_failover");
            assertEquals("failover", leases.claimNext("general-first", all, LEASE).orElseThrow().jobId());
            // Behind it the existing order is unchanged: inventory before the other routine jobs.
            assertTrue(leases.claimNext("general-second", all, LEASE).orElseThrow().jobId().startsWith("inventory-"));
        }
    }

    private static String insertDevice(Ui2PostgresFixture fixture) throws Exception {
        try (var connection = fixture.appConnection()) {
            return Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
        }
    }
}
