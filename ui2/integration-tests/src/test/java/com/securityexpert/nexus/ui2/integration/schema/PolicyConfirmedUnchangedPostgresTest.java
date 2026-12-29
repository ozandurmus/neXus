package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;

/** Which rows of a changed-only collection confirm a stored Check Point policy unchanged, and since when. */
class PolicyConfirmedUnchangedPostgresTest {
    private static final String OLD = "2026-12-03T06:00:00Z";

    @Test
    void onlyACompletedCollectionThatReusedTheDomainConfirmsTheStoredPolicy() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_confirmed")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            try (var db = fixture.appConnection()) {
                String credential = Ui2Rows.insertCredentialReference(db);
                Ui2Rows.insertDevice(db, "cp-1", credential, "ENROLLED");
                Ui2Rows.insertDevice(db, "pan-1", credential, "ENROLLED");
            }
            var policies = new PolicySnapshotRepository(tx);
            store(policies, "cp-a", "cp-1", "CP", "d1", OLD);
            store(policies, "cp-other", "cp-1", "CP", "d2", OLD);
            store(policies, "pan-a", "pan-1", "PAN", "dg-a", OLD);
            assertTrue(policies.confirmedUnchanged().isEmpty(), "a stored read alone confirms nothing");

            // A failed and a cancelled collection confirm nothing, although their domain row says the domain was reused.
            job(tx, "failed", "cp-1", "FAILED");
            domain(tx, "failed", "cp-1", "d1", "REUSED", true);
            job(tx, "cancelled", "cp-1", "CANCELLED");
            domain(tx, "cancelled", "cp-1", "d1", "REUSED", true);
            // A completed collection that did not reach d1, or did not finish it, confirms nothing about d1.
            job(tx, "elsewhere", "cp-1", "COMPLETED");
            domain(tx, "elsewhere", "cp-1", "d9", "REUSED", true);
            domain(tx, "elsewhere", "cp-1", "d1", "REUSED", false);
            assertTrue(policies.confirmedUnchanged().isEmpty());

            job(tx, "reused", "cp-1", "COMPLETED");
            domain(tx, "reused", "cp-1", "d1", "REUSED", true);
            domain(tx, "reused", "pan-1", "dg-a", "REUSED", true);
            Instant first = attempted(tx, "reused", "d1");
            assertEquals(Set.of("cp-a"), policies.confirmedUnchanged().keySet(), "only the reused domain, only Check Point");
            assertEquals(first, policies.confirmedUnchanged("cp-a").orElseThrow());
            assertTrue(policies.confirmedUnchanged("cp-other").isEmpty());
            assertTrue(policies.confirmedUnchanged("not-stored").isEmpty());
            assertTrue(policies.confirmedUnchanged("").isEmpty());

            // A later failed collection neither refreshes nor removes it.
            job(tx, "failed-later", "cp-1", "FAILED");
            domain(tx, "failed-later", "cp-1", "d1", "REUSED", true);
            assertEquals(first, policies.confirmedUnchanged("cp-a").orElseThrow());
            job(tx, "reused-later", "cp-1", "COMPLETED");
            domain(tx, "reused-later", "cp-1", "d1", "REUSED", true);
            assertEquals(attempted(tx, "reused-later", "d1"), policies.confirmedUnchanged("cp-a").orElseThrow());

            // A full read of the domain that did not replace the stored row (package gone, or held back): nothing is left to
            // confirm, also after later reuses.
            job(tx, "read", "cp-1", "COMPLETED");
            domain(tx, "read", "cp-1", "d1", "COLLECTED", true);
            job(tx, "reused-after-read", "cp-1", "COMPLETED");
            domain(tx, "reused-after-read", "cp-1", "d1", "REUSED", true);
            assertTrue(policies.confirmedUnchanged("cp-a").isEmpty());

            // The row is stored again by a read; the next reuse confirms that version.
            store(policies, "cp-a", "cp-1", "CP", "d1", now(tx).toString());
            assertTrue(policies.confirmedUnchanged("cp-a").isEmpty(), "no reuse since the read");
            job(tx, "reused-again", "cp-1", "COMPLETED");
            domain(tx, "reused-again", "cp-1", "d1", "REUSED", true);
            assertEquals(attempted(tx, "reused-again", "d1"), policies.confirmedUnchanged("cp-a").orElseThrow());
        }
    }

    private static void store(PolicySnapshotRepository policies, String id, String source, String vendor, String container, String at) {
        assertTrue(policies.save(new PolicySnapshotRepository.Stored(id, at,
                "{\"id\":\"" + id + "\",\"sourceId\":\"" + source + "\",\"vendor\":\"" + vendor + "\",\"containerId\":\"" + container + "\"}",
                "{\"sections\":[],\"objects\":{},\"failures\":[]}"), "synthetic-actor", "policy_collect_publish"));
    }

    /** Claims a collection job and ends it in the given state. */
    private static void job(TransactionBoundary tx, String id, String source, String state) {
        assertTrue(new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE).insertRequestedIfAbsentForRun(id, id, "cp_policy_collect",
                "run-" + id, "read", "cp_policy_collect", "synthetic-actor", "policy_collect").isPresent());
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(
                "insert into policy_collection_request(job_id, source_id, domain_ref, automatic) values ({0},{1},'',false)", id, source));
        var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
        var claim = leases.claimNext("general-delivery", List.of("cp_policy_collect"), Duration.ofMinutes(10)).orElseThrow();
        assertEquals(id, claim.jobId());
        assertTrue(leases.transitionState(id, claim.leaseEpoch(), "CLAIMED", "EXECUTING", "synthetic-actor", "policy_collect"));
        var collection = new PolicyCollectionRepository(tx, JobWindowTestPolicy.PERMISSIVE);
        if (state.equals("COMPLETED")) assertTrue(collection.publish(id, claim.leaseEpoch(), List.of(), "synthetic-actor"));
        else if (state.equals("FAILED")) assertTrue(collection.publish(id, claim.leaseEpoch(), List.of(), "synthetic-actor",
                "POLICY_READ_FAILED"));
        else assertTrue(leases.transitionState(id, claim.leaseEpoch(), "EXECUTING", state, "synthetic-actor", "job_cancel_finish", state));
    }

    private static void domain(TransactionBoundary tx, String job, String source, String domain, String status, boolean complete) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(
                "insert into cp_policy_domain_run(job_id, source_id, domain_ref, status, complete) values ({0},{1},{2},{3},{4}::boolean)",
                job, source, domain, status, complete));
    }

    private static Instant attempted(TransactionBoundary tx, String job, String domain) {
        return tx.inTransaction(db -> db.fetchOne("select attempted_at from cp_policy_domain_run where job_id = {0} and domain_ref = {1}",
                job, domain).get(0, java.time.OffsetDateTime.class).toInstant());
    }

    private static Instant now(TransactionBoundary tx) {
        return tx.inTransaction(db -> db.fetchOne("select clock_timestamp()").get(0, java.time.OffsetDateTime.class).toInstant());
    }
}
