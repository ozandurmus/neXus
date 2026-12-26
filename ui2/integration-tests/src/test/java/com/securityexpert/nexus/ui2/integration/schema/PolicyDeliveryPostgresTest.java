package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.List;
import java.util.Map;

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
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Delivery;

/** What the collection's own rows prove about a stored policy its manager stopped delivering. */
class PolicyDeliveryPostgresTest {
    private static final String OLD = "2026-12-03T06:00:00Z";

    @Test
    void onlyACompletedReadOfTheContainerProvesThatAPolicyIsGone() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_delivery")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            try (var db = fixture.appConnection()) {
                String credential = Ui2Rows.insertCredentialReference(db);
                Ui2Rows.insertDevice(db, "pan-1", credential, "ENROLLED");
                Ui2Rows.insertDevice(db, "cp-1", credential, "ENROLLED");
            }
            var policies = new PolicySnapshotRepository(tx);
            store(policies, "pan-a", "pan-1", "PAN", "dg-a", OLD);
            store(policies, "pan-gone", "pan-1", "PAN", "dg-gone", OLD);
            store(policies, "cp-gone", "cp-1", "CP", "d1", OLD);
            store(policies, "cp-reused", "cp-1", "CP", "d2", OLD);
            store(policies, "cp-domain-gone", "cp-1", "CP", "d3", OLD);
            store(policies, "cp-read", "cp-1", "CP", "d1", "2099-01-01T00:00:00Z");

            assertStatus(policies, Delivery.NOT_KNOWN, "pan-a", "pan-gone", "cp-gone", "cp-reused", "cp-domain-gone", "cp-read");

            // A failed read, a read with warnings and a device-group-scoped read prove nothing about another group.
            job(tx, "pan-failed", "pan-1", "", "FAILED", "POLICY_READ_FAILED");
            revision(tx, "pan-failed", "pan-1", "palo_alto", "dg-a");
            job(tx, "pan-partial", "pan-1", "", "COMPLETED", "PARTIAL_SNAPSHOT synthetic");
            revision(tx, "pan-partial", "pan-1", "palo_alto", "dg-a");
            job(tx, "pan-scoped", "pan-1", "dg-a", "COMPLETED", null);
            revision(tx, "pan-scoped", "pan-1", "palo_alto", "dg-a");
            assertEquals(Delivery.NOT_KNOWN, policies.delivery("pan-gone").orElseThrow().status());
            assertEquals(Delivery.DELIVERED, policies.delivery("pan-a").orElseThrow().status());

            job(tx, "pan-full", "pan-1", "", "COMPLETED", null);
            revision(tx, "pan-full", "pan-1", "palo_alto", "dg-a");
            assertEquals("COMPLETED", tx.inTransaction(db -> db.fetchOne(
                    "select terminal_reason from jobs where job_id = 'pan-full'").get(0, String.class)));
            var gone = policies.delivery("pan-gone").orElseThrow();
            assertEquals(Delivery.NOT_DELIVERED, gone.status());
            assertEquals(submitted(tx, "pan-full"), gone.since());
            job(tx, "pan-later", "pan-1", "", "COMPLETED", null);
            revision(tx, "pan-later", "pan-1", "palo_alto", "dg-a");
            assertEquals(gone, policies.delivery("pan-gone").orElseThrow(), "since is the first complete read without it");
            assertEquals(Delivery.DELIVERED, policies.delivery("pan-a").orElseThrow().status());

            // Check Point: a read of domain d1 alone says nothing about d2 and d3.
            job(tx, "cp-scoped", "cp-1", "d1", "COMPLETED", null);
            domain(tx, "cp-scoped", "cp-1", "d1", "COLLECTED");
            assertEquals(Delivery.NOT_DELIVERED, policies.delivery("cp-gone").orElseThrow().status());
            assertEquals(Delivery.DELIVERED, policies.delivery("cp-read").orElseThrow().status(), "brought by that read");
            assertStatus(policies, Delivery.NOT_KNOWN, "cp-reused", "cp-domain-gone");

            // A whole-source read: d2 was reused because nothing changed, d3 is not there any more.
            job(tx, "cp-full", "cp-1", "", "COMPLETED", null);
            domain(tx, "cp-full", "cp-1", "d1", "COLLECTED");
            domain(tx, "cp-full", "cp-1", "d2", "REUSED");
            assertEquals(Delivery.DELIVERED, policies.delivery("cp-reused").orElseThrow().status());
            assertEquals(Delivery.NOT_DELIVERED, policies.delivery("cp-domain-gone").orElseThrow().status());
            assertEquals(submitted(tx, "cp-full"), policies.delivery("cp-domain-gone").orElseThrow().since());
            assertEquals(submitted(tx, "cp-scoped"), policies.delivery("cp-gone").orElseThrow().since());

            Map<String, Delivery> all = policies.delivery();
            assertEquals(6, all.size());
            assertEquals(3, all.values().stream().filter(Delivery::notDelivered).count());
            assertTrue(policies.delivery("not-stored").isEmpty());
        }
    }

    private static void assertStatus(PolicySnapshotRepository policies, String status, String... ids) {
        for (String id : ids) assertEquals(status, policies.delivery(id).orElseThrow().status(), id);
    }

    private static void store(PolicySnapshotRepository policies, String id, String source, String vendor, String container, String at) {
        assertTrue(policies.save(new PolicySnapshotRepository.Stored(id, at,
                "{\"id\":\"" + id + "\",\"sourceId\":\"" + source + "\",\"vendor\":\"" + vendor + "\",\"containerId\":\"" + container + "\"}",
                "{\"sections\":[],\"objects\":{},\"failures\":[]}"), "synthetic-actor", "policy_collect_publish"));
    }

    /** Claims the job and ends it the way the collection does; a null reason is its publication of a clean read. */
    private static void job(TransactionBoundary tx, String id, String source, String domain, String state, String reason) {
        String capability = source.startsWith("pan") ? "pan_policy_collect" : "cp_policy_collect";
        assertTrue(new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE).insertRequestedIfAbsentForRun(id, id, capability,
                "run-" + id, "read", capability, "synthetic-actor", "policy_collect").isPresent());
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(
                "insert into policy_collection_request(job_id, source_id, domain_ref, automatic) values ({0},{1},{2},false)",
                id, source, domain));
        var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
        var claim = leases.claimNext("general-delivery", List.of(capability), Duration.ofMinutes(10)).orElseThrow();
        assertEquals(id, claim.jobId());
        assertTrue(leases.transitionState(id, claim.leaseEpoch(), "CLAIMED", "EXECUTING", "synthetic-actor", "policy_collect"));
        var collection = new PolicyCollectionRepository(tx, JobWindowTestPolicy.PERMISSIVE);
        if (reason == null) assertTrue(collection.publish(id, claim.leaseEpoch(), List.of(), "synthetic-actor"));
        else if (state.equals("FAILED")) assertTrue(collection.publish(id, claim.leaseEpoch(), List.of(), "synthetic-actor", reason));
        // A warned completion needs a snapshot to publish; its state transition alone leaves the stored policies as they are.
        else assertTrue(leases.transitionState(id, claim.leaseEpoch(), "EXECUTING", state, "synthetic-actor",
                "policy_collect_publish", reason));
    }

    private static void revision(TransactionBoundary tx, String job, String source, String vendor, String container) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(
                "insert into policy_revision(source_id, vendor, container_kind, container_ref, job_id, revision_no, change_state, complete) "
                        + "values ({0},{1},'device_group',{2},{3},1,'UNCHANGED',true)", source, vendor, container, job));
    }

    private static void domain(TransactionBoundary tx, String job, String source, String domain, String status) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(
                "insert into cp_policy_domain_run(job_id, source_id, domain_ref, status, complete) values ({0},{1},{2},{3},true)",
                job, source, domain, status));
    }

    private static String submitted(TransactionBoundary tx, String job) {
        return tx.inTransaction(db -> db.fetchOne("select to_char(submitted_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') "
                + "from jobs where job_id = {0}", job).get(0, String.class));
    }
}
