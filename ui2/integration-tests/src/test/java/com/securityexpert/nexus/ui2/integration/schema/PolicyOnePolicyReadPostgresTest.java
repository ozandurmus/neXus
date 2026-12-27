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
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService;

/** One Check Point policy read alone (V472) on a real database: admission, what stays unmoved and the job's text. */
class PolicyOnePolicyReadPostgresTest {
    private static final String ACTOR = "synthetic-actor";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyCollectionRepository repository;
    private static PolicySnapshotRepository policies;
    private static String credential;
    private static int counter;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.create("policy_one_policy_read");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new PolicyCollectionRepository(tx, JobWindowTestPolicy.PERMISSIVE);
        policies = new PolicySnapshotRepository(tx);
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "policy_one_policy_fixture", db -> db.execute(sql, bindings));
    }

    private static long count(String sql, Object... bindings) {
        return tx.inTransaction(db -> db.fetchOne(sql, bindings).get(0, Long.class));
    }

    private static String source(String vendor) {
        String id = "src-one-" + (++counter);
        String address = "198.51.100." + counter;
        write("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, disabled, "
            + "credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) "
            + "values ({0}, {1}, 'manual', true, 'ENROLLED', false, {2}, 'management_server', 'NONE', 'NONE')", id, vendor, credential);
        write("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values ({0}, {1}, 'ssh_exec', {2})",
            "ep-" + id, id, address);
        write("insert into discovery_run(run_id, vendor, management_address, credential_reference_id, requested_by_actor_fingerprint, "
            + "state, started_at, finished_at) values ({0}, {1}, {2}, {3}, {4}, 'FINISHED', now(), now())",
            "run-" + id, vendor, address, credential, ACTOR);
        return id;
    }

    private static void store(String id, String source, String vendor, String domain, String name, String at) {
        assertTrue(policies.save(new PolicySnapshotRepository.Stored(id, at,
            "{\"id\":\"" + id + "\",\"sourceId\":\"" + source + "\",\"vendor\":\"" + vendor + "\",\"containerId\":\"" + domain
                + "\",\"containerName\":\"DOM-TANGO-01\",\"name\":\"" + name + "\",\"collectedAt\":\"" + at + "\"}",
            "{\"sections\":[],\"objects\":{},\"failures\":[]}"), ACTOR, "policy_collect_publish"));
    }

    private static void finish(String jobId) {
        var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
        var claim = leases.claimNext("general-one-policy", List.of("cp_policy_collect"), Duration.ofMinutes(10)).orElseThrow();
        assertEquals(jobId, claim.jobId());
        assertTrue(leases.transitionState(jobId, claim.leaseEpoch(), "CLAIMED", "EXECUTING", ACTOR, "policy_collect"));
        assertTrue(repository.publish(jobId, claim.leaseEpoch(), List.of(), ACTOR));
    }

    private static long requests(String source) { return count("select count(*) from policy_collection_request where source_id = {0}", source); }

    @Test void anUnknownForeignOrNonCheckPointPolicyIsRefusedBeforeAJobExists() {
        String source = source("check_point"), other = source("check_point"), pan = source("palo_alto");
        store(source + "-p1", source, "CP", "domain-a", "OBJ-POLICY-01", "2026-12-20T00:00:00Z");
        store(source + "-p2", source, "CP", "domain-b", "OBJ-POLICY-02", "2026-12-20T00:00:00Z");
        store(other + "-p1", other, "CP", "domain-a", "OBJ-POLICY-03", "2026-12-20T00:00:00Z");
        store(pan + "-p1", pan, "PAN", "domain-a", "OBJ-POLICY-04", "2026-12-20T00:00:00Z");
        long jobs = count("select count(*) from jobs");

        assertTrue(repository.enqueuePolicy(source, "domain-a", "not-stored", ACTOR, Mode.CHANGED_ONLY).isEmpty());
        assertTrue(repository.enqueuePolicy(source, "domain-a", source + "-p2", ACTOR, Mode.CHANGED_ONLY).isEmpty(), "another domain");
        assertTrue(repository.enqueuePolicy(source, "domain-a", other + "-p1", ACTOR, Mode.CHANGED_ONLY).isEmpty(), "another source");
        assertTrue(repository.enqueuePolicy(pan, "domain-a", pan + "-p1", ACTOR, Mode.CHANGED_ONLY).isEmpty(), "Check Point only");
        assertTrue(repository.enqueuePolicy(source, "", source + "-p1", ACTOR, Mode.CHANGED_ONLY).isEmpty(), "needs its domain");
        assertTrue(repository.enqueuePolicy(source, "domain-a", source + "-p1", ACTOR, Mode.CONFIG_LOG_BACKFILL).isEmpty());

        assertEquals(jobs, count("select count(*) from jobs"));
        assertEquals(0, requests(source));
    }

    @Test void theOnePolicyJobNamesItsPolicyAndMovesNothingOfTheDomain() {
        String source = source("check_point");
        String chosen = source + "-chosen", other = source + "-other";
        store(chosen, source, "CP", "domain-a", "OBJ-POLICY-01", "2026-12-20T00:00:00Z");
        store(other, source, "CP", "domain-a", "OBJ-POLICY-02", "2026-12-20T00:00:00Z");
        String domainJob = repository.enqueue(source, "domain-a", false, ACTOR, Mode.CHANGED_ONLY).orElseThrow();
        write("insert into cp_policy_domain_run(job_id, source_id, domain_ref, status, complete, signal) "
            + "values ({0},{1},'domain-a','COLLECTED',true,'{\"uid\":\"published-001\"}'::jsonb)", domainJob, source);
        finish(domainJob);
        var otherDelivery = policies.delivery(other).orElseThrow();
        long history = count("select count(*) from policy_rule_history where policy_id = {0}", other);
        assertTrue(repository.beginDomain(source, "domain-a", false));
        long stamped = count("select (extract(epoch from attempted_at) * 1000000)::bigint from policy_collection_domain "
            + "where source_id = {0} and domain_ref = 'domain-a'", source);

        String job = repository.enqueuePolicy(source, "domain-a", chosen, ACTOR, Mode.FULL).orElseThrow();
        var request = repository.request(job).orElseThrow();
        assertEquals(chosen, request.policyId());
        assertEquals("domain-a", request.domainRef());
        assertTrue(request.onePolicy());
        assertFalse(request.automatic());
        assertEquals(1, count("select count(*) from audit_log where table_name = 'jobs' and row_pk = {0} "
            + "and action_id = 'policy_collect' and actor_fingerprint = {1} and operation = 'INSERT'", job, ACTOR));
        assertTrue(repository.enqueuePolicy(source, "domain-a", other, ACTOR, Mode.FULL).isEmpty(), "one job per source at a time");
        assertEquals(job, repository.latestStatus(source).orElseThrow().get("jobId"), "shown while it runs");
        assertTrue(repository.readAloneWithHits(source, chosen));
        assertFalse(repository.readAloneWithHits(source, other));
        assertEquals("{\"uid\": \"published-001\"}", repository.lastDomainSignal(source, "domain-a").orElseThrow());

        assertTrue(repository.beginDomain(request, "domain-a"));
        assertEquals(stamped, count("select (extract(epoch from attempted_at) * 1000000)::bigint from policy_collection_domain "
            + "where source_id = {0} and domain_ref = 'domain-a'", source), "the domain's read stamp does not move");

        store(chosen, source, "CP", "domain-a", "OBJ-POLICY-01", "2026-12-21T00:00:00Z");
        finish(job);
        assertEquals(domainJob, repository.latestStatus(source).orElseThrow().get("jobId"), "never the source's last read");
        assertEquals(otherDelivery, policies.delivery(other).orElseThrow(), "the other policy is not marked removed or stale");
        assertEquals(history, count("select count(*) from policy_rule_history where policy_id = {0}", other));
        assertEquals(1, count("select count(*) from policy_snapshot where policy_id = {0} "
            + "and collected_at = '2026-12-20T00:00:00Z'::timestamptz", other));
        assertEquals(1, count("select count(*) from cp_policy_domain_run where source_id = {0}", source));

        var event = new JobLogQueryService(tx).recent().stream().filter(e -> e.jobId().equals(job)).findFirst().orElseThrow();
        assertEquals("DOM-TANGO-01 / OBJ-POLICY-01", event.deviceName());
        assertEquals("policy", event.targetKind());
        var domainEvent = new JobLogQueryService(tx).recent().stream().filter(e -> e.jobId().equals(domainJob)).findFirst().orElseThrow();
        assertEquals("DOM-TANGO-01", domainEvent.deviceName());
        assertEquals("policy_container", domainEvent.targetKind());
    }
}
