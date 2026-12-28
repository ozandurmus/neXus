package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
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
import com.securityexpert.nexus.ui2.persistence.changes.JooqChangeFeedRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyCollectionService;

/**
 * V482 and the short read of one domain's object lists on a real database (PO 2026-12-28): what is refused, that it is
 * never counted as a policy read, how it is listed, and that the older modes are still accepted.
 */
class PolicyObjectListsReadPostgresTest {
    private static final String ACTOR = "synthetic-actor";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyCollectionRepository repository;
    private static PolicySnapshotRepository policies;
    private static String credential;
    private static int counter;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.create("policy_object_lists_read");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new PolicyCollectionRepository(tx, JobWindowTestPolicy.PERMISSIVE);
        policies = new PolicySnapshotRepository(tx);
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "policy_object_lists_fixture", db -> db.execute(sql, bindings));
    }

    private static long count(String sql, Object... bindings) {
        return tx.inTransaction(db -> db.fetchOne(sql, bindings).get(0, Long.class));
    }

    private static String source(String vendor) {
        String id = "src-lists-" + (++counter);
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

    private static void store(String source, String vendor) {
        String id = source + "-p1";
        assertTrue(policies.save(new PolicySnapshotRepository.Stored(id, "2026-12-20T00:00:00Z",
            "{\"id\":\"" + id + "\",\"sourceId\":\"" + source + "\",\"vendor\":\"" + vendor + "\",\"containerId\":\"domain-a\","
                + "\"containerName\":\"DOM-TANGO-01\",\"name\":\"OBJ-POLICY-01\",\"collectedAt\":\"2026-12-20T00:00:00Z\"}",
            "{\"sections\":[],\"objects\":{},\"failures\":[]}"), ACTOR, "policy_collect_publish"));
    }

    private static void finish(String jobId, String result) {
        var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
        var claim = leases.claimNext("general-object-lists", List.of("cp_policy_collect"), Duration.ofMinutes(10)).orElseThrow();
        assertEquals(jobId, claim.jobId());
        assertTrue(leases.transitionState(jobId, claim.leaseEpoch(), "CLAIMED", "EXECUTING", ACTOR, "policy_collect"));
        assertTrue(repository.finishWithResult(jobId, claim.leaseEpoch(), ACTOR, result, false));
    }

    private static String refusal(PolicyCollectionService service, String source, String domain) {
        return assertThrows(PolicyCollectionService.ObjectListsRefused.class,
            () -> service.collectObjectLists(source, domain, ACTOR)).code();
    }

    @Test void onlyAKnownCheckPointDomainIsReadAndABusySourceMakesNoJob() {
        String cp = source("check_point"), pan = source("palo_alto");
        store(cp, "CP");
        store(pan, "PAN");
        var service = new PolicyCollectionService(tx);
        long jobs = count("select count(*) from jobs");

        assertEquals("OBJECT_LISTS_DOMAIN_REQUIRED", refusal(service, cp, ""));
        assertEquals("OBJECT_LISTS_DOMAIN_UNKNOWN", refusal(service, cp, "domain-unknown"));
        assertEquals("OBJECT_LISTS_CHECK_POINT_ONLY", refusal(service, pan, "domain-a"));
        assertTrue(repository.enqueue(pan, "domain-a", false, ACTOR, Mode.OBJECTS).isEmpty(), "Check Point only");
        assertTrue(repository.enqueue(cp, "", false, ACTOR, Mode.OBJECTS).isEmpty(), "needs its domain");
        assertTrue(repository.enqueue(cp, "domain-a", true, ACTOR, Mode.OBJECTS).isEmpty(), "never automatic");
        assertTrue(repository.enqueuePolicy(cp, "domain-a", cp + "-p1", ACTOR, Mode.OBJECTS).isEmpty(), "takes no policy");
        assertEquals(jobs, count("select count(*) from jobs"));

        String running = repository.enqueue(cp, "domain-a", false, ACTOR, Mode.CHANGED_ONLY).orElseThrow();
        assertTrue(repository.enqueue(cp, "domain-a", false, ACTOR, Mode.OBJECTS).isEmpty(), "source busy");
        write("update jobs set state = 'CANCELLED' where job_id = {0}", running);
    }

    @Test void theReadIsStoredListedByItsNameAndNeverCountedAsAPolicyRead() {
        String source = source("check_point");
        store(source, "CP");
        String policy = source + "-p1";
        String domainJob = repository.enqueue(source, "domain-a", false, ACTOR, Mode.CHANGED_ONLY).orElseThrow();
        write("update jobs set state = 'COMPLETED', finished_at = now() where job_id = {0}", domainJob);
        var delivery = policies.delivery(policy);
        long stamps = count("select count(*) from policy_collection_domain where source_id = {0}", source);

        // Admission with the permissive window of this fixture: the service holds the real clock's job window, as for any read.
        String job = repository.enqueue(source, "domain-a", false, ACTOR, Mode.OBJECTS).orElseThrow();
        var request = repository.request(job).orElseThrow();
        assertEquals(Mode.OBJECTS, request.mode());
        assertEquals("domain-a", request.domainRef());
        assertFalse(request.automatic());
        assertEquals("OBJECTS", repository.latestStatus(source).orElseThrow().get("mode"), "named while it runs");

        finish(job, "OBJECT_LISTS_PARTIAL typesRead=21 typesUnread=1");
        assertEquals(domainJob, repository.latestStatus(source).orElseThrow().get("jobId"), "never the source's last read");
        assertNull(repository.latestStatus(source).orElseThrow().get("mode"));
        var status = new PolicyCollectionService(tx).status(job).orElseThrow();
        assertEquals(21, status.get("typesRead"));
        assertEquals(1, status.get("typesUnread"));
        assertNull(status.get("collectedAt"));
        assertEquals(delivery, policies.delivery(policy));
        assertEquals(stamps, count("select count(*) from policy_collection_domain where source_id = {0}", source));
        assertEquals(1, count("select count(*) from jobs where job_id = {0} and state = 'COMPLETED' "
            + "and terminal_reason = 'OBJECT_LISTS_PARTIAL typesRead=21 typesUnread=1'", job));

        var jobs = new JobLogQueryService(tx).recent();
        var listed = jobs.stream().filter(e -> e.jobId().equals(job)).findFirst().orElseThrow();
        assertEquals("cp_policy_object_lists", listed.jobType());
        assertEquals("policy_container", listed.targetKind());
        assertEquals("cp_policy_collect", jobs.stream().filter(e -> e.jobId().equals(domainJob)).findFirst().orElseThrow().jobType());
        var fed = new JooqChangeFeedRepository(tx).jobs(Instant.now().minus(Duration.ofDays(1)),
            Instant.now().plus(Duration.ofDays(1)), java.util.Optional.empty(), 100);
        assertEquals("cp_policy_object_lists", fed.stream().filter(r -> r.jobId().equals(job)).findFirst().orElseThrow().jobType());
    }

    @Test void onlyAListReadWholeCountsAsResolved() {
        String at = "2026-12-20T00:00:00Z";
        assertFalse(repository.inventoryResolved("src-x", "domain-a", "hosts"));
        repository.saveInventory("src-x", "domain-a", "hosts", at, inventory("hosts", "RESOLVED", at), ACTOR);
        repository.saveInventory("src-x", "domain-a", "networks", at, inventory("networks", "TYPE_INCOMPLETE", at), ACTOR);
        assertTrue(repository.inventoryResolved("src-x", "domain-a", "hosts"));
        assertFalse(repository.inventoryResolved("src-x", "domain-a", "networks"));
    }

    private static String inventory(String type, String status, String at) {
        return "{\"sourceId\":\"src-x\",\"containerId\":\"domain-a\",\"type\":\"" + type + "\",\"collectedAt\":\"" + at
            + "\",\"status\":\"" + status + "\",\"reason\":\"\",\"objects\":[],\"pages\":1,\"seconds\":0.1}";
    }

    @Test void everyOlderModeIsStillAcceptedAndAnUnknownOneIsNot() {
        String source = source("check_point");
        String job = repository.enqueue(source, "", false, ACTOR, Mode.FULL).orElseThrow();
        for (String mode : List.of("CHANGED_ONLY", "FULL", "CONFIG_LOG_BACKFILL", "OBJECTS"))
            write("update policy_collection_request set mode = {1} where job_id = {0}", job, mode);
        assertThrows(RuntimeException.class,
            () -> write("update policy_collection_request set mode = 'NOT_A_MODE' where job_id = {0}", job));
        write("update jobs set state = 'CANCELLED' where job_id = {0}", job);
    }
}
