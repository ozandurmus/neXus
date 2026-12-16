package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Connection;
import java.sql.SQLException;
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
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;

/**
 * V399 on a real database: the one-time Panorama config-log re-read (PO 2026-12-16) is storable in
 * policy_collection_request (the V125 mode CHECK refused it on 2026-12-16), is read back as its own mode, and the once-rule
 * holds: a second backfill of the same source is refused while the first is pending or after it completed; an automatic,
 * domain-scoped or non-Palo-Alto request for the mode is refused; an unknown mode is still refused by the database.
 */
class PolicyConfigLogBackfillModeTest {
    // 00:05 Europe/Istanbul: inside the job window, as PolicyScheduledRunHoldTest.
    private static final String ACTOR = "synthetic-actor";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyCollectionRepository repository;
    private static String credential;
    private static int counter;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.create("policy_config_log_backfill_mode");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new PolicyCollectionRepository(tx, JobWindowTestPolicy.at("2026-12-10T21:05:00Z"));
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "policy_config_log_backfill_fixture", db -> db.execute(sql, bindings));
    }

    /** An enrolled management server of the vendor with a finished discovery run, as {@code sources()} reads it. */
    private static String source(String vendor) {
        String id = "bf-src-" + (++counter);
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

    private static long count(String sql, Object... bindings) {
        return tx.inTransaction(db -> db.fetchOne(sql, bindings).get(0, Long.class));
    }

    @Test void theBackfillModeIsStoredReadBackAndOnlyOncePerSource() {
        String id = source("palo_alto");
        String job = repository.enqueue(id, "", false, ACTOR, Mode.CONFIG_LOG_BACKFILL).orElseThrow();
        assertEquals(1, count("select count(*) from policy_collection_request where job_id = {0} and mode = 'CONFIG_LOG_BACKFILL' "
            + "and source_id = {1} and not automatic", job, id));
        var request = repository.request(job).orElseThrow();
        assertEquals(Mode.CONFIG_LOG_BACKFILL, request.mode()); assertFalse(request.automatic());
        assertEquals(1, count("select count(*) from jobs where job_id = {0}", job), "the request left its job row");
        // Pending: the source is busy, so nothing else is queued for it.
        assertTrue(repository.enqueue(id, "", false, ACTOR, Mode.CONFIG_LOG_BACKFILL).isEmpty());
        // Completed: the once-rule still refuses a second backfill of the same source.
        write("update jobs set state = 'COMPLETED' where job_id = {0}", job);
        assertTrue(repository.enqueue(id, "", false, ACTOR, Mode.CONFIG_LOG_BACKFILL).isEmpty());
        assertEquals(1, count("select count(*) from policy_collection_request where source_id = {0} and mode = 'CONFIG_LOG_BACKFILL'", id));
        // A normal collection of the same source is not affected by the once-rule.
        assertTrue(repository.enqueue(id, "", false, ACTOR, Mode.FULL).isPresent());
    }

    @Test void theBackfillIsRefusedForAnAutomaticRequestADomainAndANonPaloAltoSource() {
        String pan = source("palo_alto");
        assertTrue(repository.enqueue(pan, "", true, ACTOR, Mode.CONFIG_LOG_BACKFILL).isEmpty(), "never automatic");
        assertEquals(0, count("select count(*) from policy_collection_request where source_id = {0}", pan));
        String cp = source("check_point");
        assertTrue(repository.enqueue(cp, "", false, ACTOR, Mode.CONFIG_LOG_BACKFILL).isEmpty(), "Panorama only");
        assertEquals(0, count("select count(*) from policy_collection_request where source_id = {0}", cp));
    }

    @Test void theDatabaseStillRefusesAnUnknownMode() {
        String id = source("palo_alto");
        String job = "bf-job-" + id;
        new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE).insertRequestedIfAbsentForRun(job, job, "pan_policy_collect", "run-" + id,
            "read", "pan_policy_collect", ACTOR, "policy_collect").orElseThrow();
        assertThrows(RuntimeException.class, () -> write(
            "insert into policy_collection_request(job_id, source_id, domain_ref, automatic, mode) values ({0}, {1}, '', false, 'NOT_A_MODE')", job, id));
        write("insert into policy_collection_request(job_id, source_id, domain_ref, automatic, mode) values ({0}, {1}, '', false, 'CONFIG_LOG_BACKFILL')", job, id);
        assertEquals(1, count("select count(*) from policy_collection_request where job_id = {0} and mode = 'CONFIG_LOG_BACKFILL'", job));
    }
}
