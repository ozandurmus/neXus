package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertTrue;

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
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository.Owner;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository.Permit;
import com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository;

/**
 * One policy instance holds a Check Point and a Panorama read at the same time (PO 2026-12-29): both are claimed by it,
 * and neither read's endpoint sessions take one away from the other. The owners are built as the claim loop builds them:
 * only the Check Point read is a parallel policy owner, and the fleet count sees only those sessions.
 */
class PolicyTwoReadsAdmissionPostgresTest {
    private static final String INSTANCE = "policy-synthetic";

    private record Reads(EndpointAdmissionRepository admission, Owner checkPoint, Owner panorama) {
        List<Permit> take(Owner owner, String name, int count, boolean oneEndpoint) {
            var permits = new ArrayList<Permit>();
            for (int i = 0; i < count; i++) {
                String endpoint = "198.51.100." + (oneEndpoint ? 1 : 10 + i) + ":443";
                var permit = admission.acquire(name + "-ticket-" + i, endpoint, name + "-session-" + i, owner);
                assertTrue(permit.isPresent(), name + " session " + (i + 1) + " of " + count);
                permits.add(permit.get());
            }
            return permits;
        }
    }

    private static Reads reads(Ui2PostgresFixture fixture, int checkPointSessions) throws Exception {
        var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        try (var connection = fixture.migrateConnection()) {
            connection.setAutoCommit(false);
            Ui2Rows.setAuditContext(connection, "synthetic-release", "module_release");
            try (var statement = connection.createStatement()) {
                statement.execute("select pg_advisory_xact_lock(294611)");
                statement.executeUpdate(
                        "update module_runtime_control set effective_owner='policy',fallback_enabled=false where module='policy'");
            }
            connection.commit();
        }
        var runtime = new ModuleRuntimeRepository(tx);
        assertTrue(runtime.heartbeat("policy", INSTANCE));
        var jobs = new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE);
        for (String capability : List.of("cp_policy_collect", "pan_policy_collect")) {
            jobs.insertRequestedIfAbsentForRun(capability + "-job", capability + "-key", capability, capability + "-run", "read",
                    capability, "synthetic-actor", "fixture").orElseThrow();
        }
        var leases = new JooqJobLeaseDao(tx, JobWindowTestPolicy.PERMISSIVE);
        // The second claim succeeds while the same instance's first job is still claimed.
        var cp = leases.claimNext(INSTANCE, List.of("cp_policy_collect"), Duration.ofMinutes(10)).orElseThrow();
        var pan = leases.claimNext(INSTANCE, List.of("pan_policy_collect"), Duration.ofMinutes(10)).orElseThrow();
        return new Reads(new EndpointAdmissionRepository(tx),
                new Owner(cp.jobId(), cp.leaseEpoch(), null, 0, "policy", INSTANCE,
                        runtime.generation(cp.jobId(), cp.leaseEpoch()), "POLICY", true, checkPointSessions),
                new Owner(pan.jobId(), pan.leaseEpoch(), null, 0, "policy", INSTANCE,
                        runtime.generation(pan.jobId(), pan.leaseEpoch()), "POLICY", false, 4));
    }

    @ParameterizedTest
    @ValueSource(ints = {4, 8})
    void aPanoramaReadIsNotRefusedWhileACheckPointReadHoldsAllItsSessions(int sessions) throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("policy_two_reads_cp_first_" + sessions)) {
            var reads = reads(fixture, sessions);
            reads.take(reads.checkPoint(), "cp", sessions, true);
            // The Panorama and four firewalls, one session each.
            reads.take(reads.panorama(), "pan", 5, false);
            assertTrue(reads.admission().acquire("cp-over", "198.51.100.1:443", "cp-over", reads.checkPoint()).isEmpty(),
                    "the Check Point limit is unchanged");
        }
    }

    @Test
    void aCheckPointReadKeepsAllEightSessionsWhileAPanoramaReadHoldsItsOwn() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("policy_two_reads_pan_first")) {
            var reads = reads(fixture, 8);
            var panorama = reads.take(reads.panorama(), "pan", 5, false);
            reads.take(reads.checkPoint(), "cp", 8, true);
            panorama.forEach(permit -> assertTrue(reads.admission().releaseClosed(permit)));
        }
    }
}
