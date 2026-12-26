package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqCredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.SourceKind;

/**
 * F5_REGULAR_READ_CONTRACT_2026_12_25.md 4.3 on PostgreSQL: what the ended jobs say about logins, per unit and per run, the
 * hold on the credential failure alert, and a read whose only unread classes are the count-only ones. Synthetic values only.
 */
class F5LoginHoldStorageTest {

    private static final String ACTOR = "actor-synthetic";
    private static final List<String> TYPES = List.of("device_confirm_f5_bigip", "f5_bigip_topology_read");

    private static Ui2PostgresFixture fixture;
    private static JooqTransactionBoundary transactions;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("f5_login_hold");
        transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static String credential() throws SQLException {
        try (Connection db = fixture.appConnection()) {
            return Ui2Rows.insertCredentialReference(db);
        }
    }

    private static void write(String... statements) throws SQLException {
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "f5_fixture");
            try (Statement statement = db.createStatement()) {
                for (String sql : statements) {
                    statement.execute(sql);
                }
            }
            db.commit();
        }
    }

    private static String unit(String credential) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        write(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED").replace("harness-vendor", "f5_bigip"));
        return id;
    }

    /** An F5 read job; {@code loggedIn} null: it made no login attempt. */
    private static String job(String device, String key, String state, String reason, Boolean loggedIn, int minute)
            throws SQLException {
        String id = Ui2Rows.opaqueId("job");
        write("INSERT INTO jobs(job_id, job_type, target_kind, target_device_id, submitted_by_actor_fingerprint, state, "
                + "action_class, idempotency_key, terminal_reason, finished_at) VALUES ('" + id + "', "
                + "'f5_bigip_topology_read', 'device', '" + device + "', '" + ACTOR + "', '" + state + "', 'read', '" + key + "', "
                + (reason == null ? "null" : "'" + reason + "'") + ", "
                + (minute < 0 ? "null" : "timestamptz '2026-12-26 06:00:00Z' + interval '" + minute + " minutes'") + ")");
        if (loggedIn != null) {
            write("INSERT INTO job_step_attempt(attempt_id, job_id, lease_epoch, step_index, step_kind, action_class, "
                    + "matched_expectation) VALUES ('" + Ui2Rows.opaqueId("att") + "', '" + id + "', 1, 0, 'f5_read_s1', "
                    + "'read', " + loggedIn + ")");
        }
        return id;
    }

    @Test
    void aUnitAndARunSayWhichLoginsWereRefusedAndAnUnreachedUnitSaysNothing() throws SQLException {
        String shared = credential();
        String accepted = unit(shared);
        String refused = unit(shared);
        String unreachable = unit(shared);
        String elsewhere = unit(credential());
        String run = "run-00000001";
        job(accepted, "k1:bulk:" + run, "COMPLETED", "F5_READ_COMPLETE", true, 1);
        job(refused, "k2:bulk:" + run, "FAILED", "AUTH_FAILED", false, 2);
        job(unreachable, "k3:bulk:" + run, "FAILED", "TCP_CONNECT_FAILED", false, 3);
        job(elsewhere, "k4:bulk:" + run, "FAILED", "AUTH_FAILED", false, 4);
        String current = job(unit(shared), "k5:bulk:" + run, "EXECUTING", null, null, -1);
        String single = job(accepted, "k6", "REQUESTED", null, null, -1);

        F5LoginHistory history = F5LoginHistory.of(transactions, TYPES);
        assertEquals(new F5LoginHistory.Run(1, 1), history.run(current, shared).orElseThrow(), "the other account apart");
        assertEquals(Optional.empty(), history.run(single, shared), "a single start belongs to no run");
        assertFalse(history.unit(accepted).lastLoginRefused());
        assertEquals(Optional.of(Instant.parse("2026-12-26T06:01:00Z")), history.unit(accepted).lastLoginAt());
        assertTrue(history.unit(refused).lastLoginRefused());
        assertEquals(F5LoginHistory.Unit.NEVER, history.unit(unreachable));

        job(refused, "k7", "COMPLETED", "F5_READ_COMPLETE", true, 9);
        assertFalse(history.unit(refused).lastLoginRefused(), "a later login of the unit ends it");
    }

    @Test
    void theHoldIsSetOnceOnTheOpenAlertAndEndsWithTheNextLogin() {
        var alerts = new JooqCredentialFailureAlertRepository(transactions);
        String reference = "synthetic-f5-reference";
        assertFalse(alerts.hold(reference, "dev-a"), "no alert, nothing to hold");
        alerts.recordAuthenticationFailure(reference, "f5_bigip", null, "dev-a");
        assertTrue(alerts.hasOpenAlert(reference));
        assertFalse(alerts.isHeld(reference), "one refusal alone holds nothing");
        assertTrue(alerts.hold(reference, "dev-a"));
        assertFalse(alerts.hold(reference, "dev-b"), "notified once");
        alerts.recordAuthenticationFailure(reference, "f5_bigip", null, "dev-b");
        assertTrue(alerts.isHeld(reference));
        assertFalse(alerts.isHeld("synthetic-other-reference"));
        assertTrue(alerts.closeOnSuccess(reference));
        assertFalse(alerts.isHeld(reference));
    }

    @Test
    void aReadWithoutOnlyTheCountOnlyClassesCountsAsReadAndAFailedClassDoesNot() throws SQLException {
        var repository = new JooqTopologySourceRepository(transactions);
        String f5 = unit(credential());
        Instant first = Instant.parse("2026-12-26T06:00:00Z");
        String counted = finish(repository, f5, first, Outcome.PARSER_NOT_VALIDATED);
        assertEquals(Optional.empty(), repository.latestCompleteRun(f5));
        assertEquals(counted, repository.latestReadRun(f5).orElseThrow().runId());
        finish(repository, f5, first.plusSeconds(3600), Outcome.DEVICE_ERROR);
        assertEquals(counted, repository.latestReadRun(f5).orElseThrow().runId());
    }

    /** A run in which every data class answered except S8, which ended {@code pools}. */
    private static String finish(JooqTopologySourceRepository repository, String device, Instant at, Outcome pools) {
        String run = repository.startRun(ACTOR, device, SourceKind.F5_BIGIP, at);
        List<RequestResult> results = java.util.Arrays.stream(Request.values())
                .filter(r -> r.kind() == SourceKind.F5_BIGIP)
                .map(r -> new RequestResult(r, r == Request.S8 ? pools : Outcome.NO_OBJECTS_RETURNED, null, at, List.of()))
                .toList();
        repository.finishRun(ACTOR, run, at, "CLASS_NOT_READ", results);
        return run;
    }
}
