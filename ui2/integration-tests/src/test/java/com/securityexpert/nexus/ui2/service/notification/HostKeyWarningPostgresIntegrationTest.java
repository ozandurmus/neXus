package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.CollectionEngineRows;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.discovery.JooqManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.SshHostKeyPolicyStore;

/**
 * The SSH host key warning on real PostgreSQL 16: observations written by the production policy store, mail produced by the
 * production router tick. Synthetic names and 192.0.2.x only.
 */
class HostKeyWarningPostgresIntegrationTest {
    private static final String HOST = "192.0.2.20";
    private static final String KEY_A = "a".repeat(64);
    private static final String KEY_B = "b".repeat(64);
    private static final String CHANGED = "SSH host key changed, connection ";

    /** The table cell of the unreachable event; the advice text also says "unreachable". */
    private static final String UNREACHABLE = " | Unreachable";

    private Ui2PostgresFixture fixture;
    private TransactionBoundary tx;
    private SshHostKeyPolicyStore policy;
    private String device;
    private String endpoint;

    @BeforeEach
    void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("host_key_warning_pg");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        policy = new SshHostKeyPolicyStore(tx);
        try (Connection db = fixture.migrateConnection()) {
            device = Ui2Rows.insertDevice(db, Ui2Rows.insertCredentialReference(db), "ENROLLED");
            endpoint = Ui2Rows.insertEndpoint(db, device);
            audited(db, "update devices set observed_hostname = 'FW-TANGO-04' where device_id = '" + device + "'");
            audited(db, "update notification_routes set enabled = (type = 'device_health'), "
                    + "recipients = 'ops@example.invalid', updated_by = '" + Ui2Rows.ACTOR + "'");
        }
    }

    @AfterEach
    void drop() {
        if (fixture != null) fixture.close();
    }

    private static void audited(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (var statement = db.createStatement()) {
                statement.execute(sql);
            }
            db.commit();
        } catch (SQLException failure) {
            db.rollback();
            throw failure;
        } finally {
            db.setAutoCommit(true);
        }
    }

    /** A claimed read job of the device; {@code observe} only trusts a live lease. */
    private String claimedJob() throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            String job = CollectionEngineRows.insertJobWithCapability(db, device, "cp_system_log_collect");
            audited(db, "update jobs set state='CLAIMED', lease_worker_id='general-synthetic', lease_epoch=1, "
                    + "lease_expires_at=now()+interval '10 minutes' where job_id='" + job + "'");
            audited(db, "update jobs set state='EXECUTING' where job_id='" + job + "'");
            return job;
        }
    }

    private void finish(String job, String state, String reason) throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            audited(db, "update jobs set state='" + state + "', finished_at=now(), terminal_reason="
                    + (reason == null ? "null" : "'" + reason + "'") + " where job_id='" + job + "'");
        }
    }

    /** One connection that meets {@code presented} while {@code pinned} is recorded; returns the job. */
    private String sighting(String presented, String pinned) throws SQLException {
        String job = claimedJob();
        boolean allowed = policy.observe(job, 1, false, endpoint, HOST, 22, "ssh-ed25519", presented, pinned);
        finish(job, allowed ? "COMPLETED" : "FAILED", null);
        return job;
    }

    private void accept(String presented) {
        String id = tx.inTransaction(dsl -> dsl.fetchOne("select observation_id from ssh_host_key_observation "
                + "where presented_fingerprint = {0}", presented).get(0, String.class));
        var pins = new JooqManagementEndpointSshTrustRepository(tx);
        if (pins.findActiveFingerprint(HOST, 22, "ssh-ed25519").isEmpty()) {
            String expected = presented.equals(KEY_B) ? KEY_A : KEY_B;
            assertTrue(pins.enroll(HOST, 22, "ssh-ed25519", expected, "fixture-actor", Instant.EPOCH, false));
        }
        assertTrue(policy.resolve(id, "fixture-actor", true, value -> new JooqManagementEndpointSshTrustRepository(
                value.transaction()).enroll(value.address(), value.port(), value.algorithm(), value.fingerprint(),
                        "fixture-actor", value.seenAt(), !value.newAlgorithm())));
    }

    /** One router cycle, as after a restart: everything it remembers is in the database. */
    private List<String> mail() {
        List<String> bodies = new ArrayList<>();
        NotificationSettings settings = new NotificationSettings(false, "192.0.2.10", 514, "udp", 16, true, "192.0.2.25",
                25, false, "overwatch@example.invalid", null, false, false, null, List.of(),
                NotificationSettings.IDENTITY_RAW);
        tx.inTransaction(dsl -> {
            NotificationMailRouter.tick(dsl, settings, NotificationIdentity.raw(),
                    (s, recipients, subject, body) -> bodies.add(body));
            return null;
        });
        return bodies;
    }

    private static long occurrences(List<String> bodies, String text) {
        return bodies.stream().mapToLong(b -> b.split(java.util.regex.Pattern.quote(text), -1).length - 1).sum();
    }

    @Test
    void aCompletedJobWithAWarnedMismatchWarnsOnceHoweverOftenTheKeyIsSeen() throws Exception {
        assertTrue(mail().isEmpty(), "nothing changed, nothing sent");
        String job = sighting(KEY_B, KEY_A);
        // The job link is in the batch line; the text body prints links only when a public base URL is set.
        var batch = tx.inTransaction(dsl -> {
            try {
                return NotificationMailRouter.collect(dsl, "device_health", 0, Instant.EPOCH, NotificationIdentity.raw());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        });
        assertTrue(batch.lines().stream().anyMatch(l -> l.endsWith(CHANGED + "allowed  /operations/jobs/" + job)),
                batch.lines().toString());

        List<String> first = mail();
        assertEquals(1, first.size(), first.toString());
        assertTrue(first.getFirst().contains("FW-TANGO-04"), first.getFirst());
        assertTrue(first.getFirst().contains(CHANGED + "allowed"), first.getFirst());
        assertTrue(first.getFirst().contains("replaced or reinstalled"), first.getFirst());
        assertFalse(first.getFirst().contains(KEY_B), "no fingerprint");
        assertFalse(first.getFirst().contains(HOST), "no address");

        for (int i = 0; i < 4; i++) sighting(KEY_B, KEY_A);
        assertTrue(mail().isEmpty(), "later sightings of the same observation send nothing");
    }

    @Test
    void aRefusedJobWarnsAndAFailedSendIsRetried() throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            audited(db, "update ssh_trust_settings set mode = 'STRICT'");
        }
        sighting(KEY_B, KEY_A);
        NotificationSettings settings = new NotificationSettings(false, "192.0.2.10", 514, "udp", 16, true, "192.0.2.25",
                25, false, "overwatch@example.invalid", null, false, false, null, List.of(),
                NotificationSettings.IDENTITY_RAW);
        tx.inTransaction(dsl -> {
            NotificationMailRouter.tick(dsl, settings, NotificationIdentity.raw(), (s, r, subject, body) -> {
                throw new IOException("synthetic relay refusal");
            });
            return null;
        });
        List<String> retried = mail();
        assertEquals(1, retried.size(), retried.toString());
        assertTrue(occurrences(retried, CHANGED + "refused") > 0, retried.toString());
        assertTrue(mail().isEmpty());
    }

    @Test
    void anAcceptedKeyThenAnotherKeyWarnsAgainAndSoDoesAReopenedObservation() throws Exception {
        sighting(KEY_B, KEY_A);
        assertEquals(1, mail().size());
        accept(KEY_B);
        assertTrue(mail().isEmpty(), "accepting sends nothing");

        sighting(KEY_A, KEY_B); // another key than the accepted one: a new observation
        assertEquals(1, mail().size());
        accept(KEY_A);
        assertTrue(mail().isEmpty());

        sighting(KEY_B, KEY_A); // the first observation again, re-opened from ACCEPTED
        assertEquals(1, mail().size());
        sighting(KEY_B, KEY_A);
        assertTrue(mail().isEmpty());
    }

    @Test
    void anObservationNoJobExplainsStillGivesALine() throws Exception {
        policy.observe("job-absent", 1, false, "endpoint-absent", "192.0.2.21", 22, "ssh-ed25519", KEY_B, KEY_A);
        List<String> sent = mail();
        assertEquals(1, sent.size(), sent.toString());
        assertTrue(sent.getFirst().contains("device unknown"), sent.getFirst());
        assertTrue(sent.getFirst().contains(CHANGED + "refused"), sent.getFirst());
        assertTrue(mail().isEmpty());
    }

    @Test
    void threeHostKeyRefusalsAreNotReportedAsUnreachable() throws Exception {
        for (int i = 0; i < 3; i++) finish(claimedJob(), "FAILED", "connect_failed: host_key_rejected: synthetic");
        assertEquals(0, occurrences(mail(), UNREACHABLE));
        for (int i = 0; i < 3; i++) finish(claimedJob(), "FAILED", "connect_failed: synthetic timed out");
        assertTrue(occurrences(mail(), UNREACHABLE) > 0);
    }
}
