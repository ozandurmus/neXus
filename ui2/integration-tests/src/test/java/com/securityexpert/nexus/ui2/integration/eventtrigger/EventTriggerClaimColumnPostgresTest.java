package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimStatementText;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;

/**
 * The dedicated claim column and the kill-switch rows (PO 2026-11-26 Q6 safeguards 1 and 4) at the claim statement, on
 * PostgreSQL, under a 60-minute job window (safeguard 6). The claim clock is fixed at 10:30 Europe/Istanbul on a past
 * date, so the slot window (06:00-07:00) is closed whatever the time of the run. Synthetic values only. Nothing in the
 * product sets {@code trigger_window_exemption} yet: these rows are written by the tests alone.
 */
class EventTriggerClaimColumnPostgresTest {
    private static final String CAPABILITY = "cp_policy_collect";
    private static final String ACTOR = "system:event-trigger";
    private static final String SOURCE = "SYNTHETIC-SOURCE-01";
    private static final List<String> ELIGIBLE = List.of(CAPABILITY);
    private static final Duration LEASE = Duration.ofMinutes(10);
    /** 10:30 Europe/Istanbul (UTC+3), business hours on, window minutes 60. */
    private static final JobWindowPolicy TEN_THIRTY = JobWindowTestPolicy.at("2026-10-08T07:30:00Z");

    private static Ui2PostgresFixture fixture;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_claim");
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    @BeforeEach
    void reset() throws Exception {
        run("delete from jobs", "delete from event_trigger_settings",
                "insert into event_trigger_settings(level, setting_key, enabled, reason, updated_by) values "
                        + "('GLOBAL', 'GLOBAL', true, 'fixture: all on', 'fixture'), "
                        + "('VENDOR', 'CHECK_POINT', true, 'fixture: all on', 'fixture'), "
                        + "('EVENT_SOURCE', '" + SOURCE + "', true, 'fixture: all on', 'fixture')");
    }

    private static JooqJobLeaseDao dao(JobWindowPolicy policy) {
        return new JooqJobLeaseDao(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)), policy);
    }

    /** One audited transaction on the owner connection. */
    private static void run(String... statements) throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            db.setAutoCommit(false);
            try (Statement st = db.createStatement()) {
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.event_trigger'");
                for (String sql : statements) st.execute(sql);
                db.commit();
            } catch (SQLException | RuntimeException failed) {
                db.rollback();
                throw failed;
            }
        }
    }

    private static void insertJob(String id, String extraColumns, String extraValues) throws SQLException {
        run("insert into jobs(job_id, job_type, capability_id, target_ref, target_kind, submitted_by_actor_fingerprint, "
                + "submitted_at, idempotency_key, action_class, state" + extraColumns + ") values ('" + id + "', '" + CAPABILITY
                + "', '" + CAPABILITY + "', 'synthetic-run', 'discovery_run', "
                + (extraColumns.contains("trigger_window_exemption") ? "'" + ACTOR + "'" : "'system:synthetic-scheduler'")
                + ", now(), '" + id + "', 'read', 'REQUESTED'" + extraValues + ")");
    }

    private static void insertExempt(String id) throws SQLException {
        insertJob(id, ", trigger_window_exemption, trigger_event_id, trigger_vendor, trigger_event_source_id",
                ", 'EVENT_TRIGGERED_POLICY', '" + UUID.randomUUID() + "', 'CHECK_POINT', '" + SOURCE + "'");
    }

    private static String state(String id) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rows = st.executeQuery("select state from jobs where job_id = '" + id + "'")) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    @Test
    void anExemptJobIsClaimedOutsideTheWindowWhenGlobalVendorAndSourceAreOn() throws Exception {
        assertFalse(TEN_THIRTY.isOpen(), "10:30 is outside every 00/06/12/18 window of 60 minutes");
        assertEquals(60, TEN_THIRTY.windowMinutes());
        insertExempt("exempt-on");
        var claimed = dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).orElseThrow();
        assertEquals("exempt-on", claimed.jobId());
        assertEquals("CLAIMED", state("exempt-on"), "inside business hours the V168 acknowledgement refusal never touches it");
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rows = st.executeQuery("select admitted_window_end, window_bypass_role from jobs where job_id = 'exempt-on'")) {
            assertTrue(rows.next());
            assertNull(rows.getTimestamp(1), "an exempt job has no window end to resume into");
            assertNull(rows.getString(2), "the exemption never overloads window_bypass_role");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"GLOBAL:GLOBAL", "VENDOR:CHECK_POINT", "EVENT_SOURCE:" + SOURCE})
    void anExemptJobIsNotClaimedWhenAnyLevelIsOffAndIsClaimedWhenItIsOnAgain(String switchRow) throws Exception {
        String level = switchRow.substring(0, switchRow.indexOf(':'));
        String key = switchRow.substring(switchRow.indexOf(':') + 1);
        insertExempt("exempt-off");
        run("update event_trigger_settings set enabled = false where level = '" + level + "' and setting_key = '" + key + "'");
        assertTrue(dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).isEmpty());
        assertEquals("REQUESTED", state("exempt-off"));
        run("update event_trigger_settings set enabled = true where level = '" + level + "' and setting_key = '" + key + "'");
        assertEquals("exempt-off", dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).orElseThrow().jobId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"GLOBAL:GLOBAL", "VENDOR:CHECK_POINT", "EVENT_SOURCE:" + SOURCE})
    void anExemptJobIsNotClaimedWhenALevelRowIsMissing(String switchRow) throws Exception {
        String level = switchRow.substring(0, switchRow.indexOf(':'));
        String key = switchRow.substring(switchRow.indexOf(':') + 1);
        insertExempt("exempt-missing");
        run("delete from event_trigger_settings where level = '" + level + "' and setting_key = '" + key + "'");
        assertTrue(dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).isEmpty(), "a missing row fails closed");
        assertEquals("REQUESTED", state("exempt-missing"));
    }

    /** An ordinary (window-bound, trigger_window_exemption NULL) job with an explicit submitted_at, minutes ago. */
    private static void insertOrdinary(String id, int minutesAgo) throws SQLException {
        run("insert into jobs(job_id, job_type, capability_id, target_ref, target_kind, submitted_by_actor_fingerprint, "
                + "submitted_at, idempotency_key, action_class, state) values ('" + id + "', '" + CAPABILITY + "', '" + CAPABILITY
                + "', 'synthetic-run', 'discovery_run', 'system:synthetic-scheduler', now() - interval '" + minutesAgo
                + " minutes', '" + id + "', 'read', 'REQUESTED')");
    }

    /** Claims until the statement returns nothing; each claim checked as an ordinary in-window claim. */
    private static List<String> claimAll(JobWindowPolicy policy) throws SQLException {
        List<String> order = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            var claimed = dao(policy).claimNext("general-" + i, ELIGIBLE, LEASE);
            if (claimed.isEmpty()) break;
            order.add(claimed.get().jobId());
        }
        return order;
    }

    /** submitted_at order, then job_id on a tie (the statement's ORDER BY for one capability). */
    private static final List<String> ORDINARY_ORDER = List.of("ordinary-a", "ordinary-b1", "ordinary-b2", "ordinary-c");

    private static void insertOrdinaryJobs() throws SQLException {
        insertOrdinary("ordinary-c", 1);
        insertOrdinary("ordinary-b2", 5);
        insertOrdinary("ordinary-a", 9);
        run("insert into jobs(job_id, job_type, capability_id, target_ref, target_kind, submitted_by_actor_fingerprint, "
                + "submitted_at, idempotency_key, action_class, state) select 'ordinary-b1', job_type, capability_id, target_ref, "
                + "target_kind, submitted_by_actor_fingerprint, submitted_at, 'ordinary-b1', action_class, state "
                + "from jobs where job_id = 'ordinary-b2'");
    }

    private static void assertClaimedAsOrdinary(List<String> ids) throws SQLException {
        for (String id : ids) {
            assertEquals("CLAIMED", state(id), id);
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select admitted_window_end, lease_epoch, window_bypass_role "
                            + "from jobs where job_id = '" + id + "'")) {
                assertTrue(rows.next());
                assertTrue(rows.getTimestamp(1) != null, "an ordinary claim is stamped with its window end: " + id);
                assertEquals(1, rows.getLong(2), "claimed exactly once: " + id);
                assertNull(rows.getString(3));
            }
        }
    }

    /**
     * Fail closed with an empty settings table (no GLOBAL, VENDOR or EVENT_SOURCE row at all): an exempt job is never
     * claimed, neither outside the window nor while the window is open, and it never blocks the ordinary jobs behind it
     * even though it was submitted first.
     */
    @Test
    void withNoSettingsRowsAtAllAnExemptJobIsNeverClaimed() throws Exception {
        run("delete from event_trigger_settings");
        insertExempt("exempt-no-rows");
        run("update jobs set submitted_at = now() - interval '30 minutes' where job_id = 'exempt-no-rows'");
        assertTrue(dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).isEmpty(), "outside the window: no claim");
        insertOrdinaryJobs();
        assertEquals(ORDINARY_ORDER, claimAll(JobWindowTestPolicy.PERMISSIVE),
                "inside the window only the ordinary jobs are claimed, in their usual order");
        assertClaimedAsOrdinary(ORDINARY_ORDER);
        assertEquals("REQUESTED", state("exempt-no-rows"));
        assertTrue(dao(JobWindowTestPolicy.PERMISSIVE).claimNext("general-last", ELIGIBLE, LEASE).isEmpty());
        assertTrue(dao(TEN_THIRTY).claimNext("general-last", ELIGIBLE, LEASE).isEmpty());
        assertEquals("REQUESTED", state("exempt-no-rows"));
    }

    /**
     * An ordinary job (trigger_window_exemption NULL) never reads event_trigger_settings: with the rows absent, all on
     * or all off, the same jobs are claimed in the same order with the same window-end stamp, and outside the window
     * none is claimed.
     */
    @ParameterizedTest
    @ValueSource(strings = {"absent", "all-on", "all-off"})
    void anOrdinaryJobIsClaimedExactlyAsBeforeWhateverTheSettingsRows(String settings) throws Exception {
        switch (settings) {
            case "absent" -> run("delete from event_trigger_settings");
            case "all-off" -> run("update event_trigger_settings set enabled = false");
            default -> { /* the fixture rows, all on */ }
        }
        insertOrdinaryJobs();
        assertTrue(dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).isEmpty(), "outside the window: no claim");
        assertEquals(ORDINARY_ORDER, claimAll(JobWindowTestPolicy.PERMISSIVE));
        assertClaimedAsOrdinary(ORDINARY_ORDER);
    }

    @Test
    void theSeededSwitchesAreOffSoNothingIsClaimedByDefault() throws Exception {
        run("delete from event_trigger_settings",
                "insert into event_trigger_settings(level, setting_key, enabled, reason, updated_by) values "
                        + "('GLOBAL', 'GLOBAL', false, 'fixture: off', 'fixture'), ('VENDOR', 'CHECK_POINT', false, 'fixture: off', 'fixture'), "
                        + "('EVENT_SOURCE', '" + SOURCE + "', false, 'fixture: off', 'fixture')");
        insertExempt("exempt-default");
        assertTrue(dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).isEmpty());
    }

    /** The blackout bounds are statement parameters 10 and 11 (the DAO fills them from 01:45 and 03:00 of the clock's day). */
    @Test
    void anExemptJobIsNotClaimedInsideTheBackupBlackoutButIsOutsideIt() throws Exception {
        insertExempt("exempt-blackout");
        Instant now = Instant.now();
        assertEquals(List.of(), claimWithBlackout(now.minusSeconds(3600).toString(), now.plusSeconds(3600).toString()),
                "the statement's clock is inside [01:45, 03:00): no claim");
        assertEquals("REQUESTED", state("exempt-blackout"));
        assertEquals(List.of(), claimWithBlackout("-infinity", "infinity"));
        assertEquals(List.of("exempt-blackout"), claimWithBlackout(now.plusSeconds(3600).toString(), now.plusSeconds(7200).toString()));
    }

    private static List<String> claimWithBlackout(String start, String end) throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            db.setAutoCommit(false);
            try {
                var dsl = DSL.using(db, SQLDialect.POSTGRES);
                dsl.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                dsl.execute("SET LOCAL app.action_id = 'fixture.claim'");
                dsl.execute("SELECT pg_advisory_xact_lock(294611)");
                List<String> claimed = dsl.fetch(ClaimStatementText.SQL, "general-first", "600", CAPABILITY, "-infinity",
                        "-infinity", "infinity", String.join(",", ScheduledBackupWindowPolicy.FLEET_JOB_TYPES),
                        ScheduledBackupWindowPolicy.ACTOR, ScheduledBackupWindowPolicy.MDS_ACTOR,
                        ScheduledBackupWindowPolicy.MDS_EXPORT, start, end).map(r -> r.get("job_id", String.class));
                db.commit();
                return new ArrayList<>(claimed);
            } catch (RuntimeException failed) {
                db.rollback();
                throw failed;
            }
        }
    }

    @Test
    void aWindowBoundJobIsStillNotClaimedOutsideItsWindowWhateverTheSwitchesSay() throws Exception {
        insertJob("normal", "", "");
        assertTrue(dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).isEmpty());
        assertEquals("REQUESTED", state("normal"));
        // The same statement the DAO issues when something else is queued: still the window end that decides.
        insertExempt("exempt-queued-too");
        assertEquals("exempt-queued-too", dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).orElseThrow().jobId());
        assertEquals("REQUESTED", state("normal"), "only the exempt job passed the closed window");
        assertTrue(dao(TEN_THIRTY).claimNext("general-second", ELIGIBLE, LEASE).isEmpty());
    }

    @Test
    void anAdministratorBypassJobKeepsItsV168BehaviourIndependentOfTheSwitches() throws Exception {
        run("update event_trigger_settings set enabled = false");
        insertJob("admin-acknowledged", ", window_bypass_role, submitted_in_business_hours, business_hours_ack_by, business_hours_ack_at",
                ", 'security_admin', true, 'synthetic-admin', now()");
        var claimed = dao(TEN_THIRTY).claimNext("general-first", ELIGIBLE, LEASE).orElseThrow();
        assertEquals("admin-acknowledged", claimed.jobId());
        assertEquals("CLAIMED", state("admin-acknowledged"));
        // Submitted outside business hours, claimed inside them without the acknowledgement: refused at claim as before.
        insertJob("admin-unacknowledged", ", window_bypass_role, submitted_in_business_hours", ", 'security_admin', false");
        assertTrue(dao(TEN_THIRTY).claimNext("general-second", ELIGIBLE, LEASE).isEmpty());
        assertEquals("REJECTED", state("admin-unacknowledged"));
    }

    @Test
    void twoConcurrentClaimersNeverBothGetTheSameExemptJob() throws Exception {
        insertExempt("exempt-race");
        int claimers = 6;
        var pool = Executors.newFixedThreadPool(claimers);
        var start = new CountDownLatch(1);
        try {
            List<Callable<String>> tasks = new ArrayList<>();
            for (int i = 0; i < claimers; i++) {
                String worker = "general-" + i;
                tasks.add(() -> {
                    start.await();
                    return dao(TEN_THIRTY).claimNext(worker, ELIGIBLE, LEASE).map(c -> c.jobId()).orElse(null);
                });
            }
            var futures = tasks.stream().map(pool::submit).toList();
            start.countDown();
            List<String> claimedBy = new ArrayList<>();
            for (var future : futures) {
                String id = future.get(30, TimeUnit.SECONDS);
                if (id != null) claimedBy.add(id);
            }
            assertEquals(List.of("exempt-race"), claimedBy, "exactly one claimer got the job");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void theColumnsRefuseAnExemptionWithAnotherActorCapabilityOrBypassRole() throws Exception {
        String base = "insert into jobs(job_id, job_type, capability_id, target_ref, target_kind, submitted_by_actor_fingerprint, "
                + "submitted_at, idempotency_key, action_class, state, trigger_window_exemption, trigger_event_id, trigger_vendor, "
                + "trigger_event_source_id%s) values ('%s', '%s', '%s', 'synthetic-run', 'discovery_run', '%s', now(), '%s', 'read', "
                + "'REQUESTED', '%s', '" + UUID.randomUUID() + "', %s, '" + SOURCE + "'%s)";
        // valid
        run(String.format(base, "", "ok", CAPABILITY, CAPABILITY, ACTOR, "ok", "EVENT_TRIGGERED_POLICY", "'CHECK_POINT'", ""));
        List<String> refused = List.of(
                String.format(base, "", "bad-actor", CAPABILITY, CAPABILITY, "system:synthetic-scheduler", "bad-actor", "EVENT_TRIGGERED_POLICY", "'CHECK_POINT'", ""),
                String.format(base, "", "bad-capability", "cp_inventory_collect", "cp_inventory_collect", ACTOR, "bad-capability", "EVENT_TRIGGERED_POLICY", "'CHECK_POINT'", ""),
                String.format(base, "", "bad-value", CAPABILITY, CAPABILITY, ACTOR, "bad-value", "EVENT_TRIGGERED_OTHER", "'CHECK_POINT'", ""),
                String.format(base, "", "bad-config", CAPABILITY, CAPABILITY, ACTOR, "bad-config", "EVENT_TRIGGERED_CONFIG", "'CHECK_POINT'", ""),
                String.format(base, "", "bad-vendor", CAPABILITY, CAPABILITY, ACTOR, "bad-vendor", "EVENT_TRIGGERED_POLICY", "null", ""),
                String.format(base, ", window_bypass_role, submitted_in_business_hours", "bad-bypass", CAPABILITY, CAPABILITY, ACTOR,
                        "bad-bypass", "EVENT_TRIGGERED_POLICY", "'CHECK_POINT'", ", 'security_admin', false"));
        for (String sql : refused) assertThrows(SQLException.class, () -> run(sql), sql);
        assertEquals("REQUESTED", state("ok"));
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        Path file;
        try (Stream<Path> files = Files.list(Ui2PostgresFixture.migrationDirectory())) {
            file = files.filter(p -> p.getFileName().toString().matches("V\\d+__event_trigger_claim_column_and_settings\\.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(file);
        try (Connection db = fixture.migrateConnection()) {
            db.setAutoCommit(false);
            try (Statement st = db.createStatement()) {
                st.execute(sql);
                st.execute(sql);
            } finally {
                db.rollback();
                db.setAutoCommit(true);
            }
        }
    }
}
