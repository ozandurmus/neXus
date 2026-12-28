package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.EventRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeReceiverRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerDecisionLog;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerPolicyRunner;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.WindowSettings;

/**
 * The due-scope runner on a real database: a due scope with every switch on makes exactly one event-triggered policy read,
 * once; every deferral and cap keeps the scope dirty and stores why. Events arrive through the real intake store, switches
 * through the real settings service (seeded OFF). Every instant is injected. Synthetic values only.
 */
class EventTriggerPolicyRunnerPostgresTest {
    /** 10:30 Europe/Istanbul: outside the backup blackout and every pre-window guard. */
    private static final Instant T0 = Instant.parse("2026-12-28T07:30:00Z");
    private static final Instant DUE = T0.plusSeconds(120);
    private static final String ACTOR = "synthetic-actor";
    private static final String REASON = "synthetic fixture reason";

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static String credential;
    private static int counter;

    private final AtomicReference<EventTriggerTiming> timing = new AtomicReference<>(EventTriggerTiming.DEFAULTS);
    private boolean gatesApproved = true;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_runner");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    @BeforeEach
    void noRowsFromAnEarlierTest() throws SQLException {
        clear("delete from policy_collection_request", "delete from jobs", "delete from policy_scheduled_run_hold",
                "delete from manager_read_pause", "delete from event_trigger_scope",
                "update event_trigger_settings set enabled = false");
    }

    /** Cleanup on the owner connection (the application role deletes no job), in one audited transaction. */
    private static void clear(String... statements) throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            db.setAutoCommit(false);
            try (Statement st = db.createStatement()) {
                st.execute("SET LOCAL app.actor_fingerprint = 'synthetic-actor'");
                st.execute("SET LOCAL app.action_id = 'event_trigger_runner_fixture'");
                for (String sql : statements) st.execute(sql);
                db.commit();
            } catch (SQLException failed) {
                db.rollback();
                throw failed;
            }
        }
    }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "event_trigger_runner_fixture", db -> db.execute(sql, bindings));
    }

    private static long count(String sql, Object... bindings) {
        return tx.inTransaction(db -> ((Number) db.fetchOne(sql, bindings).get(0)).longValue());
    }

    private static String text(String sql, Object... bindings) {
        return tx.inTransaction(db -> db.fetchOne(sql, bindings).get(0, String.class));
    }

    /** An enrolled Check Point manager with a finished scheduled discovery run and one stored policy of one domain. */
    private static String manager(boolean withStoredPolicy) {
        String id = "mds-" + (++counter);
        String address = "198.51.100." + counter;
        write("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, disabled, "
                + "credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) "
                + "values ({0}, 'check_point', 'manual', true, 'ENROLLED', false, {1}, 'management_server', 'NONE', 'NONE')",
                id, credential);
        write("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values ({0}, {1}, 'ssh_exec', {2})",
                "ep-" + id, id, address);
        write("insert into discovery_run(run_id, vendor, management_address, credential_reference_id, requested_by_actor_fingerprint, "
                + "state, started_at, finished_at) values ({0}, 'check_point', {1}, {2}, {3}, 'FINISHED', now(), now())",
                "run-" + id, address, credential, PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR);
        if (withStoredPolicy) {
            write("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ({0}, now(), "
                    + "jsonb_build_object('sourceId', {1}::text, 'containerId', 'dom-1', 'containerName', 'Domain-TANGO', "
                    + "'vendor', 'CP'), jsonb_build_object())", "pol-" + id, id);
        }
        return id;
    }

    /** An enrolled Check Point sender, bound to the manager (null = not bound) and its domain. */
    private static String source(String managerId, String domainRef) {
        String id = "cp-src-" + (++counter);
        new JooqEventIntakeReceiverRepository(tx).addSource(ACTOR, id, "CHECK_POINT", "192.0.2." + counter, null, REASON,
                managerId, domainRef);
        return id;
    }

    private static String bound() { return source(manager(true), "dom-1"); }

    /** A succeeded policy install received at {@code at}: the scope is dirty, due 90 seconds later. */
    private static void event(String sourceId, Instant at) {
        new JooqEventIntakeEventRepository(tx).record(
                new EventRecord(sourceId, "CHECK_POINT", "POLICY_INSTALLED", "SUCCEEDED", null, at),
                new KillSwitchState(true, true, true));
    }

    private static EventTriggerSettingsService settings() {
        return new EventTriggerSettingsService(new JooqEventTriggerSettingsRepository(tx), actor -> true);
    }

    private static void switchOn(String level, String key, boolean on) {
        assertTrue(settings().set(ACTOR, level, key, on, REASON).isChanged(), level + " " + key);
    }

    private static void allOn(String... sourceIds) {
        switchOn("GLOBAL", "GLOBAL", true);
        switchOn("VENDOR", "CHECK_POINT", true);
        for (String id : sourceIds) switchOn("EVENT_SOURCE", id, true);
    }

    /** A new runner every time, as after a restart: nothing it decides by is held in memory. */
    private EventTriggerPolicyRunner runner() {
        return new EventTriggerPolicyRunner(new PolicyEventTriggerRepository(tx), () -> settings().load(), timing::get,
                () -> WindowSettings.DEFAULTS, new EventTriggerDecisionLog(T0),
                EventTriggerPolicyRunner.VendorRead.checkPoint(() -> gatesApproved));
    }

    private static long eventJobs() { return count("select count(*) from jobs where trigger_window_exemption is not null"); }

    private static String reason(String sourceId) {
        return text("select submit_reason from event_trigger_scope where scope_ref = {0}", sourceId);
    }

    private static boolean dirty(String sourceId) {
        return count("select count(*) from event_trigger_scope where scope_ref = {0} and dirty", sourceId) == 1;
    }

    private static void finishJobs() { write("update jobs set state = 'COMPLETED'"); }

    private void assertHeld(String sourceId, String expected, Instant at) {
        long before = eventJobs();
        runner().runOnce(at);
        assertEquals(before, eventJobs(), expected + ": no job");
        assertEquals(expected, reason(sourceId));
        assertTrue(dirty(sourceId), expected + ": the trigger is held, not dropped");
    }

    @Test
    void aDefaultInstallationStoresTheReasonAndSubmitsNothing() {
        String id = bound();
        event(id, T0);
        assertHeld(id, "KILL_SWITCH_GLOBAL_OFF", DUE);
        switchOn("GLOBAL", "GLOBAL", true);
        assertHeld(id, "KILL_SWITCH_VENDOR_OFF", DUE);
        switchOn("VENDOR", "CHECK_POINT", true);
        assertHeld(id, "KILL_SWITCH_SOURCE_OFF", DUE);
        assertEquals(0, count("select count(*) from jobs"));
    }

    @Test
    void aDueScopeMakesOneJobWithEveryEventColumnAndASecondPassNone() {
        String manager = manager(true);
        String id = source(manager, "dom-1");
        allOn(id);
        event(id, T0);
        runner().runOnce(DUE);

        assertEquals(1, eventJobs());
        assertEquals(1, count("select count(*) from jobs j join event_trigger_scope s on s.scope_ref = j.trigger_event_source_id "
                + "where j.capability_id = 'cp_policy_collect' and j.job_type = 'cp_policy_collect' "
                + "and j.submitted_by_actor_fingerprint = 'system:event-trigger' and j.state = 'REQUESTED' "
                + "and j.trigger_window_exemption = 'EVENT_TRIGGERED_POLICY' and j.trigger_vendor = 'CHECK_POINT' "
                + "and j.trigger_event_source_id = {0} and j.trigger_event_id = s.last_event_id and j.window_bypass_role is null "
                + "and j.target_ref = {1}", id, "run-" + manager));
        String jobId = text("select job_id from jobs");
        var request = new PolicyCollectionRepository(tx).request(jobId).orElseThrow();
        assertEquals(manager, request.sourceId());
        assertEquals("dom-1", request.domainRef());
        assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, request.mode());
        assertTrue(request.automatic());
        assertTrue(request.eventTriggered());
        assertFalse(request.scheduled(), "the newest run is a scheduled one; the read is still not a scheduled run");
        assertFalse(request.throttledAutomatic(), "the six-hour allowance would make the read do nothing");
        assertEquals(0, count("select count(*) from policy_scheduled_run_hold"));
        assertFalse(dirty(id));
        assertNull(reason(id));

        runner().runOnce(DUE.plusSeconds(60));
        assertEquals(1, eventJobs(), "the same scope again: none");
        var view = new PolicyEventTriggerRepository(tx).submitViews().get(id);
        assertEquals(jobId, view.jobId());
        assertEquals("REQUESTED", view.jobState());
    }

    @Test
    void twoRunnersAtOnceMakeOneJob() throws Exception {
        for (int round = 0; round < 5; round++) {
            noRowsFromAnEarlierTest();
            String id = bound();
            allOn(id);
            event(id, T0);
            var start = new CountDownLatch(1);
            var pool = Executors.newFixedThreadPool(2);
            try {
                List<Callable<Void>> passes = new ArrayList<>();
                for (int i = 0; i < 2; i++) {
                    var runner = runner();
                    passes.add(() -> {
                        start.await();
                        runner.runOnce(DUE);
                        return null;
                    });
                }
                var futures = passes.stream().map(pool::submit).toList();
                start.countDown();
                for (var future : futures) assertDoesNotThrow(() -> { future.get(30, TimeUnit.SECONDS); });
            } finally {
                pool.shutdownNow();
            }
            assertEquals(1, eventJobs(), "round " + round);
        }
    }

    @Test
    void aRestartBetweenTheEventAndTheDueTimeLosesNothing() {
        String id = bound();
        allOn(id);
        event(id, T0);
        runner().runOnce(T0.plusSeconds(30));
        assertEquals(0, eventJobs(), "not due yet");
        assertNull(reason(id));
        runner().runOnce(DUE);
        assertEquals(1, eventJobs());
    }

    @Test
    void aHeldScheduledRunGoesFirst() {
        String manager = manager(true);
        String id = source(manager, null);
        allOn(id);
        event(id, T0);
        write("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ({0}, 'FULL', now(), now())",
                manager);
        assertHeld(id, "DEFERRED_SOURCE_BUSY", DUE);
        write("delete from policy_scheduled_run_hold");
        runner().runOnce(DUE.plusSeconds(30));
        assertEquals(1, eventJobs());
        assertEquals("", text("select domain_ref from policy_collection_request"), "no domain named: the whole manager");
    }

    @Test
    void everyDeferralKeepsTheScopeDirtyAndStoresTheReason() throws SQLException {
        String unbound = source(null, null);
        allOn(unbound);
        event(unbound, T0);
        assertHeld(unbound, "NO_BINDING", DUE);

        clear("delete from event_trigger_scope");
        String manager = manager(true);
        String id = source(manager, "dom-1");
        allOn(id);
        event(id, T0);

        write("insert into manager_read_pause(device_id, paused_by_actor_fingerprint, reason) values ({0}, {1}, {2})",
                manager, ACTOR, REASON);
        assertHeld(id, "MANAGER_READS_PAUSED", DUE);
        write("delete from manager_read_pause");

        gatesApproved = false;
        assertHeld(id, "POLICY_GATES_UNAVAILABLE", DUE);
        gatesApproved = true;

        new PolicyCollectionRepository(tx, JobWindowTestPolicy.PERMISSIVE)
                .enqueue(manager, "", false, ACTOR, PolicyCollectionRepository.Mode.FULL).orElseThrow();
        assertHeld(id, "DEFERRED_SOURCE_BUSY", DUE);
        clear("delete from policy_collection_request", "delete from jobs");

        write("insert into jobs(job_id, job_type, capability_id, target_kind, target_device_id, "
                + "submitted_by_actor_fingerprint, submitted_at, idempotency_key, action_class, state) values "
                + "('backup-1', 'cp_mds_export', 'cp_mds_export', 'device', {0}, {1}, now(), 'backup-1', 'read', 'REQUESTED')",
                manager, ACTOR);
        assertHeld(id, "DEFERRED_BACKUP_WINDOW", DUE);
        clear("delete from jobs");

        assertHeld(id, "DEFERRED_WINDOW_GUARD", Instant.parse("2026-12-28T08:50:00Z")); // 11:50 Istanbul
        assertHeld(id, "DEFERRED_BACKUP_WINDOW", Instant.parse("2026-12-28T23:30:00Z")); // 02:30 Istanbul

        runner().runOnce(DUE);
        assertEquals(1, eventJobs(), "held, then read once");
    }

    @Test
    void withoutAStoredPolicyNothingIsReadAndTheScopeIsClosedWithTheReason() {
        String id = source(manager(false), null);
        allOn(id);
        event(id, T0);
        runner().runOnce(DUE);
        assertEquals(0, count("select count(*) from jobs"));
        assertEquals("NO_BASELINE_SNAPSHOT", reason(id));
        assertFalse(dirty(id));
    }

    @Test
    void theCapsAreCountedFromStoredJobs() {
        String first = bound();
        String second = bound();
        allOn(first, second);
        event(first, T0);
        runner().runOnce(DUE);
        assertEquals(1, eventJobs());
        finishJobs();

        event(first, DUE.plusSeconds(30));
        assertHeld(first, "UNIT_COOLDOWN", DUE.plusSeconds(180));

        timing.set(new EventTriggerTiming(105, EventTriggerTiming.SHIPPED_BLACKOUT_END_MINUTE, 45, 90, 600, 600, 1, 30));
        assertHeld(first, "UNIT_HOURLY_CAP", DUE.plusSeconds(700));

        timing.set(new EventTriggerTiming(105, EventTriggerTiming.SHIPPED_BLACKOUT_END_MINUTE, 45, 90, 600, 600, 1, 1));
        event(second, DUE.plusSeconds(30));
        assertHeld(second, "FLEET_HOURLY_CAP", DUE.plusSeconds(700));
        assertEquals(1, eventJobs());
    }

    @Test
    void anUnclaimedJobWhoseSwitchIsTurnedOffIsCancelledAndAClaimedOneIsNot() throws SQLException {
        String id = bound();
        allOn(id);
        event(id, T0);
        runner().runOnce(DUE);
        switchOn("EVENT_SOURCE", id, false);
        runner().runOnce(DUE.plusSeconds(15));
        assertEquals("CANCELLED", text("select state from jobs"));
        assertEquals("EVENT_TRIGGER_SWITCHED_OFF", text("select terminal_reason from jobs"));

        clear("delete from policy_collection_request", "delete from jobs", "delete from event_trigger_scope");
        switchOn("EVENT_SOURCE", id, true);
        event(id, DUE.plusSeconds(30));
        runner().runOnce(DUE.plusSeconds(180));
        // The real claim statement: the job this runner makes is claimable while every switch is on.
        String claimed = new JooqJobLeaseDao(tx, JobWindowTestPolicy.at("2026-10-08T07:30:00Z"))
                .claimNext("general-first", List.of("cp_policy_collect"), Duration.ofMinutes(10)).orElseThrow().jobId();
        assertEquals(text("select job_id from jobs"), claimed);
        switchOn("GLOBAL", "GLOBAL", false);
        runner().runOnce(DUE.plusSeconds(200));
        assertEquals("CLAIMED", text("select state from jobs"));
    }
}
