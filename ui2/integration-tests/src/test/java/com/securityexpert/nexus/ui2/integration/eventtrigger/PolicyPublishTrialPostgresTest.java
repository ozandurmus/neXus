package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.ChangeRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.EventRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeReceiverRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetention;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyPublishTrialRunner;

/**
 * The silent publish trial on PostgreSQL: a quiet published session is judged once, the next completed read of the domain is
 * compared with the content stored before the publish, and no job and no trigger scope is ever written. Synthetic values only;
 * every instant is injected.
 */
class PolicyPublishTrialPostgresTest {
    private static final Instant T0 = Instant.parse("2026-12-28T07:30:00Z");
    private static final String ACTOR = "synthetic-actor";

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static String credential;
    private static int counter;

    private String manager;
    private String source;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_publish_trial");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        try (Connection db = fixture.appConnection()) { credential = Ui2Rows.insertCredentialReference(db); }
    }

    @AfterAll
    static void close() { if (fixture != null) fixture.close(); }

    /** A manager with two policies of one domain, last read an hour before T0, and a source bound to that domain. */
    @BeforeEach
    void anEstateWithOneBoundSource() throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
            st.execute("delete from policy_publish_trial");
            st.execute("delete from policy_publish_session");
        }
        manager = "mds-" + (++counter);
        write("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, disabled, "
                + "credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) "
                + "values ({0}, 'check_point', 'manual', true, 'ENROLLED', false, {1}, 'management_server', 'NONE', 'NONE')",
                manager, credential);
        source = source(manager, "dom-1");
        read(T0.minusSeconds(3600), "COLLECTED", true);
        store("a", "Accept", 1, T0.minusSeconds(3500));
        store("b", "Accept", 1, T0.minusSeconds(3500));
    }

    private static void write(String sql, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction(ACTOR, "policy_publish_trial_fixture", db -> db.execute(sql, bindings));
    }

    private static long count(String sql, Object... bindings) {
        return tx.inTransaction(db -> ((Number) db.fetchOne(sql, bindings).get(0)).longValue());
    }

    private static String source(String managerId, String domainRef) {
        String id = "cp-src-" + (++counter);
        new JooqEventIntakeReceiverRepository(tx).addSource(ACTOR, id, "CHECK_POINT", "192.0.2." + counter, null,
                "synthetic fixture reason", managerId, domainRef);
        return id;
    }

    private String policyId(String letter) { return manager + "-pol-" + letter; }

    /** Stores (or replaces) one policy of the domain with one rule {@code uid-<letter>} and one hit count. */
    private void store(String letter, String action, int hits, Instant collectedAt) {
        String id = policyId(letter);
        String document = "{\"metadata\":{\"id\":\"" + id + "\",\"vendor\":\"CP\",\"collectedAt\":\"" + collectedAt + "\"},"
                + "\"objects\":{},\"failures\":[],\"sections\":[{\"id\":\"s\",\"name\":\"Section\",\"source\":\"CP access layer\","
                + "\"parentRuleId\":null,\"rules\":[{\"id\":\"r-" + letter + "\",\"uuid\":\"uid-" + letter + "\",\"number\":1,"
                + "\"action\":\"" + action + "\",\"source\":{\"refs\":[],\"negated\":false},\"extras\":{},"
                + "\"hitCounts\":{\"total\":" + hits + "}}]}]}";
        write("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ({0}, {1}::timestamptz, "
                + "jsonb_build_object('id', {0}::text, 'sourceId', {2}::text, 'containerId', 'dom-1', 'vendor', 'CP'), {3}::jsonb) "
                + "on conflict (policy_id) do update set collected_at = excluded.collected_at, snapshot = excluded.snapshot",
                id, collectedAt.toString(), manager, document);
    }

    /** A completed scheduled read of the whole manager with its row for the domain. */
    private void read(Instant submittedAt, String status, boolean complete) {
        String job = "job-" + (++counter);
        write("insert into jobs(job_id, job_type, capability_id, target_ref, target_kind, submitted_by_actor_fingerprint, "
                + "submitted_at, idempotency_key, action_class, state) values ({0}, 'cp_policy_collect', 'cp_policy_collect', "
                + "'run-synthetic', 'discovery_run', {1}, {2}::timestamptz, {0}, 'read', 'REQUESTED')",
                job, ACTOR, submittedAt.toString());
        write("update jobs set state = 'COMPLETED', finished_at = {1}::timestamptz where job_id = {0}",
                job, submittedAt.plusSeconds(600).toString());
        write("insert into policy_collection_request(job_id, source_id, domain_ref, automatic, mode) "
                + "values ({0}, {1}, '', true, 'CHANGED_ONLY')", job, manager);
        write("insert into cp_policy_domain_run(job_id, source_id, domain_ref, status, complete) values ({0}, {1}, 'dom-1', "
                + "{2}, {3})", job, manager, status, complete);
    }

    private static void change(String sourceId, String session, String uid, Instant at) {
        new JooqEventIntakeEventRepository(tx).recordChange(new ChangeRecord(sourceId, session, uid, "MODIFY_RULE",
                "ACCESS_CONTROL_RULE", null, null, at));
    }

    private static void publish(String sourceId, String session, Instant at) {
        new JooqEventIntakeEventRepository(tx).record(
                new EventRecord(sourceId, "CHECK_POINT", "POLICY_PUBLISHED", "UNKNOWN", null, at, session),
                new KillSwitchState(true, true, true));
    }

    /** A new runner every time, as after a restart. */
    private static void run(Instant at) {
        new PolicyPublishTrialRunner(new PolicyPublishTrialRepository(tx)).runOnce(at);
    }

    private static PolicyPublishTrialRepository.Summary summary() {
        return new PolicyPublishTrialRepository(tx).summary();
    }

    private static List<String> column(String expression) {
        return tx.inTransaction(db -> db.fetch("select (" + expression + ")::text as v from policy_publish_trial "
                + "order by first_published_at, event_source_id").map(r -> r.get("v", String.class)));
    }

    private void publishOfA() {
        change(source, "s-1", "uid-a", T0);
        publish(source, "s-1", T0.plusSeconds(2));
    }

    @Test
    void aQuietPublishIsJudgedOnceAndNoJobOrScopeAppearsWithTheSwitchesOffOrOn() {
        for (boolean on : new boolean[] {false, true}) {
            write("update event_trigger_settings set enabled = {0}", on);
            long jobs = count("select count(*) from jobs");
            String session = "s-" + on;
            Instant at = T0.plusSeconds(on ? 1000 : 0);
            change(source, session, "uid-a", at);
            publish(source, session, at);
            run(at.plusSeconds(60));
            assertEquals(on ? 1 : 0, count("select count(*) from policy_publish_trial"), "not before the quiet time");
            run(at.plusSeconds(100));
            run(at.plusSeconds(130));
            assertEquals(on ? 2 : 1, count("select count(*) from policy_publish_trial"), "once, also after a restart");
            assertEquals(jobs, count("select count(*) from jobs"), "no job");
            assertEquals(0, count("select count(*) from event_trigger_scope"), "no scope");
        }
        write("update event_trigger_settings set enabled = false");
        assertEquals(List.of("{" + policyId("a") + "}", "{" + policyId("a") + "}"), column("would_read"));
        assertEquals(2, summary().wouldRead());
        // The second publish followed the first with no read in between, so its stored copy proves nothing.
        assertEquals(1, summary().waitingForRead());
        assertEquals(Map.of("ANOTHER_PUBLISH", 1L), summary().notEvaluable());
        assertEquals(2, summary().uidFound());
    }

    @Test
    void theNextCompletedReadGivesMatchWhenOnlyTheListedPolicyChanged() {
        publishOfA();
        run(T0.plusSeconds(100));
        run(T0.plusSeconds(150));
        assertEquals(1, summary().waitingForRead(), "the read before the publish is not the next one");
        read(T0.plusSeconds(200), "COLLECTED", true);
        store("a", "Drop", 1, T0.plusSeconds(300));
        store("b", "Accept", 999, T0.plusSeconds(300)); // hit counts and times only
        run(T0.plusSeconds(900));
        assertEquals(1, summary().match());
        assertEquals(0, summary().waitingForRead());
        assertEquals(1, count("select count(*) from policy_publish_trial where earlier_digests is null and missed_count = 0"));
    }

    @Test
    void anotherChangedPolicyIsMissedAndAnUnchangedListedOneIsExtra() {
        publishOfA();
        run(T0.plusSeconds(100));
        read(T0.plusSeconds(200), "COLLECTED", true);
        store("a", "Accept", 2, T0.plusSeconds(300));
        store("b", "Drop", 1, T0.plusSeconds(300));
        run(T0.plusSeconds(900));
        assertEquals(List.of("MISSED"), column("check_outcome"));
        assertEquals(List.of("1/1"), column("missed_count || '/' || extra_count"));

        change(source, "s-2", "uid-a", T0.plusSeconds(2000));
        publish(source, "s-2", T0.plusSeconds(2000));
        run(T0.plusSeconds(2100));
        read(T0.plusSeconds(2200), "COLLECTED", true);
        store("a", "Accept", 3, T0.plusSeconds(2300));
        store("b", "Drop", 4, T0.plusSeconds(2300));
        run(T0.plusSeconds(2900));
        assertEquals(List.of("MISSED", "EXTRA"), column("check_outcome"));
        assertEquals(1, summary().extra());
        assertEquals(1, summary().missed());
    }

    @Test
    void aCheckThatCannotBeMadeSaysWhy() {
        // The stored copy already holds the publish: a read of the domain ran between it and the judgement.
        publishOfA();
        read(T0.plusSeconds(10), "COLLECTED", true);
        store("a", "Drop", 1, T0.plusSeconds(20));
        store("b", "Accept", 1, T0.plusSeconds(20));
        run(T0.plusSeconds(700));
        assertEquals(Map.of("NO_EARLIER_COPY", 1L), summary().notEvaluable());

        // The next read is incomplete.
        change(source, "s-2", "uid-a", T0.plusSeconds(2000));
        publish(source, "s-2", T0.plusSeconds(2000));
        run(T0.plusSeconds(2100));
        read(T0.plusSeconds(2200), "COLLECTED", false);
        run(T0.plusSeconds(2900));
        assertEquals(1L, summary().notEvaluable().get("READ_INCOMPLETE"));

        // A second publish arrives before the domain is read again.
        read(T0.plusSeconds(3000), "COLLECTED", true);
        store("a", "Drop", 2, T0.plusSeconds(3100));
        store("b", "Accept", 2, T0.plusSeconds(3100));
        change(source, "s-3", "uid-a", T0.plusSeconds(4000));
        publish(source, "s-3", T0.plusSeconds(4000));
        run(T0.plusSeconds(4100));
        change(source, "s-4", "uid-a", T0.plusSeconds(4500));
        publish(source, "s-4", T0.plusSeconds(4500));
        run(T0.plusSeconds(4600));
        read(T0.plusSeconds(5000), "COLLECTED", true);
        store("a", "Accept", 2, T0.plusSeconds(5100));
        store("b", "Accept", 2, T0.plusSeconds(5100));
        run(T0.plusSeconds(5700));
        assertEquals(2L, summary().notEvaluable().get("ANOTHER_PUBLISH"), "the first of the two and the one that missed it");
        assertEquals(0, summary().waitingForRead());
    }

    @Test
    void whatCannotBeNarrowedIsStoredWithItsReason() {
        String unbound = source(null, null);
        change(unbound, "s-u", "uid-a", T0);
        publish(unbound, "s-u", T0);
        // Several sessions close together form one result; one of them without a change leaves it undetermined.
        change(source, "s-1", "uid-a", T0);
        publish(source, "s-1", T0.plusSeconds(1));
        publish(source, "s-2", T0.plusSeconds(30));
        run(T0.plusSeconds(200));
        String other = source(manager, "dom-1");
        change(other, "s-3", "uid-gone", T0.plusSeconds(1000));
        change(other, "s-3", "uid-a", T0.plusSeconds(1000));
        publish(other, "s-3", T0.plusSeconds(1000));
        change(source, "s-4", "uid-a", T0.plusSeconds(2000));
        publish(source, "s-4", T0.plusSeconds(2000));
        write("update policy_publish_session set too_many = true where session_uid = 's-4'");
        run(T0.plusSeconds(2200));

        assertEquals(Map.of("NOT_BOUND", 1L, "NO_CHANGES_SEEN", 1L, "UID_NOT_STORED", 1L, "TOO_MANY", 1L),
                summary().notDetermined());
        assertEquals(4, summary().judged());
        assertEquals(0, summary().wouldRead());
        assertEquals(1, count("select count(*) from policy_publish_trial where cardinality(session_uids) = 2"));
        assertEquals(1, count("select count(*) from policy_publish_trial where uid_found = 1 and uid_not_found = 1"));
        assertEquals(1, count("select count(*) from policy_publish_trial where reason = 'NOT_BOUND' and manager_device_id is null "
                + "and uid_found is null"));
    }

    @Test
    void theEventRetentionRemovesTheResults() {
        publishOfA();
        run(T0.plusSeconds(100));
        var events = new JooqEventIntakeEventRepository(tx);
        new EventIntakeRetention(events, Clock.fixed(T0.plus(Duration.ofDays(30)), ZoneOffset.UTC), true).pass();
        assertEquals(1, summary().judged(), "inside the retention");
        var pass = new EventIntakeRetention(events, Clock.fixed(T0.plus(Duration.ofDays(91)), ZoneOffset.UTC), true).pass();
        assertEquals(0, pass.failures());
        assertEquals(0, summary().judged());
    }
}
