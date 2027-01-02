package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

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
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DurableDirectSyslogIntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EnrolledSyslogSource;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetention;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SourceVendor;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerDecisionLog;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.WindowSettings;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyPublishReadStarter;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyPublishTrialRunner;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

/**
 * The publish trial and the read at publish on PostgreSQL: a quiet published session is judged once; with every switch on it
 * starts one read of the listed policy alone, with any switch off nothing; a completed read of that policy is compared by the
 * rules' own last-modified times. Synthetic values only; every instant is injected.
 */
class PolicyPublishTrialPostgresTest {
    private static final Instant T0 = Instant.parse("2026-12-28T07:30:00Z");
    private static final String ACTOR = "synthetic-actor";
    private static final String REASON = "synthetic fixture reason";
    /** A rule time long before every publish. */
    private static final Instant OLD = T0.minusSeconds(864_000);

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
        try (Connection db = fixture.migrateConnection()) {
            db.setAutoCommit(false);
            try (Statement st = db.createStatement()) {
                st.execute("SET LOCAL app.actor_fingerprint = 'synthetic-actor'");
                st.execute("SET LOCAL app.action_id = 'policy_publish_trial_fixture'");
                st.execute("delete from policy_publish_trial");
                st.execute("delete from policy_publish_session");
                st.execute("delete from cp_policy_domain_run");
                st.execute("delete from policy_collection_request");
                st.execute("delete from jobs");
                st.execute("update event_trigger_settings set enabled = false");
                db.commit();
            }
        }
        manager = "mds-" + (++counter);
        String address = "198.51.100." + counter;
        write("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, disabled, "
                + "credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) "
                + "values ({0}, 'check_point', 'manual', true, 'ENROLLED', false, {1}, 'management_server', 'NONE', 'NONE')",
                manager, credential);
        write("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values ({0}, {1}, 'ssh_exec', {2})",
                "ep-" + manager, manager, address);
        write("insert into discovery_run(run_id, vendor, management_address, credential_reference_id, requested_by_actor_fingerprint, "
                + "state, started_at, finished_at) values ({0}, 'check_point', {1}, {2}, {3}, 'FINISHED', now(), now())",
                "run-" + manager, address, credential, ACTOR);
        source = source(manager, "dom-1");
        read(T0.minusSeconds(3600), "COLLECTED", true);
        store("a", T0.minusSeconds(3500), OLD);
        store("b", T0.minusSeconds(3500), OLD);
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

    /** Stores (or replaces) one policy of the domain with the one rule {@code uid-<letter>}, last modified at {@code modified}. */
    private void store(String letter, Instant collectedAt, Instant modified) {
        store(letter, collectedAt, Collections.singletonMap("uid-" + letter, modified));
    }

    /** The same with the given rules; a null time is a rule that carries none. */
    private void store(String letter, Instant collectedAt, Map<String, Instant> modifiedByUid) {
        store(letter, collectedAt, modifiedByUid, List.of());
    }

    /** The same with stored objects of the given vendor uids. */
    private void store(String letter, Instant collectedAt, Map<String, Instant> modifiedByUid, List<String> objectUids) {
        String id = policyId(letter);
        String rules = modifiedByUid.entrySet().stream().map(rule -> "{\"id\":\"r\",\"uuid\":\"" + rule.getKey() + "\",\"extras\":{"
                + (rule.getValue() == null ? "" : "\"last-modified\":[\"" + rule.getValue() + "\"]") + "}}")
                .collect(Collectors.joining(","));
        String document = "{\"metadata\":{\"id\":\"" + id + "\",\"vendor\":\"CP\",\"collectedAt\":\"" + collectedAt + "\"},"
                + "\"objects\":{" + objectUids.stream().map(uid -> '"' + PolicySnapshot.ref(id, "object", uid) + "\":{}")
                .collect(Collectors.joining(",")) + "},\"failures\":[],\"sections\":[{\"id\":\"s\",\"name\":\"Section\",\"source\":\"CP access layer\","
                + "\"parentRuleId\":null,\"rules\":[" + rules + "]}]}";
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

    /** A change whose operation word is not the measured one, on an access rule: for example a new rule. */
    private static void unlisted(String sourceId, String session, String uid, Instant at) {
        new JooqEventIntakeEventRepository(tx).recordChange(new ChangeRecord(sourceId, session, uid, "OTHER",
                "ACCESS_CONTROL_RULE", null, null, at));
    }

    /** A change of anything that is no access rule, for example an object. */
    private static void object(String sourceId, String session, String uid, Instant at) {
        new JooqEventIntakeEventRepository(tx).recordChange(new ChangeRecord(sourceId, session, uid, "OTHER", "OTHER", null, null,
                at));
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

    private static EventTriggerSettingsService settings() {
        return new EventTriggerSettingsService(new JooqEventTriggerSettingsRepository(tx), actor -> true);
    }

    private void allSwitchesOn() {
        for (String[] key : new String[][] {{"GLOBAL", "GLOBAL"}, {"VENDOR", "CHECK_POINT"}, {"EVENT_SOURCE", source}}) {
            assertTrue(settings().set(ACTOR, key[0], key[1], true, REASON).isChanged(), key[0]);
        }
    }

    /** A new starter every time, as after a restart. */
    private static void start(Instant at) {
        new PolicyPublishReadStarter(new PolicyEventTriggerRepository(tx), () -> settings().load(),
                () -> EventTriggerTiming.DEFAULTS, () -> WindowSettings.DEFAULTS, new EventTriggerDecisionLog(T0), () -> true)
                .runOnce(at);
    }

    private static long eventJobs() { return count("select count(*) from jobs where trigger_window_exemption is not null"); }

    private static void finishEventJobs(Instant at) {
        write("update jobs set state = 'COMPLETED', finished_at = {0}::timestamptz where trigger_window_exemption is not null "
                + "and state = 'REQUESTED'", at.toString());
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
    void aQuietPublishIsJudgedOnceAndTheJudgementItselfStartsNothing() {
        allSwitchesOn();
        long jobs = count("select count(*) from jobs");
        publishOfA();
        assertEquals("JUDGING", summary().lastPublish().state());
        run(T0.plusSeconds(60));
        assertEquals(0, count("select count(*) from policy_publish_trial"), "not before the quiet time");
        run(T0.plusSeconds(100));
        run(T0.plusSeconds(130));
        assertEquals(1, count("select count(*) from policy_publish_trial"), "once, also after a restart");
        assertEquals(jobs, count("select count(*) from jobs"), "no job");
        assertEquals(0, count("select count(*) from event_trigger_scope"), "no scope");
        assertEquals(List.of("{" + policyId("a") + "}"), column("would_read"));
        assertEquals(List.of("PENDING"), column("read_state"));
        assertEquals(1, summary().waitingForRead());
        assertEquals(1, summary().uidFound());
    }

    @Test
    void withASwitchOffNothingStartsAndNothingIsHeldForLater() {
        publishOfA();
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        assertEquals(0, eventJobs());
        assertEquals(List.of("NOT_STARTED/KILL_SWITCH_GLOBAL_OFF"), column("read_state || '/' || read_reason"));
        var last = summary().lastPublish();
        assertEquals("NOT_STARTED", last.state());
        assertEquals("KILL_SWITCH_GLOBAL_OFF", last.reason());
        allSwitchesOn();
        start(T0.plusSeconds(200));
        assertEquals(0, eventJobs(), "an old publish is not read when the switch is turned on");
    }

    @Test
    void withEverySwitchOnAPublishStartsOneReadOfTheListedPolicyAlone() {
        allSwitchesOn();
        publishOfA();
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        start(T0.plusSeconds(130));

        assertEquals(1, eventJobs());
        assertEquals(1, count("select count(*) from jobs where trigger_window_exemption = 'EVENT_TRIGGERED_POLICY' "
                + "and trigger_event_source_id = {0} and capability_id = 'cp_policy_collect' and window_bypass_role is null "
                + "and target_ref = {1}", source, "run-" + manager));
        String jobId = tx.inTransaction(db -> db.fetchOne("select job_id from jobs where trigger_window_exemption is not null")
                .get(0, String.class));
        var request = new PolicyCollectionRepository(tx).request(jobId).orElseThrow();
        assertEquals(manager, request.sourceId());
        assertEquals("dom-1", request.domainRef());
        assertEquals(policyId("a"), request.policyId());
        assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, request.mode(), "no hit counts");
        assertTrue(request.eventTriggered());
        assertFalse(request.scheduled());
        assertEquals(List.of("STARTED"), column("read_state"));
        var last = summary().lastPublish();
        assertEquals("STARTED", last.state());
        assertEquals(1, last.policies());
        assertEquals(1, last.started());
    }

    @Test
    void publishesDuringARunningReadLeadToOneMoreReadAfterIt() {
        allSwitchesOn();
        publishOfA();
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        for (int at : new int[] {200, 400}) {
            change(source, "s-" + at, "uid-a", T0.plusSeconds(at));
            publish(source, "s-" + at, T0.plusSeconds(at));
            run(T0.plusSeconds(at + 100));
            start(T0.plusSeconds(at + 100));
        }
        assertEquals(1, eventJobs(), "the read is running: no queue");
        assertEquals("DEFERRED_SOURCE_BUSY", summary().lastPublish().reason());

        finishEventJobs(T0.plusSeconds(550));
        start(T0.plusSeconds(600));
        assertEquals(1, eventJobs(), "the unit cooldown still holds");
        assertEquals("UNIT_COOLDOWN", summary().lastPublish().reason());
        start(T0.plusSeconds(800));
        start(T0.plusSeconds(830));
        assertEquals(2, eventJobs(), "one more read for both publishes");
        assertEquals(List.of("STARTED", "STARTED", "STARTED"), column("read_state"));
    }

    @Test
    void aReadCompletedAfterThePublishAnswersIt() {
        allSwitchesOn();
        publishOfA();
        run(T0.plusSeconds(100));
        read(T0.plusSeconds(120), "COLLECTED", true);
        store("a", T0.plusSeconds(300), T0);
        start(T0.plusSeconds(400));
        assertEquals(0, eventJobs());
        assertEquals(List.of("NOT_STARTED/ALREADY_READ"), column("read_state || '/' || read_reason"));
    }

    @Test
    void aReadOfTheListedPolicyAloneIsEnoughToCompare() {
        allSwitchesOn();
        // A new rule beside a changed one: both stored uids name policy a.
        unlisted(source, "s-1", "uid-new", T0);
        change(source, "s-1", "uid-a", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        run(T0.plusSeconds(100));
        assertEquals(List.of("{" + policyId("a") + "}"), column("would_read"));
        start(T0.plusSeconds(100));
        assertEquals(1, eventJobs());
        run(T0.plusSeconds(150));
        assertEquals(1, summary().waitingForRead(), "the read is not completed");
        store("a", T0.plusSeconds(200), Map.of("uid-a", T0, "uid-new", T0));
        finishEventJobs(T0.plusSeconds(210));
        run(T0.plusSeconds(300));
        assertEquals(1, summary().match());
    }

    @Test
    void aNewRuleThatIsNotInTheListedPolicyIsMissedAndAnUnchangedPolicyIsExtra() {
        allSwitchesOn();
        unlisted(source, "s-1", "uid-new", T0);
        change(source, "s-1", "uid-a", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        store("a", T0.plusSeconds(200), T0);
        finishEventJobs(T0.plusSeconds(210));
        run(T0.plusSeconds(300));
        assertEquals(List.of("MISSED"), column("check_outcome"));

        publish(source, "s-2", T0.plusSeconds(2000));
        change(source, "s-2", "uid-a", T0.plusSeconds(2000));
        run(T0.plusSeconds(2100));
        start(T0.plusSeconds(2100));
        store("a", T0.plusSeconds(2200), OLD);
        finishEventJobs(T0.plusSeconds(2210));
        run(T0.plusSeconds(2300));
        assertEquals(List.of("MISSED", "EXTRA"), column("check_outcome"));
    }

    @Test
    void theNextCompletedDomainReadGivesMatchWhenOnlyTheListedPolicyChanged() {
        publishOfA();
        run(T0.plusSeconds(100));
        run(T0.plusSeconds(150));
        assertEquals(1, summary().waitingForRead(), "the read before the publish is not the next one");
        read(T0.plusSeconds(200), "COLLECTED", true);
        store("a", T0.plusSeconds(300), T0);
        store("b", T0.plusSeconds(300), OLD);
        run(T0.plusSeconds(900));
        assertEquals(1, summary().match());
        assertEquals(0, summary().waitingForRead());
        assertEquals(1, count("select count(*) from policy_publish_trial where missed_count = 0 and extra_count = 0"));
    }

    @Test
    void anotherChangedPolicyIsMissedAndAnUnchangedListedOneIsExtra() {
        publishOfA();
        run(T0.plusSeconds(100));
        read(T0.plusSeconds(200), "COLLECTED", true);
        store("a", T0.plusSeconds(300), OLD);
        store("b", T0.plusSeconds(300), T0.minusSeconds(60));
        run(T0.plusSeconds(900));
        assertEquals(List.of("MISSED"), column("check_outcome"));
        assertEquals(List.of("1/1"), column("missed_count || '/' || extra_count"));

        // The rule of b was changed before the publish before this one, so it is not counted again.
        change(source, "s-2", "uid-a", T0.plusSeconds(2000));
        publish(source, "s-2", T0.plusSeconds(2000));
        run(T0.plusSeconds(2100));
        read(T0.plusSeconds(2200), "COLLECTED", true);
        store("a", T0.plusSeconds(2300), OLD);
        store("b", T0.plusSeconds(2300), T0.minusSeconds(60));
        run(T0.plusSeconds(2900));
        assertEquals(List.of("MISSED", "EXTRA"), column("check_outcome"));
        assertEquals(1, summary().extra());
        assertEquals(1, summary().missed());
    }

    @Test
    void aCheckThatCannotBeMadeSaysWhy() {
        // The next read of the domain is incomplete and renews nothing.
        publishOfA();
        run(T0.plusSeconds(100));
        read(T0.plusSeconds(200), "COLLECTED", false);
        run(T0.plusSeconds(900));
        assertEquals(1L, summary().notEvaluable().get("READ_INCOMPLETE"));

        change(source, "s-2", "uid-a", T0.plusSeconds(2000));
        publish(source, "s-2", T0.plusSeconds(2000));
        run(T0.plusSeconds(2100));
        read(T0.plusSeconds(2200), "REUSED", true);
        run(T0.plusSeconds(2900));
        assertEquals(1L, summary().notEvaluable().get("NOT_READ_AGAIN"));

        // The changed rule carries no time.
        change(source, "s-3", "uid-a", T0.plusSeconds(4000));
        publish(source, "s-3", T0.plusSeconds(4000));
        run(T0.plusSeconds(4100));
        read(T0.plusSeconds(4200), "COLLECTED", true);
        store("a", T0.plusSeconds(4300), Collections.singletonMap("uid-a", null));
        run(T0.plusSeconds(4900));
        assertEquals(1L, summary().notEvaluable().get("NO_RULE_TIMES"));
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
        unlisted(other, "s-3", "uid-gone", T0.plusSeconds(1000));
        object(other, "s-3", "obj-new", T0.plusSeconds(1000));
        publish(other, "s-3", T0.plusSeconds(1000));
        change(source, "s-4", "uid-a", T0.plusSeconds(2000));
        publish(source, "s-4", T0.plusSeconds(2000));
        write("update policy_publish_session set too_many = true where session_uid = 's-4'");
        run(T0.plusSeconds(2200));

        assertEquals(Map.of("NOT_BOUND", 1L, "NO_CHANGES_SEEN", 1L, "NO_STORED_RULE", 1L, "TOO_MANY", 1L),
                summary().notDetermined());
        assertEquals(4, summary().judged());
        assertEquals(0, summary().wouldRead());
        assertEquals(1, count("select count(*) from policy_publish_trial where cardinality(session_uids) = 2"));
        assertEquals(1, count("select count(*) from policy_publish_trial where uid_found = 0 and uid_not_found = 2"));
        assertEquals(1, count("select count(*) from policy_publish_trial where reason = 'NOT_BOUND' and manager_device_id is null "
                + "and uid_found is null"));
    }

    @Test
    void aGroupWithNewRulesAndObjectsIsReadAndComparesAsAMatch() {
        allSwitchesOn();
        change(source, "s-1", "uid-a", T0);
        unlisted(source, "s-1", "uid-new", T0);
        object(source, "s-1", "obj-new", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        run(T0.plusSeconds(100));
        assertEquals(List.of("{" + policyId("a") + "}"), column("would_read"));
        start(T0.plusSeconds(100));
        assertEquals(1, eventJobs());
        assertFalse(summary().lastPublish().objectElsewhere(), "a new object is in no other policy");
        store("a", T0.plusSeconds(200), Map.of("uid-a", T0, "uid-new", T0), List.of("obj-new"));
        finishEventJobs(T0.plusSeconds(210));
        run(T0.plusSeconds(300));
        assertEquals(List.of("MATCH"), column("check_outcome"), "neither the new rule nor the new object is missed");
    }

    @Test
    void theSameOverTwoPoliciesReadsThemOneAfterTheOther() {
        allSwitchesOn();
        change(source, "s-1", "uid-a", T0);
        change(source, "s-1", "uid-b", T0);
        unlisted(source, "s-1", "uid-new", T0);
        object(source, "s-1", "obj-new", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        run(T0.plusSeconds(100));
        assertEquals(List.of("{" + policyId("a") + "," + policyId("b") + "}"), column("would_read"));
        start(T0.plusSeconds(100));
        start(T0.plusSeconds(130));
        assertEquals(1, eventJobs(), "one job at a time");
        store("a", T0.plusSeconds(200), T0);
        finishEventJobs(T0.plusSeconds(210));
        start(T0.plusSeconds(300));
        assertEquals(1, eventJobs(), "the unit cooldown holds");
        run(T0.plusSeconds(310));
        assertEquals(1, summary().waitingForRead(), "one of two policies is read");
        start(T0.plusSeconds(800));
        assertEquals(2, eventJobs());
        assertEquals(1, count("select count(*) from policy_collection_request where policy_id = {0} and mode = 'CHANGED_ONLY'",
                policyId("b")));
        assertEquals(2, summary().lastPublish().started());
        store("b", T0.plusSeconds(900), Map.of("uid-b", T0, "uid-new", T0));
        finishEventJobs(T0.plusSeconds(910));
        run(T0.plusSeconds(1000));
        assertEquals(List.of("MATCH"), column("check_outcome"), "the new rule is in the second policy");
    }

    @Test
    void aPolicyListedOnlyForASharedLayerAndUnchangedIsNoExtra() {
        store("a", T0.minusSeconds(3500), Map.of("uid-a", OLD, "uid-shared", OLD));
        store("b", T0.minusSeconds(3500), Map.of("uid-b", OLD, "uid-shared", OLD));
        for (int at : new int[] {0, 2000}) {
            change(source, "s-" + at, "uid-a", T0.plusSeconds(at));
            change(source, "s-" + at, "uid-shared", T0.plusSeconds(at));
            publish(source, "s-" + at, T0.plusSeconds(at + 2));
            run(T0.plusSeconds(at + 100));
            read(T0.plusSeconds(at + 200), "COLLECTED", true);
            // The first time the own rule of a changed; the second time no listed policy shows a change at all.
            store("a", T0.plusSeconds(at + 300), Map.of("uid-a", at == 0 ? T0 : OLD, "uid-shared", OLD));
            store("b", T0.plusSeconds(at + 300), Map.of("uid-b", OLD, "uid-shared", OLD));
            run(T0.plusSeconds(at + 900));
        }
        assertEquals(2, count("select count(*) from policy_publish_trial where cardinality(would_read) = 2"));
        assertEquals(List.of("MATCH", "EXTRA"), column("check_outcome"));
    }

    @Test
    void aChangedObjectOfAnotherPolicyIsSaidAndStartsNoReadOfIt() {
        allSwitchesOn();
        store("a", T0.minusSeconds(3500), Map.of("uid-a", OLD), List.of("obj-1"));
        store("b", T0.minusSeconds(3500), Map.of("uid-b", OLD), List.of("obj-1"));
        change(source, "s-1", "uid-a", T0);
        object(source, "s-1", "obj-1", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        assertEquals(List.of("{" + policyId("a") + "}"), column("would_read"));
        var last = summary().lastPublish();
        assertEquals("STARTED", last.state());
        assertTrue(last.objectElsewhere());
        store("a", T0.plusSeconds(200), Map.of("uid-a", T0), List.of("obj-1"));
        finishEventJobs(T0.plusSeconds(210));
        start(T0.plusSeconds(900));
        assertEquals(1, eventJobs(), "no read of the other policy");
        run(T0.plusSeconds(900));
        assertEquals(List.of("MATCH"), column("check_outcome"));
    }

    @Test
    void onlyNewRulesOrOnlyObjectsStartNothingAndAreCounted() {
        allSwitchesOn();
        store("b", T0.minusSeconds(3500), Map.of("uid-b", OLD), List.of("obj-1"));
        unlisted(source, "s-1", "uid-new", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        object(source, "s-2", "obj-1", T0.plusSeconds(1000));
        object(source, "s-2", "obj-new", T0.plusSeconds(1000));
        publish(source, "s-2", T0.plusSeconds(1002));
        run(T0.plusSeconds(1100));
        run(T0.plusSeconds(1130));
        start(T0.plusSeconds(1130));
        assertEquals(0, eventJobs());
        assertEquals(Map.of("NO_STORED_RULE", 2L), summary().notDetermined());
        assertEquals("NO_STORED_RULE", summary().lastPublish().reason());
        assertFalse(summary().lastPublish().objectElsewhere());
    }

    @Test
    void aMixedGroupStartsNothingWithASwitchOff() {
        change(source, "s-1", "uid-a", T0);
        unlisted(source, "s-1", "uid-new", T0);
        object(source, "s-1", "obj-new", T0);
        publish(source, "s-1", T0.plusSeconds(2));
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        assertEquals(0, eventJobs());
        assertEquals(List.of("NOT_STARTED/KILL_SWITCH_GLOBAL_OFF"), column("read_state || '/' || read_reason"));
    }

    /** One session as its frames arrive: an object, a new rule that uses it, a changed rule, then the publish. */
    @Test
    void theFramesOfOneSessionInTheirOrderStartTheRead() throws Exception {
        allSwitchesOn();
        InetAddress sender = InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 10});
        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(key);
        var enrolled = new EnrolledSyslogSource(source, SourceVendor.CHECK_POINT, sender, null);
        var receiver = new DirectSyslogReceiver(clock, address -> Optional.of(enrolled), new SyslogEventAllowlistParser(),
                new EventDedupeKeyHasher(key), new WireSpeedShedder(clock),
                new DurableDirectSyslogIntakeSink(new JooqEventIntakeEventRepository(tx), () -> settings().load()));
        // The words of new rules and objects are not measured, so made-up ones stand for them.
        String change = "subject:\"Object Manipulation\"; session_uid:\"s-1\"; ";
        for (String pairs : List.of(
                change + "operation:\"Synthetic New\"; objecttype:\"Synthetic Host\"; uid:\"obj-new\"; loguid:\"{0x1}\"",
                change + "operation:\"Synthetic New\"; objecttype:\"Access Control Rule\"; uid:\"uid-new\"; loguid:\"{0x2}\"",
                change + "operation:\"Modify Rule\"; objecttype:\"Access Control Rule\"; uid:\"uid-a\"; loguid:\"{0x3}\"")) {
            assertEquals(ReceiveOutcome.CHANGE_MESSAGE, send(receiver, sender, pairs));
        }
        assertEquals(ReceiveOutcome.PUBLISH_MESSAGE, send(receiver, sender,
                "operation:\"Publish\"; subject:\"Revision Control\"; session_uid:\"s-1\"; loguid:\"{0x4}\""));
        run(T0.plusSeconds(100));
        start(T0.plusSeconds(100));
        assertEquals(List.of("{" + policyId("a") + "}"), column("would_read"));
        assertEquals(1, eventJobs());
    }

    private static ReceiveOutcome send(DirectSyslogReceiver receiver, InetAddress sender, String pairs) {
        byte[] frame = ("<134>1 2026-12-28T07:30:00Z cp-mgmt.example.test CheckPoint 1 - [" + pairs + "]")
                .getBytes(StandardCharsets.UTF_8);
        return receiver.receive(sender, frame, frame.length, "c");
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
