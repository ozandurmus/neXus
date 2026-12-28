package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.ChangeRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.PublishSession;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.SessionChanges;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeCounterRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DurableDirectSyslogIntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink.RecordResult;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogIntakeRecord;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetention;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SourceVendor;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeObjectType;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeOperation;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.SessionFields;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;

/**
 * Publishes and the changes of their sessions on PostgreSQL ({@code PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}): the
 * join in either order, once per log uid, the cap, two sources apart, retention, and no scope and no job with every switch on.
 * Synthetic ids only; every time is explicit.
 */
class PolicyPublishAndChangePostgresTest {

    private static final String SRC_A = "cp-src-synthetic-a";
    private static final String SRC_B = "cp-src-synthetic-b";
    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");

    private static String key(int n) {
        return "hmac-sha256:" + String.format("%064x", n);
    }

    private static DirectSyslogIntakeRecord change(String source, String session, String uid, ChangeOperation operation,
            ChangeObjectType type, String dedupeKey, Instant at) {
        return new DirectSyslogIntakeRecord(source, SourceVendor.CHECK_POINT, EventClass.POLICY_CHANGE, EventOutcome.UNKNOWN,
                dedupeKey, at, new SessionFields(session, uid, operation, type), at.minusSeconds(2));
    }

    private static DirectSyslogIntakeRecord rule(String source, String session, String uid, String dedupeKey, Instant at) {
        return change(source, session, uid, ChangeOperation.MODIFY_RULE, ChangeObjectType.ACCESS_CONTROL_RULE, dedupeKey, at);
    }

    private static DirectSyslogIntakeRecord publish(String source, String session, String dedupeKey, Instant at) {
        return new DirectSyslogIntakeRecord(source, SourceVendor.CHECK_POINT, EventClass.POLICY_PUBLISHED, EventOutcome.UNKNOWN,
                dedupeKey, at, new SessionFields(session, null, null, null), at);
    }

    private static long count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static DurableDirectSyslogIntakeSink allSwitchesOn(EventIntakeEventStore store) {
        return new DurableDirectSyslogIntakeSink(store,
                () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", true), Map.of(SRC_A, true, SRC_B, true)));
    }

    @Test
    void theJoinHoldsInEitherOrderOncePerLogUidAndNothingIsStarted() throws Exception {
        var fixture = Ui2PostgresFixture.create("evt_publish_join");
        fixture.runFlyway();
        try (var closing = fixture) {
            var store = new JooqEventIntakeEventRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var sink = allSwitchesOn(store);
            long jobsBefore;
            try (var db = fixture.migrateConnection()) {
                jobsBefore = count(db, "select count(*) from jobs");
            }

            // Change, then publish.
            assertEquals(RecordResult.RECORDED, sink.record(rule(SRC_A, "s-1", "{o-1}", key(1), T0)));
            assertEquals(SessionChanges.NOT_PUBLISHED, store.publishSession(SRC_A, "s-1").orElseThrow().changes());
            assertEquals(RecordResult.RECORDED, sink.record(publish(SRC_A, "s-1", key(2), T0.plusSeconds(2))));
            assertEquals(new PublishSession(T0.plusSeconds(2), 1, false, false), store.publishSession(SRC_A, "s-1").orElseThrow());

            // Publish, then change: seen as nothing until the change arrives.
            sink.record(publish(SRC_A, "s-2", key(3), T0));
            assertEquals(SessionChanges.NO_CHANGES_SEEN, store.publishSession(SRC_A, "s-2").orElseThrow().changes());
            sink.record(change(SRC_A, "s-2", "o-2", ChangeOperation.OTHER, ChangeObjectType.ACCESS_CONTROL_RULE, key(4), T0.plusSeconds(1)));
            var late = store.publishSession(SRC_A, "s-2").orElseThrow();
            assertEquals(new PublishSession(T0, 1, true, false), late);
            assertEquals(SessionChanges.CHANGES_SEEN, late.changes());

            // The same log uid is stored once; without one every frame is stored.
            assertEquals(RecordResult.DUPLICATE, sink.record(rule(SRC_A, "s-1", "{o-1}", key(1), T0.plusSeconds(5))));
            assertEquals(RecordResult.DUPLICATE, sink.record(publish(SRC_A, "s-1", key(2), T0.plusSeconds(5))));
            sink.record(rule(SRC_A, "s-3", "o-3", null, T0));
            sink.record(rule(SRC_A, "s-3", "o-3", null, T0));
            assertEquals(2, store.publishSession(SRC_A, "s-3").orElseThrow().changeCount());

            // The same session uid from another source is another session.
            sink.record(rule(SRC_B, "s-1", "o-9", key(1), T0));
            assertEquals(new PublishSession(null, 1, false, false), store.publishSession(SRC_B, "s-1").orElseThrow());
            assertEquals(1, store.publishSession(SRC_A, "s-1").orElseThrow().changeCount());
            assertTrue(store.publishSession(SRC_B, "s-2").isEmpty());

            try (var db = fixture.migrateConnection()) {
                assertEquals(0, count(db, "select count(*) from event_trigger_scope"), "no scope with every switch on");
                assertEquals(jobsBefore, count(db, "select count(*) from jobs"), "no job");
                assertEquals(2, count(db, "select count(*) from policy_change_event where event_class = 'POLICY_PUBLISHED' "
                        + "and event_outcome = 'UNKNOWN' and trigger_outcome = 'NOT_TRIGGERED_OUTCOME_UNKNOWN'"));
                assertEquals(0, count(db, "select count(*) from policy_change_event where event_class <> 'POLICY_PUBLISHED'"),
                        "a change is no event row");
                assertEquals(1, count(db, "select count(*) from policy_publish_change where event_source_id = '" + SRC_A
                        + "' and session_uid = 's-1' and object_uid = '{o-1}' and event_time = '2026-12-01T09:59:58Z'"));
            }
            // A publish is no policy install: the per-source install summaries do not move.
            assertTrue(store.summaries(T0).isEmpty());

            // The counter table takes the two new words.
            var counters = new JooqEventIntakeCounterRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            counters.addHourCounts(T0.truncatedTo(ChronoUnit.HOURS), List.of(
                    new EventIntakeCounterStore.Delta(SRC_A, "PUBLISH_MESSAGE", 1),
                    new EventIntakeCounterStore.Delta(SRC_A, "CHANGE_MESSAGE", 2)));
        }
    }

    @Test
    void aSessionKeepsAtMostTwoThousandChangesAndRetentionRemovesOldSessionsWithTheirChanges() throws Exception {
        var fixture = Ui2PostgresFixture.create("evt_publish_cap");
        fixture.runFlyway();
        try (var closing = fixture) {
            var store = new JooqEventIntakeEventRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            int cap = EventIntakeEventStore.MAX_CHANGES_PER_SESSION;
            for (int i = 1; i <= cap; i++) {
                assertFalse(store.recordChange(new ChangeRecord(SRC_A, "s-big", "o-" + i, "MODIFY_RULE", "ACCESS_CONTROL_RULE",
                        null, key(i), T0)).duplicate());
            }
            assertEquals(new PublishSession(null, cap, false, false), store.publishSession(SRC_A, "s-big").orElseThrow());
            store.recordChange(new ChangeRecord(SRC_A, "s-big", "o-over", "OTHER", "OTHER", null, key(cap + 1), T0));
            assertEquals(new PublishSession(null, cap, true, true), store.publishSession(SRC_A, "s-big").orElseThrow(),
                    "above the cap nothing is stored and the session is marked");

            Instant now = T0.plus(Duration.ofDays(120));
            store.recordChange(new ChangeRecord(SRC_A, "s-new", "o-1", "MODIFY_RULE", "ACCESS_CONTROL_RULE", null, key(cap + 2), now));
            var pass = new EventIntakeRetention(store, Clock.fixed(now, ZoneOffset.UTC), true).pass();
            assertEquals(0, pass.failures());
            assertEquals(1, pass.publishSessions());
            assertTrue(store.publishSession(SRC_A, "s-big").isEmpty());
            assertEquals(1, store.publishSession(SRC_A, "s-new").orElseThrow().changeCount());
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, count(db, "select count(*) from policy_publish_change"));
            }
        }
    }

    @Test
    void theMigrationRunsTwiceAndRefusesUnlistedWords() throws Exception {
        var fixture = Ui2PostgresFixture.create("evt_publish_checks");
        fixture.runFlyway();
        try (var closing = fixture; var db = fixture.migrateConnection(); var st = db.createStatement()) {
            var migration = java.nio.file.Files.list(Ui2PostgresFixture.migrationDirectory())
                    .filter(p -> p.getFileName().toString().endsWith("__policy_publish_and_change_messages.sql"))
                    .findFirst().orElseThrow();
            db.setAutoCommit(false);
            try {
                st.execute(java.nio.file.Files.readString(migration, StandardCharsets.UTF_8));
                st.execute(java.nio.file.Files.readString(migration, StandardCharsets.UTF_8));
            } finally {
                db.rollback();
                db.setAutoCommit(true);
            }
            st.execute("insert into policy_publish_session (event_source_id, session_uid, first_seen_at, last_seen_at) "
                    + "values ('cp-src-synthetic-a', 's-1', now(), now())");
            String insert = "insert into policy_publish_change (change_id, event_source_id, session_uid, object_uid, operation, "
                    + "object_type, received_at) values (gen_random_uuid(), 'cp-src-synthetic-a', 's-1', '%s', '%s', '%s', now())";
            st.execute(String.format(insert, "o-1", "OTHER", "OTHER"));
            for (String bad : List.of(String.format(insert, "o 1", "OTHER", "OTHER"),
                    String.format(insert, "o-1", "Modify Rule", "OTHER"), String.format(insert, "o-1", "OTHER", "Host"))) {
                org.junit.jupiter.api.Assertions.assertThrows(SQLException.class, () -> st.execute(bad), bad);
            }
        }
    }
}
