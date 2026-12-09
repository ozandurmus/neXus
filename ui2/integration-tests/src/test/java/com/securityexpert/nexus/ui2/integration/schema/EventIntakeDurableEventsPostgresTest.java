package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.EventRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.SourceSummary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.Stored;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.TriggerOutcome;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogIntakeRecord;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DurableDirectSyslogIntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetention;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;

/**
 * The durable intake of the direct Check Point syslog feed on PostgreSQL (V323): every accepted event is stored once, the per-source
 * debounce scope follows the pure state machine across restarts, a kill switch that is OFF, missing or unreadable never marks a
 * scope dirty, the 24-hour duplicate rule holds across midnight and the 90-day retention is bounded. Synthetic ids only; every time
 * is explicit, no test reads the clock.
 */
class EventIntakeDurableEventsPostgresTest {
    private static final String SRC_A = "cp-src-synthetic-a";
    private static final String SRC_B = "cp-src-synthetic-b";
    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");
    private static final String KEY_1 = "hmac-sha256:" + "a".repeat(64);
    private static final String KEY_2 = "hmac-sha256:" + "b".repeat(64);
    private static final KillSwitchState CLOSED = new KillSwitchState(false, false, false);

    private record Env(Ui2PostgresFixture fixture, JooqEventIntakeEventRepository store) {
    }

    private static Env env(String name) throws Exception {
        var fixture = Ui2PostgresFixture.create(name);
        fixture.runFlyway();
        var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        return new Env(fixture, new JooqEventIntakeEventRepository(tx));
    }

    private static EventRecord install(String source, Instant at, String key) {
        return new EventRecord(source, "CHECK_POINT", "POLICY_INSTALLED", "SUCCEEDED", key, at);
    }

    private static EventRecord of(String source, String eventClass, String outcome, Instant at, String key) {
        return new EventRecord(source, "CHECK_POINT", eventClass, outcome, key, at);
    }

    private static long count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static String text(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    private static void exec(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement()) {
            st.execute(sql);
        }
    }

    @Test
    void theDebounceFollowsTheTimingInForceAndTheShippedValuesReproduceTodaysDueTimes() throws Exception {
        var fixture = Ui2PostgresFixture.create("evt_debounce_timing");
        fixture.runFlyway();
        try (var closing = fixture) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var timing = new java.util.concurrent.atomic.AtomicReference<>(
                    com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming.DEFAULTS);
            var store = new JooqEventIntakeEventRepository(tx, timing::get);

            // The shipped values: 90 s quiet, 10 min maximum.
            assertEquals(TriggerOutcome.DEBOUNCING, store.record(install(SRC_A, T0, KEY_1), KillSwitchState.ALL_OPEN).triggerOutcome());
            var shipped = store.summaries(T0).get(SRC_A).scope();
            assertEquals(T0.plusSeconds(90), shipped.triggerDueAt());
            assertEquals(T0.plusSeconds(600), shipped.maxDueAt());

            // A stricter timing (300 s quiet, 30 min maximum) is read for the next event of another source.
            timing.set(new com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming(105, 180, 45, 300, 1800, 600, 6, 30));
            assertEquals(TriggerOutcome.DEBOUNCING, store.record(install(SRC_B, T0, KEY_2), KillSwitchState.ALL_OPEN).triggerOutcome());
            var slow = store.summaries(T0).get(SRC_B).scope();
            assertEquals(T0.plusSeconds(300), slow.triggerDueAt());
            assertEquals(T0.plusSeconds(1800), slow.maxDueAt());

            // The same source's next event extends from the stored window under the timing now in force.
            String third = "hmac-sha256:" + "c".repeat(64);
            store.record(install(SRC_B, T0.plusSeconds(100), third), KillSwitchState.ALL_OPEN);
            var extended = store.summaries(T0).get(SRC_B).scope();
            assertEquals(T0, extended.firstEventAt());
            assertEquals(T0.plusSeconds(400), extended.triggerDueAt());
            assertEquals(T0.plusSeconds(1800), extended.maxDueAt());
        }
    }

    @Test
    void aSuccessfulInstallWithTheSwitchOnDebouncesAndTheDueTimeIsCappedAtTenMinutes() throws Exception {
        var e = env("evt_debounce");
        try (var closing = e.fixture()) {
            Stored first = e.store().record(install(SRC_A, T0, KEY_1), KillSwitchState.ALL_OPEN);
            assertFalse(first.duplicate());
            assertEquals(TriggerOutcome.DEBOUNCING, first.triggerOutcome());
            SourceSummary one = e.store().summaries(T0).get(SRC_A);
            assertTrue(one.scope().dirty());
            assertEquals(T0, one.scope().firstEventAt());
            assertEquals(T0.plusSeconds(90), one.scope().triggerDueAt());
            assertEquals(T0.plus(Duration.ofMinutes(10)), one.scope().maxDueAt());

            // A stream of events 60 s apart for 12 minutes: the due time follows the newest event until the 10-minute cap.
            for (int i = 1; i <= 12; i++) {
                Instant at = T0.plusSeconds(60L * i);
                String key = "hmac-sha256:" + String.format("%064x", i + 10);
                Stored stored = e.store().record(install(SRC_A, at, key), KillSwitchState.ALL_OPEN);
                assertEquals(TriggerOutcome.DEBOUNCING, stored.triggerOutcome());
                var scope = e.store().summaries(at).get(SRC_A).scope();
                Instant expectedDue = at.plusSeconds(90).isBefore(T0.plus(Duration.ofMinutes(10)))
                        ? at.plusSeconds(90) : T0.plus(Duration.ofMinutes(10));
                assertEquals(expectedDue, scope.triggerDueAt(), "event " + i);
                assertEquals(T0, scope.firstEventAt(), "the window opens at the first event");
                assertEquals(at, scope.lastEventAt());
            }
            assertEquals(T0.plus(Duration.ofMinutes(10)), e.store().summaries(T0).get(SRC_A).scope().triggerDueAt());
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(13, count(db, "select count(*) from policy_change_event where event_source_id = '" + SRC_A + "'"));
                assertEquals(1, count(db, "select count(*) from event_trigger_scope"));
            }
        }
    }

    @Test
    void aSwitchThatIsOffMissingOrUnreadableRecordsTheEventAndNeverMarksAScopeDirty() throws Exception {
        var e = env("evt_killswitch");
        try (var closing = e.fixture()) {
            // The sink maps the switch rows exactly like the status view: OFF row, no row for the source, unreadable snapshot.
            Supplier<SettingsSnapshot> off = () -> new SettingsSnapshot(false, Map.of("CHECK_POINT", true), Map.of(SRC_A, true));
            Supplier<SettingsSnapshot> sourceMissing = () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", true), Map.of());
            Supplier<SettingsSnapshot> unreadable = () -> new SettingsSnapshot(false, null, null);
            Supplier<SettingsSnapshot> throwing = () -> {
                throw new IllegalStateException("store down");
            };
            int i = 0;
            for (Supplier<SettingsSnapshot> settings : List.of(off, sourceMissing, unreadable, throwing)) {
                var sink = new DurableDirectSyslogIntakeSink(e.store(), settings);
                Instant at = T0.plusSeconds(i++);
                assertEquals(IntakeSink.RecordResult.RECORDED, sink.record(new DirectSyslogIntakeRecord(
                        SRC_A, Vendor.CHECK_POINT, EventClass.POLICY_INSTALLED, EventOutcome.SUCCEEDED,
                        "hmac-sha256:" + String.format("%064x", i), at)));
            }
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(4, count(db, "select count(*) from policy_change_event where trigger_outcome = 'NOT_TRIGGERED_KILL_SWITCH'"));
                assertEquals(0, count(db, "select count(*) from event_trigger_scope"), "no scope row is written while the switch is not open");
            }
            // An already stored idle or dirty scope is not moved by a closed switch either.
            e.store().record(install(SRC_A, T0.plusSeconds(100), KEY_2), KillSwitchState.ALL_OPEN);
            var before = e.store().summaries(T0).get(SRC_A).scope();
            Stored closed = e.store().record(install(SRC_A, T0.plusSeconds(200), "hmac-sha256:" + "c".repeat(64)), CLOSED);
            assertEquals(TriggerOutcome.NOT_TRIGGERED_KILL_SWITCH, closed.triggerOutcome());
            assertEquals(before, e.store().summaries(T0).get(SRC_A).scope());
            // The switch ON through the sink: the same sink code path debounces.
            var on = new DurableDirectSyslogIntakeSink(e.store(),
                    () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", true), Map.of(SRC_B, true)));
            on.record(new DirectSyslogIntakeRecord(SRC_B, Vendor.CHECK_POINT, EventClass.POLICY_INSTALLED, EventOutcome.SUCCEEDED, null, T0));
            assertTrue(e.store().summaries(T0).get(SRC_B).scope().dirty());
        }
    }

    @Test
    void theSameKeyWithinTwentyFourHoursIsADuplicateEvenAcrossMidnightAndAfterTwentyFiveHoursItIsRecorded() throws Exception {
        var e = env("evt_dedupe");
        try (var closing = e.fixture()) {
            Instant late = Instant.parse("2026-12-01T23:30:00Z");
            assertFalse(e.store().record(install(SRC_A, late, KEY_1), KillSwitchState.ALL_OPEN).duplicate());
            // Same key 2 hours later, on the next UTC day: duplicate, whatever bucket it sits in.
            Instant nextDay = Instant.parse("2026-12-02T01:30:00Z");
            Stored dup = e.store().record(install(SRC_A, nextDay, KEY_1), KillSwitchState.ALL_OPEN);
            assertTrue(dup.duplicate());
            assertNull(dup.triggerOutcome());
            // 23 h 59 m later: still inside the 24 hours.
            assertTrue(e.store().record(install(SRC_A, late.plus(Duration.ofHours(23).plusMinutes(59)), KEY_1), KillSwitchState.ALL_OPEN).duplicate());
            // 25 h later: recorded again.
            Instant after25h = late.plus(Duration.ofHours(25));
            assertFalse(e.store().record(install(SRC_A, after25h, KEY_1), KillSwitchState.ALL_OPEN).duplicate());
            // The same key of another source is another event.
            assertFalse(e.store().record(install(SRC_B, late, KEY_1), KillSwitchState.ALL_OPEN).duplicate());
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(2, count(db, "select count(*) from policy_change_event where event_source_id = '" + SRC_A + "'"));
                assertEquals(1, count(db, "select count(*) from policy_change_event where event_source_id = '" + SRC_B + "'"));
            }
        }
    }

    @Test
    void aDuplicateChangesNoScopeAndANullKeyIsNeverADuplicate() throws Exception {
        var e = env("evt_dup_scope");
        try (var closing = e.fixture()) {
            e.store().record(install(SRC_A, T0, KEY_1), KillSwitchState.ALL_OPEN);
            var scope = e.store().summaries(T0).get(SRC_A).scope();
            assertTrue(e.store().record(install(SRC_A, T0.plusSeconds(30), KEY_1), KillSwitchState.ALL_OPEN).duplicate());
            assertEquals(scope, e.store().summaries(T0).get(SRC_A).scope(), "a duplicate does not move the debounce");
            for (int i = 1; i <= 3; i++) {
                assertFalse(e.store().record(install(SRC_A, T0.plusSeconds(40 + i), null), KillSwitchState.ALL_OPEN).duplicate());
            }
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(4, count(db, "select count(*) from policy_change_event"));
                assertEquals(3, count(db, "select count(*) from policy_change_event where dedupe_key is null"));
            }
        }
    }

    @Test
    void aFailedInstallAndAnUnknownOutcomeNeverTouchTheScope() throws Exception {
        var e = env("evt_not_success");
        try (var closing = e.fixture()) {
            Stored failed = e.store().record(of(SRC_A, "POLICY_INSTALLED", "FAILED", T0, KEY_1), KillSwitchState.ALL_OPEN);
            assertEquals(TriggerOutcome.NOT_TRIGGERED_FAILED_INSTALL, failed.triggerOutcome());
            Stored unknown = e.store().record(of(SRC_A, "POLICY_INSTALLED", "UNKNOWN", T0.plusSeconds(1), KEY_2), KillSwitchState.ALL_OPEN);
            assertEquals(TriggerOutcome.NOT_TRIGGERED_OUTCOME_UNKNOWN, unknown.triggerOutcome());
            Stored submitted = e.store().record(of(SRC_A, "POLICY_INSTALLED", "SUBMITTED", T0.plusSeconds(2), null), KillSwitchState.ALL_OPEN);
            assertEquals(TriggerOutcome.NOT_TRIGGERED_OUTCOME_UNKNOWN, submitted.triggerOutcome());
            // A success of a class that is not a policy install proves no install either.
            Stored heartbeat = e.store().record(of(SRC_A, "HEARTBEAT", "SUCCEEDED", T0.plusSeconds(3), null), KillSwitchState.ALL_OPEN);
            assertEquals(TriggerOutcome.NOT_TRIGGERED_OUTCOME_UNKNOWN, heartbeat.triggerOutcome());
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(4, count(db, "select count(*) from policy_change_event"));
                assertEquals(0, count(db, "select count(*) from event_trigger_scope"));
            }
            // With a dirty scope, a failure still leaves it as it was.
            e.store().record(install(SRC_A, T0.plusSeconds(10), "hmac-sha256:" + "d".repeat(64)), KillSwitchState.ALL_OPEN);
            var scope = e.store().summaries(T0).get(SRC_A).scope();
            e.store().record(of(SRC_A, "POLICY_INSTALLED", "FAILED", T0.plusSeconds(20), "hmac-sha256:" + "e".repeat(64)), KillSwitchState.ALL_OPEN);
            assertEquals(scope, e.store().summaries(T0).get(SRC_A).scope());
        }
    }

    @Test
    void twoSourcesNeverShareAScopeAndANewRepositoryContinuesTheScopeAfterARestart() throws Exception {
        var e = env("evt_restart");
        try (var closing = e.fixture()) {
            e.store().record(install(SRC_A, T0, KEY_1), KillSwitchState.ALL_OPEN);
            e.store().record(install(SRC_B, T0.plusSeconds(300), KEY_1), KillSwitchState.ALL_OPEN);
            var a = e.store().summaries(T0).get(SRC_A).scope();
            var b = e.store().summaries(T0).get(SRC_B).scope();
            assertEquals(T0, a.firstEventAt());
            assertEquals(T0.plusSeconds(300), b.firstEventAt());
            assertEquals(T0.plusSeconds(90), a.triggerDueAt());
            assertEquals(T0.plusSeconds(390), b.triggerDueAt());

            // A pod restart: a new repository instance on the same database continues the window of the first event.
            var restarted = new JooqEventIntakeEventRepository(
                    new JooqTransactionBoundary(DSL.using(e.fixture().appDataSource(), SQLDialect.POSTGRES)));
            Instant later = T0.plusSeconds(60);
            Stored stored = restarted.record(install(SRC_A, later, KEY_2), KillSwitchState.ALL_OPEN);
            assertEquals(TriggerOutcome.DEBOUNCING, stored.triggerOutcome());
            var continued = restarted.summaries(later).get(SRC_A).scope();
            assertEquals(T0, continued.firstEventAt(), "the window is the same one the old instance opened");
            assertEquals(later.plusSeconds(90), continued.triggerDueAt());
            assertEquals(b, restarted.summaries(later).get(SRC_B).scope(), "the other source is untouched");
            // The 24-hour dedupe survives the restart as well.
            assertTrue(restarted.record(install(SRC_A, later.plusSeconds(5), KEY_1), KillSwitchState.ALL_OPEN).duplicate());
        }
    }

    @Test
    void summariesCountTheLastTwentyFourHoursAndReportTheNewestEvent() throws Exception {
        var e = env("evt_summary");
        try (var closing = e.fixture()) {
            Instant now = T0.plus(Duration.ofDays(2));
            e.store().record(install(SRC_A, now.minus(Duration.ofHours(30)), KEY_1), KillSwitchState.ALL_OPEN);
            e.store().record(install(SRC_A, now.minus(Duration.ofHours(23)), KEY_2), KillSwitchState.ALL_OPEN);
            e.store().record(of(SRC_A, "POLICY_INSTALLED", "FAILED", now.minus(Duration.ofHours(1)), null), KillSwitchState.ALL_OPEN);
            SourceSummary summary = e.store().summaries(now).get(SRC_A);
            assertEquals(2, summary.eventsStored24h());
            assertEquals(now.minus(Duration.ofHours(1)), summary.lastEventAt());
            assertNull(e.store().summaries(now).get(SRC_B), "a source with nothing stored has no summary; the status reads that as zero");
        }
    }

    @Test
    void retentionKeepsNinetyDaysIsBoundedPerPassAndKeepsADirtyScope() throws Exception {
        var e = env("evt_retention");
        try (var closing = e.fixture()) {
            Instant now = Instant.parse("2026-12-05T12:00:00Z");
            Instant old = now.minus(Duration.ofDays(EventIntakeRetention.EVENT_RETENTION_DAYS)).minusSeconds(60);
            Instant keep = now.minus(Duration.ofDays(EventIntakeRetention.EVENT_RETENTION_DAYS)).plusSeconds(60);
            // Three old events and one newer one for SRC_A (a dirty scope), one old event for SRC_B (an idle scope).
            for (int i = 0; i < 3; i++) {
                e.store().record(of(SRC_A, "POLICY_INSTALLED", "FAILED", old.minusSeconds(i), "hmac-sha256:" + String.format("%064x", i + 1)),
                        KillSwitchState.ALL_OPEN);
            }
            e.store().record(install(SRC_A, keep, KEY_1), KillSwitchState.ALL_OPEN);
            e.store().record(install(SRC_B, old, KEY_2), KillSwitchState.ALL_OPEN);
            try (var db = e.fixture().migrateConnection()) {
                // The scopes were created at their (old) event time; make SRC_B idle as a later lane's dispatch would.
                exec(db, "update event_trigger_scope set dirty = false, trigger_due_at = null, max_due_at = null where scope_ref = '" + SRC_B + "'");
            }
            var retention = new EventIntakeRetention(e.store(), Clock.fixed(now, ZoneOffset.UTC), true);
            var pass = retention.pass();
            assertEquals(0, pass.failures());
            assertEquals(4, pass.events(), "the four events older than 90 days");
            assertEquals(1, pass.scopes(), "the idle scope whose newest event is older than 90 days");
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(1, count(db, "select count(*) from policy_change_event"));
                assertEquals(keep.toString(), text(db, "select to_char(received_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') from policy_change_event"));
                assertEquals(1, count(db, "select count(*) from event_trigger_scope where scope_ref = '" + SRC_A + "' and dirty"));
            }
            assertEquals(0, retention.pass().events(), "a second pass has nothing left to remove");

            // Bounded: one call removes at most the limit.
            for (int i = 0; i < 5; i++) {
                e.store().record(of(SRC_B, "POLICY_INSTALLED", "FAILED", old.minusSeconds(100 + i), "hmac-sha256:" + String.format("%064x", i + 100)),
                        KillSwitchState.ALL_OPEN);
            }
            assertEquals(2, e.store().deleteEventsBefore(now.minus(Duration.ofDays(90)), 2));
            assertEquals(3, e.store().deleteEventsBefore(now.minus(Duration.ofDays(90)), 100));
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(1, count(db, "select count(*) from policy_change_event"), "only the event inside the 90 days is left");
            }
        }
    }

    @Test
    void theChecksRefuseAnUnknownClassWordAndAMalformedKeyAndTheMigrationRunsTwice() throws Exception {
        var e = env("evt_checks");
        try (var closing = e.fixture()) {
            String insert = "insert into policy_change_event (event_id, event_source_id, vendor, event_class, event_outcome, received_at, "
                    + "dedupe_bucket, dedupe_key, trigger_outcome) values (gen_random_uuid(), 'cp-src-synthetic-a', 'CHECK_POINT', '%s', '%s', now(), current_date, %s, '%s')";
            try (var db = e.fixture().migrateConnection()) {
                exec(db, String.format(insert, "POLICY_INSTALLED", "SUCCEEDED", "null", "DEBOUNCING"));
                assertThrows(SQLException.class, () -> exec(db, String.format(insert, "POLICY_DELETED", "SUCCEEDED", "null", "DEBOUNCING")));
                assertThrows(SQLException.class, () -> exec(db, String.format(insert, "POLICY_INSTALLED", "MAYBE", "null", "DEBOUNCING")));
                assertThrows(SQLException.class, () -> exec(db, String.format(insert, "POLICY_INSTALLED", "SUCCEEDED", "null", "TRIGGERED")));
                assertThrows(SQLException.class, () -> exec(db, String.format(insert, "POLICY_INSTALLED", "SUCCEEDED", "'sha256:abc'", "DEBOUNCING")));
                assertThrows(SQLException.class, () -> exec(db, String.format(insert, "POLICY_INSTALLED", "SUCCEEDED",
                        "'hmac-sha256:" + "A".repeat(64) + "'", "DEBOUNCING")), "upper-case hex is not the keyed hash form");
                assertThrows(SQLException.class, () -> exec(db, "insert into event_trigger_scope (scope_kind, scope_ref) values ('UNIT', 'x')"));
                assertThrows(SQLException.class, () -> exec(db, "insert into event_trigger_scope (scope_kind, scope_ref) values ('EVENT_SOURCE', '192.0.2.10')"));
                assertThrows(SQLException.class, () -> exec(db,
                        "insert into event_trigger_scope (scope_kind, scope_ref, dirty, defer_reason) values ('EVENT_SOURCE', 'cp-x', false, 'SOMETIMES')"));
                assertThrows(SQLException.class, () -> exec(db,
                        "insert into event_trigger_scope (scope_kind, scope_ref, dirty) values ('EVENT_SOURCE', 'cp-y', true)"), "dirty needs its due times");

                // The migration file runs twice in one rolled-back transaction.
                String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory()
                        .resolve("V323__event_intake_durable_events_and_scope.sql"));
                db.setAutoCommit(false);
                try {
                    exec(db, sql);
                    exec(db, sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
                assertNotNull(text(db, "select to_regclass('public.policy_change_event')::text"));
            }
        }
    }
}
