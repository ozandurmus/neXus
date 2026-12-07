package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.EventRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeRetentionSettingRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetention;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService;

/**
 * The stored event-retention window (V325) on PostgreSQL: the table CHECKs (2 to 90 days, one row, a reason of 8 to 500
 * characters), the audit row with the reason and the actor redacted, and the hourly pass deleting exactly the rows older than the
 * stored window while a dirty scope survives. Synthetic ids only; every time is explicit, no test reads the clock.
 */
class EventIntakeRetentionSettingPostgresTest {
    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String REASON = "private operator remark about the retention";
    private static final String SRC_A = "cp-src-synthetic-a";
    private static final String SRC_B = "cp-src-synthetic-b";
    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");

    private static JooqTransactionBoundary transactions(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static boolean accepted(Statement st, String sql) throws SQLException {
        st.execute("SAVEPOINT probe");
        try {
            st.execute(sql);
            st.execute("RELEASE SAVEPOINT probe");
            return true;
        } catch (SQLException refused) {
            st.execute("ROLLBACK TO SAVEPOINT probe");
            return false;
        }
    }

    private static long count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    @Test
    void theTableAcceptsTwoToNinetyDaysOneRowAndAReasonOfEightToFiveHundredCharacters() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_retention_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.retention'");
                String insert = "insert into event_intake_retention_setting(event_retention_days, reason, updated_by) values ";
                assertFalse(accepted(st, insert + "(0, 'fixture: zero days', 'f')"));
                assertFalse(accepted(st, insert + "(1, 'fixture: one day', 'f')"));
                assertFalse(accepted(st, insert + "(91, 'fixture: over the ceiling', 'f')"));
                assertFalse(accepted(st, insert + "(30, 'short', 'f')"));
                assertFalse(accepted(st, insert + "(30, '" + "x".repeat(501) + "', 'f')"));
                assertFalse(accepted(st, "insert into event_intake_retention_setting(singleton, event_retention_days, reason, updated_by) "
                        + "values (false, 30, 'fixture: not the singleton', 'f')"));
                assertTrue(accepted(st, insert + "(2, 'fixture: the floor', 'f')"));
                assertFalse(accepted(st, insert + "(90, 'fixture: a second row', 'f')"));
                assertTrue(accepted(st, "update event_intake_retention_setting set event_retention_days = 90"));
                assertFalse(accepted(st, "update event_intake_retention_setting set event_retention_days = 91"));
                db.rollback();
            }
        }
    }

    @Test
    void aWriteIsAuditedWithTheDayCountInFullAndTheReasonAndActorRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_retention_audit")) {
            var repository = new JooqEventIntakeRetentionSettingRepository(transactions(fixture));
            assertEquals(Optional.empty(), repository.read(), "no row = the default applies");
            var stored = repository.write(ADMIN, 30, REASON);
            assertEquals(30, stored.eventRetentionDays());
            assertEquals(30, repository.read().orElseThrow().eventRetentionDays());
            repository.write(ADMIN, 7, REASON);
            assertEquals(7, repository.read().orElseThrow().eventRetentionDays(), "the singleton row is updated in place");
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                assertEquals(1, count(db, "select count(*) from event_intake_retention_setting"));
                try (ResultSet rows = st.executeQuery("select operation, coalesce(before_state::text, ''), after_state::text, action_id "
                        + "from audit_log where table_name = 'event_intake_retention_setting' order by audit_id")) {
                    int seen = 0;
                    while (rows.next()) {
                        seen++;
                        String state = rows.getString(2) + rows.getString(3);
                        assertEquals("event_intake_retention_set", rows.getString(4));
                        assertFalse(state.contains("private operator remark"), "the reason never reaches the audit log in clear");
                        assertFalse(state.contains(ADMIN), "the actor is redacted in the audit log");
                    }
                    assertEquals(2, seen, "one insert and one update");
                }
                try (ResultSet rows = st.executeQuery("select after_state::text from audit_log "
                        + "where table_name = 'event_intake_retention_setting' and operation = 'UPDATE'")) {
                    assertTrue(rows.next());
                    assertTrue(rows.getString(1).contains("\"event_retention_days\": 7"), "the day count is audited in full");
                }
                String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory()
                        .resolve("V325__event_intake_retention_setting.sql"));
                db.setAutoCommit(false);
                try {
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
                assertNotNull(count(db, "select count(*) from event_intake_retention_setting"));
            }
        }
    }

    private static void recordAged(JooqEventIntakeEventRepository events, String source, String outcome, int days) {
        events.record(new EventRecord(source, "CHECK_POINT", "POLICY_INSTALLED", outcome,
                "hmac-sha256:" + String.format("%064x", days * 10 + outcome.length()), NOW.minus(Duration.ofDays(days))),
                KillSwitchState.ALL_OPEN);
    }

    @Test
    void thePassDeletesExactlyTheRowsOlderThanTheStoredWindowAndKeepsADirtyScope() throws Exception {
        for (int window : new int[] {90, 30, 2}) {
            try (var fixture = Ui2PostgresFixture.createAndMigrate("event_retention_pass_" + window)) {
                var tx = transactions(fixture);
                var events = new JooqEventIntakeEventRepository(tx);
                var settings = new EventIntakeRetentionSettingsService(new JooqEventIntakeRetentionSettingRepository(tx),
                        Clock.fixed(NOW, ZoneOffset.UTC));
                if (window != 90) {
                    assertTrue(settings.set(ADMIN, window, REASON).ok());
                }
                // Source A: events aged 1 and 3 days (failed installs, evidence only) and a successful install 40 days ago, which
                // leaves A's scope dirty (a debounce still waiting). Source B: one successful install 40 days ago, scope made idle.
                recordAged(events, SRC_A, "FAILED", 1);
                recordAged(events, SRC_A, "FAILED", 3);
                recordAged(events, SRC_A, "SUCCEEDED", 40);
                recordAged(events, SRC_B, "SUCCEEDED", 40);
                try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                    assertEquals(1, count(db, "select count(*) from event_trigger_scope where scope_ref = '" + SRC_A + "' and dirty"));
                    st.execute("update event_trigger_scope set dirty = false, trigger_due_at = null, max_due_at = null "
                            + "where scope_ref = '" + SRC_B + "'");
                    assertEquals(2, count(db, "select count(*) from event_trigger_scope where last_event_at < '"
                            + NOW.minus(Duration.ofDays(30)) + "'"), "both scopes are older than a 30-day window");
                }
                var pass = new EventIntakeRetention(events, Clock.fixed(NOW, ZoneOffset.UTC), true, settings::effectiveDays).pass();
                assertEquals(0, pass.failures());
                try (Connection db = fixture.migrateConnection()) {
                    long left = count(db, "select count(*) from policy_change_event");
                    // Events aged 1, 3, 40 (A) and 40 (B): a 90-day window keeps all four, 30 days deletes the two 40-day-old rows,
                    // 2 days also deletes the 3-day-old row.
                    assertEquals(window == 90 ? 4 : window == 30 ? 2 : 1, left, "window " + window);
                    assertEquals(4 - left, pass.events(), "window " + window);
                    assertEquals(1, count(db, "select count(*) from event_trigger_scope where scope_ref = '" + SRC_A + "'"),
                            "a dirty scope is never removed (window " + window + ")");
                    assertEquals(window == 90 ? 1 : 0, count(db, "select count(*) from event_trigger_scope where scope_ref = '" + SRC_B + "'"),
                            "the idle scope goes only when its newest event is older than the window (window " + window + ")");
                }
            }
        }
    }
}
