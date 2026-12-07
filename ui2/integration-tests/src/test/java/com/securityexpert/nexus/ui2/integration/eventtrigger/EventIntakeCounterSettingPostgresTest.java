package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.Delta;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.HourRow;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeCounterRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeCounterSettingRepository;
import com.securityexpert.nexus.ui2.service.eventintake.counters.EventIntakeCounterRetention;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService;

/**
 * The counter retention setting (V327) on PostgreSQL: the singleton table refuses 13 and 91 days and a second row, a write is
 * audited with the days in full and the reason and the actor redacted, the retention pass removes exactly the hours older than
 * the stored window (counter hours aged 5, 20 and 60 days under 90, 30 and 14 days), and the migration file is repeatable.
 * Time is relative to one fixed instant.
 */
class EventIntakeCounterSettingPostgresTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:20:00Z");
    private static final Instant HOUR = NOW.truncatedTo(ChronoUnit.HOURS);
    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String REASON = "private operator remark about retention";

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

    private static long count(List<HourRow> rows, Instant hour) {
        return rows.stream().filter(r -> r.hourBucket().equals(hour) && r.outcome().equals("ACCEPTED")).mapToLong(HourRow::count)
                .findFirst().orElse(-1);
    }

    @Test
    void theTableIsASingletonOfFourteenToNinetyDaysAndARealReason() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_setting_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.counter_setting'");
                String insert = "insert into event_intake_counter_setting(singleton, counter_retention_days, reason, updated_by) values ";
                assertFalse(accepted(st, insert + "(true, 13, 'fixture: below the floor', 'f')"), "13 days");
                assertFalse(accepted(st, insert + "(true, 91, 'fixture: above the ceiling', 'f')"), "91 days");
                assertFalse(accepted(st, insert + "(true, 0, 'fixture: zero days', 'f')"));
                assertFalse(accepted(st, insert + "(true, -1, 'fixture: negative days', 'f')"));
                assertFalse(accepted(st, insert + "(true, NULL, 'fixture: no days', 'f')"));
                assertFalse(accepted(st, insert + "(false, 30, 'fixture: not the singleton', 'f')"));
                assertFalse(accepted(st, insert + "(true, 30, 'short', 'f')"));
                assertFalse(accepted(st, insert + "(true, 30, '" + "x".repeat(501) + "', 'f')"));
                assertTrue(accepted(st, insert + "(true, 14, 'fixture: the floor itself', 'f')"));
                assertFalse(accepted(st, insert + "(true, 30, 'fixture: a second singleton row', 'f')"));
                assertTrue(accepted(st, "update event_intake_counter_setting set counter_retention_days = 90"));
                assertFalse(accepted(st, "update event_intake_counter_setting set counter_retention_days = 91"));
                assertFalse(accepted(st, "update event_intake_counter_setting set counter_retention_days = 13"));
                db.rollback();
            }
        }
    }

    @Test
    void aWriteIsStoredReadBackAndAuditedWithTheReasonAndActorRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_setting_audit")) {
            var repository = new JooqEventIntakeCounterSettingRepository(transactions(fixture));
            assertEquals(Optional.empty(), repository.read(), "no row = the default");
            var stored = repository.writeRetentionDays(ADMIN, 30, REASON);
            assertEquals(30, stored.counterRetentionDays());
            assertEquals(ADMIN, stored.updatedBy());
            assertEquals(REASON, stored.reason());
            assertEquals(30, repository.read().orElseThrow().counterRetentionDays());
            assertEquals(14, repository.writeRetentionDays(ADMIN, 14, REASON).counterRetentionDays());

            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select operation, coalesce(before_state::text, ''), coalesce(after_state::text, ''), action_id "
                            + "from audit_log where table_name = 'event_intake_counter_setting' order by audit_id")) {
                int seen = 0;
                while (rows.next()) {
                    seen++;
                    String state = rows.getString(2) + rows.getString(3);
                    assertEquals("event_intake_counter_retention_set", rows.getString(4));
                    assertFalse(state.contains("private operator remark"), "the reason never reaches the audit log in clear: " + state);
                    assertFalse(state.contains(ADMIN), "the actor is redacted in the row state");
                    if (seen == 1) {
                        assertEquals("INSERT", rows.getString(1));
                        assertTrue(state.contains("30"), "the number of days is audited in full: " + state);
                    }
                }
                assertEquals(2, seen, "one audit row per write");
            }
        }
    }

    @Test
    void theRetentionPassRemovesExactlyTheHoursOlderThanTheStoredWindow() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_setting_window")) {
            var counters = new JooqEventIntakeCounterRepository(transactions(fixture));
            var settings = new EventIntakeCounterSettingsService(
                    new JooqEventIntakeCounterSettingRepository(transactions(fixture)), Clock.fixed(NOW, ZoneOffset.UTC));
            Instant fiveDays = HOUR.minus(Duration.ofDays(5));
            Instant twentyDays = HOUR.minus(Duration.ofDays(20));
            Instant sixtyDays = HOUR.minus(Duration.ofDays(60));
            counters.addHourCounts(fiveDays, List.of(new Delta("cp-src-1", "ACCEPTED", 5)));
            counters.addHourCounts(twentyDays, List.of(new Delta("cp-src-1", "ACCEPTED", 20)));
            counters.addHourCounts(sixtyDays, List.of(new Delta("cp-src-1", "ACCEPTED", 60)));
            Instant from = HOUR.minus(Duration.ofDays(100));
            Instant to = HOUR.plus(Duration.ofHours(1));
            var retention = new EventIntakeCounterRetention(counters, settings::effectiveDays, Clock.fixed(NOW, ZoneOffset.UTC), true);

            assertEquals(90, settings.effectiveDays(), "no stored row: the default window");
            retention.tick();
            assertEquals(List.of(5L, 20L, 60L), List.of(count(counters.readRange(from, to), fiveDays), count(counters.readRange(from, to), twentyDays),
                    count(counters.readRange(from, to), sixtyDays)), "90 days removes none of them");

            assertTrue(settings.set(ADMIN, 30, REASON).changed());
            retention.tick();
            List<HourRow> after30 = counters.readRange(from, to);
            assertEquals(List.of(5L, 20L, -1L), List.of(count(after30, fiveDays), count(after30, twentyDays), count(after30, sixtyDays)),
                    "30 days removes the 60-day-old hour only");

            assertTrue(settings.set(ADMIN, 14, REASON).changed());
            retention.tick();
            List<HourRow> after14 = counters.readRange(from, to);
            assertEquals(List.of(5L, -1L, -1L), List.of(count(after14, fiveDays), count(after14, twentyDays), count(after14, sixtyDays)),
                    "14 days removes the 20-day-old hour too and keeps the 5-day-old one");
        }
    }

    @Test
    void theMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_setting_twice")) {
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V327__event_intake_counter_setting.sql"));
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                db.rollback();
            }
        }
    }
}
