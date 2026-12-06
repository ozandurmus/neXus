package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.Delta;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.HourRow;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeCounterRepository;
import com.securityexpert.nexus.ui2.service.eventintake.counters.EventIntakeCounterRetention;

/**
 * The receiver's hourly counters (V322) on PostgreSQL: the upsert adds and never replaces, the table CHECKs refuse a negative
 * count, an unknown outcome word, a non-hour bucket and an address as a source id, the retention removes only rows older than
 * 90 days, and the migration file is repeatable inside one rolled-back transaction. Time is relative to one fixed instant.
 */
class EventIntakeCounterPostgresTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:20:00Z");
    private static final Instant HOUR = NOW.truncatedTo(ChronoUnit.HOURS);

    private static JooqEventIntakeCounterRepository repository(Ui2PostgresFixture fixture) {
        return new JooqEventIntakeCounterRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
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

    private static long count(List<HourRow> rows, Instant hour, String source, String outcome) {
        return rows.stream()
                .filter(r -> r.hourBucket().equals(hour) && r.sourceId().equals(source) && r.outcome().equals(outcome))
                .mapToLong(HourRow::count).findFirst().orElse(-1);
    }

    @Test
    void theUpsertAddsToTheStoredCountAndNeverReplacesIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_upsert")) {
            var repository = repository(fixture);
            repository.addHourCounts(HOUR, List.of(new Delta("cp-src-1", "ACCEPTED", 5), new Delta("", "UNKNOWN_SOURCE", 2)));
            repository.addHourCounts(HOUR, List.of(new Delta("cp-src-1", "ACCEPTED", 4)));
            repository.addHourCounts(HOUR.plus(Duration.ofHours(1)), List.of(new Delta("cp-src-1", "ACCEPTED", 1)));

            List<HourRow> rows = repository.readRange(HOUR, HOUR.plus(Duration.ofHours(2)));
            assertEquals(9, count(rows, HOUR, "cp-src-1", "ACCEPTED"));
            assertEquals(2, count(rows, HOUR, "", "UNKNOWN_SOURCE"));
            assertEquals(2, count(rows, HOUR, "", "FLUSH_TICK"), "one heartbeat per pass");
            assertEquals(1, count(rows, HOUR.plus(Duration.ofHours(1)), "cp-src-1", "ACCEPTED"));
            assertEquals(1, count(rows, HOUR.plus(Duration.ofHours(1)), "", "FLUSH_TICK"));
            assertEquals(List.of(), repository.readRange(HOUR.plus(Duration.ofHours(2)), HOUR.plus(Duration.ofHours(3))));
            assertEquals(List.of(), repository.readRange(HOUR.minus(Duration.ofHours(1)), HOUR), "the end of the range is exclusive");
        }
    }

    @Test
    void aFailedPassStoresNothingNotEvenTheTick() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_atomic")) {
            var repository = repository(fixture);
            assertThrows(RuntimeException.class, () -> repository.addHourCounts(HOUR,
                    List.of(new Delta("cp-src-1", "ACCEPTED", 5), new Delta("cp-src-1", "NO_SUCH_WORD", 1))));
            assertEquals(List.of(), repository.readRange(HOUR, HOUR.plus(Duration.ofHours(1))));
        }
    }

    @Test
    void theChecksRefuseANegativeCountAnUnknownWordANonHourBucketAndAnAddressAsSource() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                String insert = "insert into event_intake_counter_hour(hour_bucket, source_id, outcome, event_count) values ";
                String hour = "'2026-12-05 10:00:00+00'";
                assertTrue(accepted(st, insert + "(" + hour + ", 'cp-src-1', 'ACCEPTED', 0)"));
                assertFalse(accepted(st, insert + "(" + hour + ", 'cp-src-1', 'DUPLICATE', -1)"), "negative count");
                assertFalse(accepted(st, insert + "(" + hour + ", 'cp-src-1', 'SOMETHING_ELSE', 1)"), "unknown outcome word");
                assertFalse(accepted(st, insert + "('2026-12-05 10:20:00+00', 'cp-src-1', 'ACCEPTED', 1)"), "not a UTC hour");
                assertFalse(accepted(st, insert + "('2026-12-05 10:00:01+00', 'cp-src-1', 'ACCEPTED', 1)"), "not a UTC hour");
                assertFalse(accepted(st, insert + "(" + hour + ", '192.0.2.10', 'ACCEPTED', 1)"), "an address is never a source id");
                assertFalse(accepted(st, insert + "(" + hour + ", 'has space', 'ACCEPTED', 1)"), "not an opaque id");
                assertFalse(accepted(st, insert + "(" + hour + ", 'cp-src-1', 'ACCEPTED', 3)"), "the key is (hour, source, outcome)");
                assertFalse(accepted(st, insert + "(" + hour + ", 'cp-src-1', 'FLUSH_TICK', 1)"), "a tick has no source");
                assertTrue(accepted(st, insert + "(" + hour + ", '', 'FLUSH_TICK', 1)"));
                assertTrue(accepted(st, insert + "(" + hour + ", '', 'UNKNOWN_SOURCE', 1)"));
                // a half-hour session offset must not make a UTC hour look like a non-hour
                st.execute("SET LOCAL TIME ZONE 'Asia/Kolkata'");
                assertTrue(accepted(st, insert + "('2026-12-05 11:00:00+00', '', 'FLUSH_TICK', 1)"));
                db.rollback();
            }
        }
    }

    @Test
    void theRetentionRemovesOnlyRowsOlderThanNinetyDays() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_retention")) {
            var repository = repository(fixture);
            Instant cutoff = NOW.minus(Duration.ofDays(90));
            Instant atCutoffHour = cutoff.truncatedTo(ChronoUnit.HOURS);
            Instant older = atCutoffHour.minus(Duration.ofHours(1));
            Instant newer = atCutoffHour.plus(Duration.ofHours(2));
            repository.addHourCounts(older, List.of(new Delta("cp-src-1", "ACCEPTED", 1)));
            repository.addHourCounts(atCutoffHour, List.of(new Delta("cp-src-1", "ACCEPTED", 2)));
            repository.addHourCounts(newer, List.of(new Delta("cp-src-1", "ACCEPTED", 3)));
            repository.addHourCounts(HOUR, List.of(new Delta("", "OVERSIZE", 4)));

            new EventIntakeCounterRetention(repository, () -> 90, Clock.fixed(NOW, ZoneOffset.UTC), true).tick();

            List<HourRow> left = repository.readRange(older.minus(Duration.ofDays(1)), HOUR.plus(Duration.ofHours(1)));
            assertEquals(-1, count(left, older, "cp-src-1", "ACCEPTED"));
            assertEquals(-1, count(left, older, "", "FLUSH_TICK"));
            // the hour of the cutoff instant is younger than 90 days by less than an hour: it stays
            assertEquals(2, count(left, atCutoffHour, "cp-src-1", "ACCEPTED"));
            assertEquals(3, count(left, newer, "cp-src-1", "ACCEPTED"));
            assertEquals(4, count(left, HOUR, "", "OVERSIZE"));

            new EventIntakeCounterRetention(repository, () -> 90, Clock.fixed(NOW, ZoneOffset.UTC), false).tick();
            assertEquals(left, repository.readRange(older.minus(Duration.ofDays(1)), HOUR.plus(Duration.ofHours(1))), "switched off: nothing removed");
        }
    }

    @Test
    void theMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_counter_twice")) {
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V322__event_intake_counter_hour.sql"));
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                db.rollback();
            }
        }
    }
}
