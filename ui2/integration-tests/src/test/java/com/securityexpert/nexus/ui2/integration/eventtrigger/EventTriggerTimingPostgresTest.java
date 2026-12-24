package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;
import java.util.stream.Stream;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerTimingRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;

/**
 * The event trigger timing setting (V367) on PostgreSQL: the safe-envelope CHECKs (the shipped value is the loosest allowed one,
 * the two pair rules, one singleton row), the defaults of a row that names only the required columns, the audit row with the numbers
 * in full and the reason and the actor redacted, the grants, and a migration that runs twice.
 */
class EventTriggerTimingPostgresTest {
    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String REASON = "private operator remark about tightening";
    private static final String COLUMNS = "(setting_id, blackout_start_minute, blackout_end_minute, guard_start_minute, "
            + "quiet_debounce_seconds, max_debounce_wait_seconds, unit_cooldown_seconds, unit_hourly_cap, fleet_hourly_cap, reason, updated_by)";
    private static final String INSERT = "insert into event_trigger_timing_setting " + COLUMNS + " values ";
    private static final String TAIL = "'fixture: timing probe', 'f')";

    private static JooqEventTriggerTimingRepository repository(Ui2PostgresFixture fixture) {
        return new JooqEventTriggerTimingRepository(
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

    /** One row of the eight values in the column order of {@link #COLUMNS}, then the probe tail. */
    private static String row(String id, int... v) {
        return "('" + id + "', " + v[0] + ", " + v[1] + ", " + v[2] + ", " + v[3] + ", " + v[4] + ", " + v[5] + ", " + v[6] + ", "
                + v[7] + ", " + TAIL;
    }

    /** The V367 column defaults: the shipped values, except the blackout end, which predates the 04:00 window. */
    private static final int[] SHIPPED = {105, 180, 45, 90, 600, 600, 6, 30};

    private static int[] with(int index, int value) {
        int[] copy = SHIPPED.clone();
        copy[index] = value;
        return copy;
    }

    @Test
    void theChecksHoldTheSafeEnvelopeOnBothEndsOfEveryColumnAndTheTwoPairsAndTheSingleton() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_timing_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.timing'");
                // {column index, below the envelope, above the envelope}
                int[][] outside = {{0, -1, 106}, {1, 179, 361}, {2, 29, 46}, {3, 89, 601}, {4, 599, 3601}, {5, 599, 7201}, {6, 0, 7}, {7, 0, 31}};
                for (int[] column : outside) {
                    assertFalse(accepted(st, INSERT + row("TIMING", with(column[0], column[1]))), "column " + column[0] + " below");
                    assertFalse(accepted(st, INSERT + row("TIMING", with(column[0], column[2]))), "column " + column[0] + " above");
                }
                assertFalse(accepted(st, INSERT + row("OTHER", SHIPPED)), "a second row id");
                assertFalse(accepted(st, INSERT + "('TIMING', 105, 180, 45, 90, 600, 600, 6, 30, 'short', 'f')"), "short reason");
                // The pair rules: the fleet cap under the unit cap (and the maximum wait under the quiet time, which no value inside the
                // envelope can reach, is still a table rule).
                assertFalse(accepted(st, INSERT + row("TIMING", 105, 180, 45, 90, 600, 600, 6, 5)), "fleet cap below unit cap");
                assertTrue(accepted(st, INSERT + row("TIMING", 0, 360, 30, 600, 3600, 7200, 1, 1)), "the stricter ends together are allowed");
                assertFalse(accepted(st, INSERT + row("TIMING", SHIPPED)), "the singleton row exists already");
                db.rollback();
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.timing'");
                assertTrue(accepted(st, INSERT + row("TIMING", SHIPPED)), "the shipped values themselves are allowed");
                db.rollback();
            }
        }
    }

    @Test
    void aRowThatNamesOnlyTheRequiredColumnsGetsTheShippedDefaults() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_timing_defaults")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.timing'");
                st.execute("insert into event_trigger_timing_setting (setting_id, reason, updated_by) values ('TIMING', 'fixture: defaults probe', 'f')");
                try (ResultSet rows = st.executeQuery("select blackout_start_minute, blackout_end_minute, guard_start_minute, quiet_debounce_seconds, "
                        + "max_debounce_wait_seconds, unit_cooldown_seconds, unit_hourly_cap, fleet_hourly_cap from event_trigger_timing_setting")) {
                    assertTrue(rows.next());
                    for (int i = 0; i < SHIPPED.length; i++) {
                        assertEquals(SHIPPED[i], rows.getInt(i + 1), "column " + (i + 1) + " defaults to the shipped value");
                    }
                }
                db.rollback();
            }
        }
        EventTriggerTiming d = EventTriggerTiming.DEFAULTS;
        assertEquals(SHIPPED[0], d.blackoutStartMinute());
        // The column default (03:00) is read up to the end of the backup window (04:00).
        assertEquals(EventTriggerTiming.SHIPPED_BLACKOUT_END_MINUTE, d.blackoutEndMinute());
        assertEquals(d, new EventTriggerTiming(SHIPPED[0], SHIPPED[1], SHIPPED[2], SHIPPED[3], SHIPPED[4], SHIPPED[5],
                SHIPPED[6], SHIPPED[7]));
        assertEquals(SHIPPED[2], d.guardStartMinute());
        assertEquals(SHIPPED[3], d.quietDebounceSeconds());
        assertEquals(SHIPPED[4], d.maxDebounceWaitSeconds());
        assertEquals(SHIPPED[5], d.unitCooldownSeconds());
        assertEquals(SHIPPED[6], d.unitHourlyCap());
        assertEquals(SHIPPED[7], d.fleetHourlyCap());
    }

    @Test
    void theRepositoryStoresAndReadsBackAndNoRowMeansNothingStored() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_timing_repository")) {
            var repository = repository(fixture);
            assertEquals(Optional.empty(), repository.readTiming(), "no row = the shipped values");
            var timing = new EventTriggerTiming(60, 240, 30, 120, 900, 1200, 3, 10);
            var stored = repository.writeTiming(ADMIN, timing, REASON);
            assertEquals(timing, stored.timing());
            assertEquals(ADMIN, stored.updatedBy());
            var again = repository.writeTiming(ADMIN, new EventTriggerTiming(60, 240, 30, 120, 900, 1200, 2, 10), REASON);
            assertEquals(2, again.timing().unitHourlyCap());
            assertEquals(2, repository.readTiming().orElseThrow().timing().unitHourlyCap());
        }
    }

    @Test
    void everyWriteIsAuditedWithTheNumbersInFullAndReasonAndActorRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_timing_audit")) {
            repository(fixture).writeTiming(ADMIN, new EventTriggerTiming(61, 241, 31, 121, 901, 1201, 3, 11), REASON);
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select after_state::text, action_id from audit_log "
                            + "where table_name = 'event_trigger_timing_setting' and operation = 'INSERT'")) {
                assertTrue(rows.next(), "an audit row exists after the write");
                String after = rows.getString(1);
                assertEquals("event_trigger_timing_set", rows.getString(2));
                for (String number : new String[] {"61", "241", "31", "121", "901", "1201", "11"}) {
                    assertTrue(after.contains(number), "the number " + number + " is audited in full: " + after);
                }
                assertFalse(after.contains("private operator remark"), "the reason never reaches the audit log in clear");
                assertFalse(after.contains(ADMIN), "the actor is redacted in the audit log");
            }
        }
    }

    @Test
    void theApplicationRoleCannotDeleteAndCannotWriteOutsideTheAudit() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_timing_grants")) {
            repository(fixture).writeTiming(ADMIN, new EventTriggerTiming(60, 240, 30, 120, 900, 1200, 3, 10), REASON);
            try (Connection db = fixture.appDataSource().getConnection(); Statement st = db.createStatement()) {
                assertThrows(SQLException.class, () -> st.execute("delete from event_trigger_timing_setting"), "no DELETE privilege");
                assertThrows(SQLException.class, () -> st.execute("update event_trigger_timing_setting set unit_hourly_cap = 1"),
                        "an update without the audit context is refused by the audit trigger");
            }
        }
    }

    @Test
    void theMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__event_trigger_timing_setting.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_timing_twice")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rows = st.executeQuery("select count(*) from audit_redaction_policy "
                        + "where table_name = 'event_trigger_timing_setting'")) {
                    rows.next();
                    assertEquals(2, rows.getLong(1), "the redaction policy rows are not duplicated by a second run");
                }
                db.rollback();
            }
        }
    }
}
