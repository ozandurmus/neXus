package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSilenceSettingRepository;

/**
 * The silent-source notice setting (V380) and the two liveness windows (V386) on PostgreSQL: the singleton table refuses 0 and 91
 * days and a second row, the column defaults are 14 days, 15 and 5 minutes, the windows refuse 1 / 121 and 0 / 61 minutes, a write
 * is audited with the numbers in full and the reason and the actor redacted, and both migration files are repeatable. V389 adds the
 * DEGRADED lookback: default 7 days, 1 and 14 accepted, 0 and 15 refused, its migration file is repeatable too.
 */
class EventTriggerSilenceSettingPostgresTest {

    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String REASON = "private operator remark about the notice";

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

    @Test
    void theTableIsASingletonOfOneToNinetyDaysDefaultingToFourteenAndARealReason() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_silence_setting_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.silence_setting'");
                String insert = "insert into event_trigger_silence_setting(singleton, silence_days, reason, updated_by) values ";
                assertFalse(accepted(st, insert + "(true, 0, 'fixture: below the floor', 'f')"), "0 days");
                assertFalse(accepted(st, insert + "(true, 91, 'fixture: above the ceiling', 'f')"), "91 days");
                assertFalse(accepted(st, insert + "(true, -1, 'fixture: negative days', 'f')"));
                assertFalse(accepted(st, insert + "(true, NULL, 'fixture: no days', 'f')"));
                assertFalse(accepted(st, insert + "(false, 30, 'fixture: not the singleton', 'f')"));
                assertFalse(accepted(st, insert + "(true, 30, 'short', 'f')"));
                assertFalse(accepted(st, insert + "(true, 30, '" + "x".repeat(501) + "', 'f')"));
                assertTrue(accepted(st, "insert into event_trigger_silence_setting(reason, updated_by) values ('fixture: the column default', 'f')"));
                try (ResultSet row = st.executeQuery("select silence_days from event_trigger_silence_setting")) {
                    assertTrue(row.next());
                    assertEquals(14, row.getInt(1), "the column default is the shipped 14");
                }
                assertFalse(accepted(st, insert + "(true, 30, 'fixture: a second singleton row', 'f')"));
                assertTrue(accepted(st, "update event_trigger_silence_setting set silence_days = 1"));
                assertTrue(accepted(st, "update event_trigger_silence_setting set silence_days = 90"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set silence_days = 91"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set silence_days = 0"));
                db.rollback();
            }
        }
    }

    @Test
    void aWriteIsStoredReadBackAndAuditedWithTheReasonAndActorRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_silence_setting_audit")) {
            var repository = new JooqEventTriggerSilenceSettingRepository(transactions(fixture));
            assertEquals(Optional.empty(), repository.read(), "no row = the default");
            var stored = repository.write(ADMIN, 37, 30, 2, 9, REASON);
            assertEquals(37, stored.silenceDays());
            assertEquals(30, stored.heartbeatWindowMinutes());
            assertEquals(2, stored.reconnectGraceMinutes());
            assertEquals(9, stored.degradedLookbackDays());
            assertEquals(ADMIN, stored.updatedBy());
            assertEquals(REASON, stored.reason());
            assertEquals(37, repository.read().orElseThrow().silenceDays());
            assertEquals(30, repository.read().orElseThrow().heartbeatWindowMinutes());
            assertEquals(5, repository.write(ADMIN, 5, 30, 2, 9, REASON).silenceDays());

            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select operation, coalesce(before_state::text, ''), coalesce(after_state::text, ''), action_id "
                            + "from audit_log where table_name = 'event_trigger_silence_setting' order by audit_id")) {
                int seen = 0;
                while (rows.next()) {
                    seen++;
                    String state = rows.getString(2) + rows.getString(3);
                    assertEquals("event_trigger_silence_days_set", rows.getString(4));
                    assertFalse(state.contains("private operator remark"), "the reason never reaches the audit log in clear: " + state);
                    assertFalse(state.contains(ADMIN), "the actor is redacted in the row state");
                    if (seen == 1) {
                        assertEquals("INSERT", rows.getString(1));
                        assertTrue(state.contains("37"), "the number of days is audited in full: " + state);
                        assertTrue(state.contains("heartbeat_window_minutes") && state.contains("30"),
                                "the heartbeat window is audited in full: " + state);
                        assertTrue(state.contains("reconnect_grace_minutes"), "the reconnect grace is audited: " + state);
                        assertTrue(state.contains("degraded_lookback_days"), "the DEGRADED lookback is audited in full: " + state);
                    }
                }
                assertEquals(2, seen, "one audit row per write");
            }
        }
    }

    @Test
    void theLivenessWindowsDefaultToFifteenAndFiveMinutesAndRefuseValuesOutsideTheEngineeringRange() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_liveness_window_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.liveness_window_setting'");
                assertTrue(accepted(st, "insert into event_trigger_silence_setting(reason, updated_by) values ('fixture: the column defaults', 'f')"));
                try (ResultSet row = st.executeQuery("select heartbeat_window_minutes, reconnect_grace_minutes from event_trigger_silence_setting")) {
                    assertTrue(row.next());
                    assertEquals(15, row.getInt(1), "the heartbeat window default is the shipped 15");
                    assertEquals(5, row.getInt(2), "the reconnect grace default is the shipped 5");
                }
                assertFalse(accepted(st, "update event_trigger_silence_setting set heartbeat_window_minutes = 1"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set heartbeat_window_minutes = 121"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set heartbeat_window_minutes = NULL"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set reconnect_grace_minutes = 0"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set reconnect_grace_minutes = 61"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set reconnect_grace_minutes = NULL"));
                assertTrue(accepted(st, "update event_trigger_silence_setting set heartbeat_window_minutes = 2, reconnect_grace_minutes = 1"));
                assertTrue(accepted(st, "update event_trigger_silence_setting set heartbeat_window_minutes = 120, reconnect_grace_minutes = 60"));
                db.rollback();
            }
        }
    }

    @Test
    void theDegradedLookbackDefaultsToSevenDaysAndRefusesValuesOutsideOneToFourteen() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_degraded_lookback_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.degraded_lookback_setting'");
                assertTrue(accepted(st, "insert into event_trigger_silence_setting(reason, updated_by) values ('fixture: the column defaults', 'f')"));
                try (ResultSet row = st.executeQuery("select degraded_lookback_days from event_trigger_silence_setting")) {
                    assertTrue(row.next());
                    assertEquals(7, row.getInt(1), "the DEGRADED lookback default is the shipped 7");
                }
                assertFalse(accepted(st, "update event_trigger_silence_setting set degraded_lookback_days = 0"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set degraded_lookback_days = 15"));
                assertFalse(accepted(st, "update event_trigger_silence_setting set degraded_lookback_days = NULL"));
                assertTrue(accepted(st, "update event_trigger_silence_setting set degraded_lookback_days = 1"));
                assertTrue(accepted(st, "update event_trigger_silence_setting set degraded_lookback_days = 14"));
                db.rollback();
            }
        }
    }

    @Test
    void theLookbackCeilingIsTheSmallestCounterRetentionTheRetentionSettingAccepts() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_degraded_lookback_ceiling")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.degraded_lookback_ceiling'");
                // the retention setting refuses anything under 14 days, so a 14 day lookback never reaches past the kept counters
                assertFalse(accepted(st, "insert into event_intake_counter_setting(counter_retention_days, reason, updated_by) values (13, 'fixture: below the floor', 'f')"));
                assertTrue(accepted(st, "insert into event_intake_counter_setting(counter_retention_days, reason, updated_by) values (14, 'fixture: the smallest retention', 'f')"));
                db.rollback();
            }
        }
    }

    @Test
    void aSilenceDaysOnlyWriteOfTheRowKeepsTheStoredWindows() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_liveness_window_keep")) {
            var repository = new JooqEventTriggerSilenceSettingRepository(transactions(fixture));
            var first = repository.write(ADMIN, 14, 15, 5, 7, REASON);
            assertEquals(15, first.heartbeatWindowMinutes());
            var second = repository.write(ADMIN, 20, 45, 10, 12, REASON);
            assertEquals(20, second.silenceDays());
            assertEquals(45, second.heartbeatWindowMinutes());
            assertEquals(12, second.degradedLookbackDays());
            assertEquals(10, second.reconnectGraceMinutes());
            assertEquals(second, repository.read().orElseThrow());
        }
    }

    @Test
    void theLivenessWindowMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_liveness_window_twice")) {
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V386__event_trigger_liveness_window_settings.sql"));
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                db.rollback();
            }
        }
    }

    @Test
    void theDegradedLookbackMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_degraded_lookback_twice")) {
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V389__event_trigger_degraded_lookback_setting.sql"));
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                db.rollback();
            }
        }
    }

    @Test
    void theMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_silence_setting_twice")) {
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V380__event_trigger_silence_setting.sql"));
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                db.rollback();
            }
        }
    }
}
