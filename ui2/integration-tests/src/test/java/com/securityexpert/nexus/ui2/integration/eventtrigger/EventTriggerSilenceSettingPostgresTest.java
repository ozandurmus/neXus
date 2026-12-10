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
 * The silent-source notice setting (V380) on PostgreSQL: the singleton table refuses 0 and 91 days and a second row, the column
 * default is 14, a write is audited with the days in full and the reason and the actor redacted, and the migration file is
 * repeatable.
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
            var stored = repository.writeSilenceDays(ADMIN, 37, REASON);
            assertEquals(37, stored.silenceDays());
            assertEquals(ADMIN, stored.updatedBy());
            assertEquals(REASON, stored.reason());
            assertEquals(37, repository.read().orElseThrow().silenceDays());
            assertEquals(5, repository.writeSilenceDays(ADMIN, 5, REASON).silenceDays());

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
                    }
                }
                assertEquals(2, seen, "one audit row per write");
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
