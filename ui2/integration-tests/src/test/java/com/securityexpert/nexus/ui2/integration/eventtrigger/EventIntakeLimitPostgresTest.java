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
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeLimitRepository;

/**
 * The receiver's stored rate caps (V324) on PostgreSQL: the table CHECKs (1 up to each ceiling, one singleton row), the audit
 * row with the numbers in full and the reason and the actor redacted, the grants, and a migration that runs twice.
 */
class EventIntakeLimitPostgresTest {
    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String REASON = "private operator remark about tightening";
    private static final String INSERT = "insert into event_intake_limit_setting(setting_id, per_source_rate_per_sec, per_source_burst, "
            + "global_rate_per_sec, global_burst, reason, updated_by) values ";

    private static JooqEventIntakeLimitRepository repository(Ui2PostgresFixture fixture) {
        return new JooqEventIntakeLimitRepository(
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

    @Test
    void theChecksRefuseZeroAboveCeilingAndASecondRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_limit_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.limits'");
                String r = "'fixture: limits probe', 'f')";
                assertFalse(accepted(st, INSERT + "('LIMITS', 0, 500, 2000, 2000, " + r), "per-source rate 0");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 0, 2000, 2000, " + r), "per-source burst 0");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 500, 0, 2000, " + r), "global rate 0");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 500, 2000, 0, " + r), "global burst 0");
                assertFalse(accepted(st, INSERT + "('LIMITS', 51, 500, 2000, 2000, " + r), "per-source rate above 50");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 501, 2000, 2000, " + r), "per-source burst above 500");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 500, 2001, 2000, " + r), "global rate above 2000");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 500, 2000, 2001, " + r), "global burst above 2000");
                assertFalse(accepted(st, INSERT + "('OTHER', 50, 500, 2000, 2000, " + r), "a second row id");
                assertFalse(accepted(st, INSERT + "('LIMITS', 50, 500, 2000, 2000, 'short', 'f')"), "short reason");
                assertTrue(accepted(st, INSERT + "('LIMITS', 50, 500, 2000, 2000, " + r), "the ceilings themselves are allowed");
                assertFalse(accepted(st, INSERT + "('LIMITS', 5, 10, 20, 20, " + r), "the singleton row exists already");
                db.rollback();
            }
        }
    }

    @Test
    void theRepositoryStoresAndReadsBackAndNoRowMeansNothingStored() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_limit_repository")) {
            var repository = repository(fixture);
            assertEquals(Optional.empty(), repository.readLimits(), "no row = the shipped values");
            var stored = repository.writeLimits(ADMIN, 5, 10, 100, 200, REASON);
            assertEquals(5, stored.perSourceRatePerSec());
            assertEquals(10, stored.perSourceBurst());
            assertEquals(100, stored.globalRatePerSec());
            assertEquals(200, stored.globalBurst());
            assertEquals(ADMIN, stored.updatedBy());
            var again = repository.writeLimits(ADMIN, 4, 10, 100, 200, REASON);
            assertEquals(4, again.perSourceRatePerSec());
            assertEquals(4, repository.readLimits().orElseThrow().perSourceRatePerSec());
        }
    }

    @Test
    void everyWriteIsAuditedWithTheNumbersInFullAndReasonAndActorRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_limit_audit")) {
            repository(fixture).writeLimits(ADMIN, 7, 77, 700, 777, REASON);
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select after_state::text, action_id from audit_log "
                            + "where table_name = 'event_intake_limit_setting' and operation = 'INSERT'")) {
                assertTrue(rows.next(), "an audit row exists after the write");
                String after = rows.getString(1);
                assertEquals("event_intake_limits_set", rows.getString(2));
                assertTrue(after.contains("777") && after.contains("700") && after.contains("77"), "the numbers are audited in full: " + after);
                assertFalse(after.contains("private operator remark"), "the reason never reaches the audit log in clear");
                assertFalse(after.contains(ADMIN), "the actor is redacted in the audit log");
            }
        }
    }

    @Test
    void theApplicationRoleCannotDeleteAndCannotWriteOutsideTheAudit() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_limit_grants")) {
            repository(fixture).writeLimits(ADMIN, 5, 10, 100, 200, REASON);
            try (Connection db = fixture.appDataSource().getConnection(); Statement st = db.createStatement()) {
                assertThrows(SQLException.class, () -> st.execute("delete from event_intake_limit_setting"), "no DELETE privilege");
                assertThrows(SQLException.class, () -> st.execute("update event_intake_limit_setting set global_burst = 100"),
                        "an update without the audit context is refused by the audit trigger");
            }
        }
    }

    @Test
    void theMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__event_intake_receiver_rate_limits.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_limit_twice")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rows = st.executeQuery("select count(*) from audit_redaction_policy "
                        + "where table_name = 'event_intake_limit_setting'")) {
                    rows.next();
                    assertEquals(2, rows.getLong(1), "the redaction policy rows are not duplicated by a second run");
                }
                db.rollback();
            }
        }
    }
}
