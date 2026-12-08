package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyScheduleSettingsService;

/**
 * The policy schedule settings row (V360) on PostgreSQL: seeded at 14 days with its audit row, the range 1 to 90 and the
 * single row enforced by the table, every write audited with actor and action id, the migration repeatable on a database that
 * already holds a changed value, and the service reading the stored value. Synthetic values only.
 */
class PolicyScheduleSettingsRepositoryTest {
    private static int auditRows(Connection db, String actionId) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                + "and action_id = '" + actionId + "'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void theRowIsSeededAtFourteenDaysAndTheSeedIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_seed")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var stored = repository.read();
            assertEquals(14, stored.expiringHorizonDays());
            assertEquals("policy-schedule-settings-migration", stored.updatedBy());
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, auditRows(db, "policy_schedule_settings_by_migration"));
            }
        }
    }

    @Test
    void aWriteIsStoredAndAuditedWithTheActorAndTheTableRefusesAnythingOutOfRange() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_write")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (int days : new int[] {1, 30, 90}) {
                assertEquals(days, repository.write("actor-synthetic", days).expiringHorizonDays());
                assertEquals(days, repository.read().expiringHorizonDays());
            }
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", 0));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", 91));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_schedule_settings_write'")) {
                    rs.next();
                    assertEquals(3, rs.getInt(1), "one audit row per write");
                }
                for (String bad : new String[] {
                        "update policy_schedule_settings set expiring_horizon_days = 0",
                        "update policy_schedule_settings set expiring_horizon_days = 91",
                        "insert into policy_schedule_settings(settings_id, expiring_horizon_days) values ('other', 14)"}) {
                    assertThrows(SQLException.class, () -> st.execute(bad), bad);
                }
            }
            assertEquals(90, repository.read().expiringHorizonDays(), "a refused change leaves the stored value");
        }
    }

    @Test
    void theMigrationRunsAgainOnADatabaseThatHoldsAChangedValueAndKeepsIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_rerun")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.write("actor-synthetic", 45);
            String script = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V360__policy_schedule_settings.sql"));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(script);
                st.execute(script);   // the dry run runs the file twice inside one rolled-back transaction
                db.rollback();
                st.execute(script);
                db.commit();
            }
            assertEquals(45, repository.read().expiringHorizonDays(), "ON CONFLICT DO NOTHING keeps the operator's value");
            assertEquals("actor-synthetic", repository.read().updatedBy());
        }
    }

    @Test
    void theServiceReadsAndWritesTheStoredValueAndTheSameValueIsNotAuditedTwice() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_service")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var clock = Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);
            var service = new PolicyScheduleSettingsService(repository, clock);
            assertEquals(Duration.ofDays(14), service.expiringHorizon());
            assertTrue(service.update("actor-synthetic", Map.of("expiring_horizon_days", 21)).isOk());
            assertEquals(Duration.ofDays(21), service.expiringHorizon());
            assertTrue(service.update("actor-synthetic", Map.of("expiring_horizon_days", 21)).isOk());
            assertEquals(400, service.update("actor-synthetic", Map.of("expiring_horizon_days", 91)).refusal().status());
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, auditRows(db, "policy_schedule_settings_write"), "the repeated value wrote nothing");
            }
        }
    }
}
