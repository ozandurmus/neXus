package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqSystemLogCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqSystemLogSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogCollectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogSettingsRepository;

/**
 * V341: the three Device health thresholds of the single system_log_settings row. The migration applies on a row written
 * before it (the row keeps its values and takes the defaults, which equal the constants of the health service they
 * replace), the CHECKs hold the bounds the service validates, and a write through the audited repository leaves an audit
 * row that carries the new columns. Synthetic values only.
 */
class SystemLogHealthThresholdsSchemaTest {
    @Test
    void theMigrationAppliesOnAnExistingRowWhichKeepsItsValuesAndTakesTheFormerConstantsAsDefaults() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_health_thresholds_upgrade")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("306").load().migrate();
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                // The row V160 seeded, changed before V341 exists.
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'system_log_settings_write', true)");
                st.execute("update system_log_settings set raw_retention_days = 45, include_management_servers = true where settings_id = 'default'");
                db.commit();
                db.setAutoCommit(true);
                assertEquals("0", scalar(db, "select count(*) from information_schema.columns where table_name = 'system_log_settings' "
                        + "and column_name like 'health\\_%'"));
            }
            fixture.runFlyway();
            try (var db = fixture.migrateConnection()) {
                assertEquals("45|true", scalar(db, "select raw_retention_days || '|' || include_management_servers from system_log_settings where settings_id = 'default'"));
                assertEquals("85|3|3", scalar(db, "select health_cpu_p95_threshold_percent || '|' || health_cpu_days_critical || '|' || "
                        + "health_restarts_per_hour_attention from system_log_settings where settings_id = 'default'"));
                assertEquals("3", scalar(db, "select count(*) from information_schema.columns where table_name = 'system_log_settings' "
                        + "and column_name like 'health\\_%' and is_nullable = 'NO'"));
            }
            // The defaults are exactly Settings.DEFAULTS' health values, read back through the collector's repository.
            var repository = new JooqSystemLogCollectionRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Settings read = repository.settings();
            assertEquals(45, read.rawRetentionDays());
            assertEquals(Settings.DEFAULT_HEALTH_CPU_P95_THRESHOLD_PERCENT, read.healthCpuP95ThresholdPercent());
            assertEquals(Settings.DEFAULT_HEALTH_CPU_DAYS_CRITICAL, read.healthCpuDaysCritical());
            assertEquals(Settings.DEFAULT_HEALTH_RESTARTS_PER_HOUR_ATTENTION, read.healthRestartsPerHourAttention());
            assertEquals(85, Settings.DEFAULTS.healthCpuP95ThresholdPercent());
            assertEquals(3, Settings.DEFAULTS.healthCpuDaysCritical());
            assertEquals(3, Settings.DEFAULTS.healthRestartsPerHourAttention());
        }
    }

    @Test
    void theChecksRefuseOutOfRangeValuesAndAcceptTheBounds() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_health_thresholds_checks")) {
            fixture.runFlyway();
            try (var db = fixture.migrateConnection()) {
                String[][] refused = {
                        {"health_cpu_p95_threshold_percent", "0"}, {"health_cpu_p95_threshold_percent", "101"},
                        {"health_cpu_days_critical", "0"}, {"health_cpu_days_critical", "8"},
                        {"health_restarts_per_hour_attention", "0"}, {"health_restarts_per_hour_attention", "61"}};
                for (String[] one : refused) {
                    SQLException failure = assertThrows(SQLException.class,
                            () -> updateRolledBack(db, one[0] + " = " + one[1]), one[0] + "=" + one[1]);
                    assertEquals("23514", failure.getSQLState(), one[0] + "=" + one[1] + " is a CHECK violation");
                }
                String[][] accepted = {
                        {"health_cpu_p95_threshold_percent", "1"}, {"health_cpu_p95_threshold_percent", "100"},
                        {"health_cpu_days_critical", "1"}, {"health_cpu_days_critical", "7"},
                        {"health_restarts_per_hour_attention", "1"}, {"health_restarts_per_hour_attention", "60"}};
                for (String[] one : accepted) updateRolledBack(db, one[0] + " = " + one[1]);
                assertEquals("85|3|3", scalar(db, "select health_cpu_p95_threshold_percent || '|' || health_cpu_days_critical || '|' || "
                        + "health_restarts_per_hour_attention from system_log_settings"), "nothing of the above was kept");
            }
        }
    }

    @Test
    void anAuditedWriteStoresTheThreeValuesAndLeavesAnAuditRowWithThem() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_health_thresholds_audit")) {
            fixture.runFlyway();
            var repository = new JooqSystemLogSettingsRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Settings d = Settings.DEFAULTS;
            var stored = repository.write("actor-synthetic", new Settings(d.rawRetentionDays(), d.includeManagementServers(),
                    d.deviceCapBytes(), d.hcpRetentionDays(), d.spikeDataRetentionDays(), d.spikeDataCapBytes(),
                    d.ledgerRetentionDays(), d.spikeDataEnabled(), 70, 2, 5));
            assertEquals(70, stored.settings().healthCpuP95ThresholdPercent());
            assertEquals(2, stored.settings().healthCpuDaysCritical());
            assertEquals(5, stored.settings().healthRestartsPerHourAttention());
            assertEquals("actor-synthetic", stored.updatedBy());
            assertEquals(stored.settings(), repository.read().settings());
            try (var db = fixture.migrateConnection()) {
                assertEquals("1", scalar(db, "select count(*) from audit_log where table_name = 'system_log_settings' and operation = 'UPDATE' "
                        + "and action_id = '" + SystemLogSettingsRepository.WRITE_ACTION + "' and actor_fingerprint = 'actor-synthetic' "
                        + "and (before_state->>'health_cpu_p95_threshold_percent')::int = 85 "
                        + "and (after_state->>'health_cpu_p95_threshold_percent')::int = 70 "
                        + "and (after_state->>'health_cpu_days_critical')::int = 2 "
                        + "and (after_state->>'health_restarts_per_hour_attention')::int = 5"));
            }
            // A value the CHECK refuses never reaches the row: the write fails and the stored row is unchanged.
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", new Settings(d.rawRetentionDays(),
                    d.includeManagementServers(), d.deviceCapBytes(), d.hcpRetentionDays(), d.spikeDataRetentionDays(),
                    d.spikeDataCapBytes(), d.ledgerRetentionDays(), d.spikeDataEnabled(), 101, 2, 5)));
            assertEquals(70, repository.read().settings().healthCpuP95ThresholdPercent());
            assertTrue(repository.read().updatedAt() != null);
        }
    }

    private static void updateRolledBack(Connection db, String assignment) throws SQLException {
        db.setAutoCommit(false);
        try (var st = db.createStatement()) {
            st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'system_log_settings_write', true)");
            st.execute("update system_log_settings set " + assignment + " where settings_id = 'default'");
        } finally {
            db.rollback();
            db.setAutoCommit(true);
        }
    }

    private static String scalar(Connection db, String sql) throws SQLException {
        try (var statement = db.createStatement(); var result = statement.executeQuery(sql)) {
            assertTrue(result.next());
            return result.getString(1);
        }
    }
}
