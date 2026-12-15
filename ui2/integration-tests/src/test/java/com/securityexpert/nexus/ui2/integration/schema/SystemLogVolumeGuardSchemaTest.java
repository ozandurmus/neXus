package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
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
 * V392: the free-space guard of the system-log collection (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 5.1) is the column
 * {@code min_free_percent} of the single system_log_settings row. The migration applies on a row written before it (the row
 * keeps its values and takes 15, the constant it replaces), it is repeatable (the dry run runs the file twice in one rolled-back
 * transaction), the CHECK holds the 5..50 range the service validates, and a write through the audited repository leaves an
 * audit row that names the column. Synthetic values only.
 */
class SystemLogVolumeGuardSchemaTest {
    @Test
    void theMigrationAppliesOnAnExistingRowWhichKeepsItsValuesAndTakesFifteenAsTheDefault() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_volume_guard_upgrade")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("391").load().migrate();
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'system_log_settings_write', true)");
                st.execute("update system_log_settings set raw_retention_days = 45 where settings_id = 'default'");
                db.commit();
                db.setAutoCommit(true);
                assertEquals("0", scalar(db, "select count(*) from information_schema.columns where table_name = 'system_log_settings' "
                        + "and column_name = 'min_free_percent'"));
            }
            fixture.runFlyway();
            try (var db = fixture.migrateConnection()) {
                assertEquals("45|15", scalar(db, "select raw_retention_days || '|' || min_free_percent from system_log_settings "
                        + "where settings_id = 'default'"));
                assertEquals("NO", scalar(db, "select is_nullable from information_schema.columns where table_name = 'system_log_settings' "
                        + "and column_name = 'min_free_percent'"));
                assertTrue(scalar(db, "select col_description('system_log_settings'::regclass, (select ordinal_position from "
                        + "information_schema.columns where table_name = 'system_log_settings' and column_name = 'min_free_percent'))")
                        .contains("section 5.1"));
            }
            var repository = new JooqSystemLogCollectionRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(15, repository.settings().minFreePercent(), "the collectors read the default row as 15");
            assertEquals(Settings.DEFAULT_MIN_FREE_PERCENT, repository.settings().minFreePercent());
            assertEquals(15, Settings.DEFAULTS.minFreePercent());
        }
    }

    @Test
    void theMigrationFileIsRepeatableTwoRunsInOneRolledBackTransactionChangeNothing() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_volume_guard_repeat")) {
            fixture.runFlyway();
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V392__system_log_volume_guard_setting.sql"));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                    assertEquals("15", scalar(db, "select min_free_percent from system_log_settings where settings_id = 'default'"));
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
                assertEquals("1", scalar(db, "select count(*) from information_schema.columns where table_name = 'system_log_settings' "
                        + "and column_name = 'min_free_percent'"));
            }
        }
    }

    @Test
    void theCheckRefusesFourAndFiftyOneAndAcceptsTheBounds() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_volume_guard_checks")) {
            fixture.runFlyway();
            try (var db = fixture.migrateConnection()) {
                for (String refused : new String[] {"4", "51", "0", "-1", "100"}) {
                    SQLException failure = assertThrows(SQLException.class, () -> updateRolledBack(db, "min_free_percent = " + refused), refused);
                    assertEquals("23514", failure.getSQLState(), refused + " is a CHECK violation");
                }
                for (String accepted : new String[] {"5", "15", "50"}) updateRolledBack(db, "min_free_percent = " + accepted);
                assertEquals("15", scalar(db, "select min_free_percent from system_log_settings"), "nothing of the above was kept");
            }
        }
    }

    @Test
    void anAuditedWriteStoresTheGuardAndLeavesAnAuditRowThatNamesTheColumn() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("system_log_volume_guard_audit")) {
            fixture.runFlyway();
            var repository = new JooqSystemLogSettingsRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Settings d = Settings.DEFAULTS;
            var stored = repository.write("actor-synthetic", with(d, 20));
            assertEquals(20, stored.settings().minFreePercent());
            assertEquals(stored.settings(), repository.read().settings());
            var collectors = new JooqSystemLogCollectionRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(20, collectors.settings().minFreePercent(), "the collectors read what the screen wrote");
            try (var db = fixture.migrateConnection()) {
                assertEquals("1", scalar(db, "select count(*) from audit_log where table_name = 'system_log_settings' and operation = 'UPDATE' "
                        + "and action_id = '" + SystemLogSettingsRepository.WRITE_ACTION + "' and actor_fingerprint = 'actor-synthetic' "
                        + "and (before_state->>'min_free_percent')::int = 15 and (after_state->>'min_free_percent')::int = 20"));
            }
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", with(d, 51)));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", with(d, 4)));
            assertEquals(20, repository.read().settings().minFreePercent(), "a refused value never reaches the row");
        }
    }

    private static Settings with(Settings d, int minFreePercent) {
        return new Settings(d.rawRetentionDays(), d.includeManagementServers(), d.deviceCapBytes(), d.hcpRetentionDays(),
                d.spikeDataRetentionDays(), d.spikeDataCapBytes(), d.ledgerRetentionDays(), d.spikeDataEnabled(),
                d.healthCpuP95ThresholdPercent(), d.healthCpuDaysCritical(), d.healthRestartsPerHourAttention(), minFreePercent);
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
