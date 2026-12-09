package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.JooqScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptExecutionSettings;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.SettingsOutcome;

/**
 * Real-PostgreSQL proof of V338 {@code script_execution_settings}: the singleton is seeded with 30 days, accepts only 1
 * to 365 and only the {@code default} row, a write goes through the audited boundary (the V338 audit trigger records the
 * actor and the {@code script_write} action), and the service reads the stored value back. Fixed clock; synthetic actor.
 */
class ScriptExecutionSettingsPostgresTest {

    private static final String ACTOR = "actor-admin-synthetic";
    private static final Instant NOW = Instant.parse("2026-12-05T09:00:00Z");

    private static final class NoCredentials implements CredentialReferenceRepository {
        @Override
        public boolean exists(String credentialReferenceId) {
            return false;
        }

        @Override
        public Optional<CredentialReferenceRecord> find(String credentialReferenceId) {
            return Optional.empty();
        }
    }

    private static JooqScriptRepository repo(Ui2PostgresFixture fixture) {
        return new JooqScriptRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    private static long count(Ui2PostgresFixture fixture, String sql) throws SQLException {
        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    @Test
    void theSingletonIsSeededWithThirtyDaysAndTheMigrationNamesItsOwnOrigin() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_seed")) {
            fixture.runFlyway();
            ScriptExecutionSettings stored = repo(fixture).readExecutionSettings().orElseThrow();
            assertEquals(30, stored.outputRetentionDays());
            assertEquals(ScriptExecutionSettings.DEFAULT_OUTPUT_RETENTION_DAYS, stored.outputRetentionDays());
            assertEquals("script-execution-settings-migration", stored.updatedBy());
            assertEquals(1L, count(fixture, "select count(*) from script_execution_settings"));
            assertEquals(1L, count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings' "
                    + "and operation = 'INSERT' and action_id = 'script_execution_settings_by_migration'"));
        }
    }

    @Test
    void aWriteIsAuditedWithTheActorAndTheScriptWriteAction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_audit")) {
            fixture.runFlyway();
            JooqScriptRepository repo = repo(fixture);
            ScriptExecutionSettings written = repo.writeOutputRetentionDays(7, ACTOR);
            assertEquals(7, written.outputRetentionDays());
            assertEquals(ACTOR, written.updatedBy());
            assertEquals(7, repo.readExecutionSettings().orElseThrow().outputRetentionDays());
            assertEquals(1L, count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings' "
                    + "and operation = 'UPDATE' and actor_fingerprint = '" + ACTOR + "' and action_id = 'script_write'"));
            assertEquals(1L, count(fixture, "select count(*) from script_execution_settings"), "still one row");
        }
    }

    @Test
    void theTableRefusesValuesOutsideOneTo365AndAnyRowButTheDefault() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_checks")) {
            fixture.runFlyway();
            JooqScriptRepository repo = repo(fixture);
            assertThrows(IllegalArgumentException.class, () -> repo.writeOutputRetentionDays(0, ACTOR));
            assertThrows(IllegalArgumentException.class, () -> repo.writeOutputRetentionDays(366, ACTOR));
            try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
                st.execute("select set_config('app.actor_fingerprint', 'migration-check', false)");
                st.execute("select set_config('app.action_id', 'script_execution_settings_check', false)");
                assertThrows(SQLException.class, () -> st.execute("update script_execution_settings set output_retention_days = 0"));
                assertThrows(SQLException.class, () -> st.execute("update script_execution_settings set output_retention_days = 366"));
                assertThrows(SQLException.class, () -> st.execute(
                        "insert into script_execution_settings(settings_id, output_retention_days) values ('other', 30)"));
            }
            assertEquals(30, repo.readExecutionSettings().orElseThrow().outputRetentionDays());
            repo.writeOutputRetentionDays(1, ACTOR);
            repo.writeOutputRetentionDays(365, ACTOR);
            assertEquals(365, repo.readExecutionSettings().orElseThrow().outputRetentionDays());
        }
    }

    @Test
    void theServiceStoresAndReadsBackThroughTheRealRepositoryAndANoOpWritesNoAuditRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_service")) {
            fixture.runFlyway();
            ScriptExecutionService service = new ScriptExecutionService(repo(fixture),
                    new NoCredentials(), null, null, Clock.fixed(NOW, ZoneOffset.UTC),
                    ScriptExecutionService.MAX_SCRIPT_BYTES);
            assertEquals(30, service.outputRetentionDays(NOW));

            SettingsOutcome changed = service.updateOutputRetentionDays(14, ACTOR);
            assertTrue(((SettingsOutcome.Stored) changed).changed());
            assertEquals(14, service.outputRetentionDays(NOW));
            assertEquals(14, service.settings().outputRetentionDays());
            assertTrue(service.settings().stored());
            long auditRows = count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings'");

            SettingsOutcome same = service.updateOutputRetentionDays(14, ACTOR);
            assertFalse(((SettingsOutcome.Stored) same).changed());
            assertEquals(auditRows, count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings'"),
                    "a no-op PUT writes no audit row");
            assertTrue(service.outputRetentionDays(NOW.plus(Duration.ofSeconds(5))) == 14);
        }
    }

    // ------------------------------------------------------------------ V369: the run timing columns

    private static final String RUN_TIMING_MIGRATION = "V369__script_run_timing_settings.sql";

    @Test
    void theRunTimingColumnsAreSeededWithTheShippedValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_timing_seed")) {
            fixture.runFlyway();
            ScriptExecutionSettings stored = repo(fixture).readExecutionSettings().orElseThrow();
            assertEquals(3600, stored.catchUpWindowSeconds());
            assertEquals(ScriptExecutionSettings.DEFAULT_CATCH_UP_WINDOW_SECONDS, stored.catchUpWindowSeconds());
            assertEquals(300, stored.defaultTimeoutSeconds());
            assertEquals(ScriptExecutionSettings.DEFAULT_DEFAULT_TIMEOUT_SECONDS, stored.defaultTimeoutSeconds());
            assertEquals(30, stored.outputRetentionDays(), "the retention value is untouched");
        }
    }

    @Test
    void theTableRefusesRunTimingValuesOutsideTheirBoundsAtBothEnds() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_timing_checks")) {
            fixture.runFlyway();
            JooqScriptRepository repo = repo(fixture);
            try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
                st.execute("select set_config('app.actor_fingerprint', 'migration-check', false)");
                st.execute("select set_config('app.action_id', 'script_execution_settings_check', false)");
                for (String bad : new String[] {"catch_up_window_seconds = 59", "catch_up_window_seconds = 3601",
                        "catch_up_window_seconds = 0", "default_timeout_seconds = 29", "default_timeout_seconds = 3601",
                        "default_timeout_seconds = 0"}) {
                    assertThrows(SQLException.class, () -> st.execute("update script_execution_settings set " + bad), bad);
                }
                assertThrows(SQLException.class, () -> st.execute(
                        "update script_execution_settings set catch_up_window_seconds = null"));
            }
            assertEquals(3600, repo.readExecutionSettings().orElseThrow().catchUpWindowSeconds());
            assertEquals(300, repo.readExecutionSettings().orElseThrow().defaultTimeoutSeconds());

            // the application checks first, with the same bounds
            assertThrows(IllegalArgumentException.class, () -> repo.writeExecutionSettings(null, 59, null, ACTOR));
            assertThrows(IllegalArgumentException.class, () -> repo.writeExecutionSettings(null, 3601, null, ACTOR));
            assertThrows(IllegalArgumentException.class, () -> repo.writeExecutionSettings(null, null, 29, ACTOR));
            assertThrows(IllegalArgumentException.class, () -> repo.writeExecutionSettings(null, null, 3601, ACTOR));
            assertThrows(IllegalArgumentException.class, () -> repo.writeExecutionSettings(null, null, null, ACTOR));

            repo.writeExecutionSettings(null, 60, 30, ACTOR);
            ScriptExecutionSettings low = repo.readExecutionSettings().orElseThrow();
            assertEquals(60, low.catchUpWindowSeconds());
            assertEquals(30, low.defaultTimeoutSeconds());
            repo.writeExecutionSettings(null, 3600, 3600, ACTOR);
            ScriptExecutionSettings high = repo.readExecutionSettings().orElseThrow();
            assertEquals(3600, high.catchUpWindowSeconds());
            assertEquals(3600, high.defaultTimeoutSeconds());
        }
    }

    @Test
    void aSubsetWriteChangesOnlyTheNamedColumnsAndTheAuditRowNamesTheNewColumnsInFull() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_timing_audit")) {
            fixture.runFlyway();
            JooqScriptRepository repo = repo(fixture);
            repo.writeOutputRetentionDays(14, ACTOR);

            ScriptExecutionSettings written = repo.writeExecutionSettings(null, 600, 120, ACTOR);

            assertEquals(14, written.outputRetentionDays(), "an unnamed column keeps its stored value");
            assertEquals(600, written.catchUpWindowSeconds());
            assertEquals(120, written.defaultTimeoutSeconds());
            assertEquals(ACTOR, written.updatedBy());
            assertEquals(1L, count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings' "
                    + "and operation = 'UPDATE' and actor_fingerprint = '" + ACTOR + "' and action_id = 'script_write' "
                    + "and cast(before_state as text) like '%\"catch_up_window_seconds\": 3600%' "
                    + "and cast(before_state as text) like '%\"default_timeout_seconds\": 300%' "
                    + "and cast(after_state as text) like '%\"catch_up_window_seconds\": 600%' "
                    + "and cast(after_state as text) like '%\"default_timeout_seconds\": 120%' "
                    + "and cast(after_state as text) like '%\"output_retention_days\": 14%'"),
                    "the audit row shows the old and the new numbers of the two new columns in full");
        }
    }

    @Test
    void theServiceStoresTheRunTimingValuesNoOpWritesNothingAndTheCeilingIsRefused() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_timing_service")) {
            fixture.runFlyway();
            ScriptExecutionService service = new ScriptExecutionService(repo(fixture),
                    new NoCredentials(), null, null, Clock.fixed(NOW, ZoneOffset.UTC),
                    ScriptExecutionService.MAX_SCRIPT_BYTES);
            assertEquals(3600, service.catchUpWindowSeconds(NOW));
            assertEquals(300, service.defaultTimeoutSeconds(NOW));

            SettingsOutcome changed = service.updateExecutionSettings(
                    java.util.Map.of("catch_up_window_seconds", 900, "default_timeout_seconds", 90), ACTOR);
            assertTrue(((SettingsOutcome.Stored) changed).changed());
            assertEquals(900, service.catchUpWindowSeconds(NOW));
            assertEquals(90, service.defaultTimeoutSeconds(NOW));
            long auditRows = count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings'");

            SettingsOutcome same = service.updateExecutionSettings(java.util.Map.of("catch_up_window_seconds", 900), ACTOR);
            assertFalse(((SettingsOutcome.Stored) same).changed());
            SettingsOutcome above = service.updateExecutionSettings(java.util.Map.of("catch_up_window_seconds", 3601), ACTOR);
            assertEquals("CATCH_UP_WINDOW_ABOVE_CONTRACT", ((SettingsOutcome.Refused) above).code());
            assertEquals(auditRows, count(fixture, "select count(*) from audit_log where table_name = 'script_execution_settings'"),
                    "a no-op and a refused write leave no audit row");
            assertEquals(900, service.settings().catchUpWindowSeconds());
        }
    }

    @Test
    void theRunTimingMigrationRunsTwiceInsideOneRolledBackTransactionAndKeepsAnOperatorsValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("script_exec_settings_timing_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(RUN_TIMING_MIGRATION));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (Statement st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
            repo(fixture).writeExecutionSettings(null, 1200, 45, ACTOR);
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (Statement st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                    try (ResultSet rs = st.executeQuery("select catch_up_window_seconds, default_timeout_seconds "
                            + "from script_execution_settings where settings_id = 'default'")) {
                        rs.next();
                        assertEquals(1200, rs.getInt(1), "a second run keeps the operator's catch-up window");
                        assertEquals(45, rs.getInt(2));
                    }
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
            assertEquals(1L, count(fixture, "select count(*) from information_schema.columns "
                    + "where table_name = 'script_execution_settings' and column_name = 'catch_up_window_seconds' "
                    + "and is_nullable = 'NO' and column_default = '3600'"));
            assertEquals(2L, count(fixture, "select count(*) from information_schema.table_constraints "
                    + "where table_name = 'script_execution_settings' and constraint_type = 'CHECK' "
                    + "and constraint_name in ('ck_script_execution_settings_catch_up_window', "
                    + "'ck_script_execution_settings_default_timeout')"), "both named CHECK constraints exist once");
        }
    }
}
