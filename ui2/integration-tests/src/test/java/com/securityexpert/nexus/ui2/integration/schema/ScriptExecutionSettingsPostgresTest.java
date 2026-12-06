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
 * Real-PostgreSQL proof of V310 {@code script_execution_settings}: the singleton is seeded with 30 days, accepts only 1
 * to 365 and only the {@code default} row, a write goes through the audited boundary (the V310 audit trigger records the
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
}
