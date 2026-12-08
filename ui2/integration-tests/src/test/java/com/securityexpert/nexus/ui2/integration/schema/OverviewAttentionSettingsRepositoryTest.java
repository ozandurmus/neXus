package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.changes.OverviewAttentionSettingsRepository;
import com.securityexpert.nexus.ui2.service.overview.OverviewAttentionSettingsService;

/**
 * The Home attention thresholds row (V362) on PostgreSQL: seeded at 7 / 30 / 7 with its audit row, every range and the single
 * row enforced by the table's named CHECKs, every write audited with actor and action id, a repeated identical value written
 * and audited once, the migration repeatable on a database that already holds changed values. Synthetic values only.
 */
class OverviewAttentionSettingsRepositoryTest {
    private static int auditRows(Connection db, String actionId) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'overview_attention_settings' "
                + "and action_id = '" + actionId + "'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static OverviewAttentionSettingsRepository repository(Ui2PostgresFixture fixture) {
        return new OverviewAttentionSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @Test
    void theRowIsSeededAtTodaysNumbersAndTheSeedIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("overview_attention_settings_seed")) {
            fixture.runFlyway();
            var stored = repository(fixture).read();
            assertEquals(7, stored.backupStaleDays());
            assertEquals(30, stored.licenseSoonDays());
            assertEquals(7, stored.changeWindowDays());
            assertEquals("overview-attention-settings-migration", stored.updatedBy());
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, auditRows(db, "overview_attention_settings_by_migration"));
            }
        }
    }

    @Test
    void aWriteIsStoredAndAuditedWithTheActorAndTheTableRefusesAnythingOutOfRange() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("overview_attention_settings_write")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            for (int[] v : new int[][] {{1, 1, 1}, {14, 45, 3}, {90, 59, 31}}) {
                var written = repository.write("actor-synthetic", v[0], v[1], v[2]);
                assertEquals(v[0], written.backupStaleDays());
                assertEquals(v[1], written.licenseSoonDays());
                assertEquals(v[2], written.changeWindowDays());
                assertEquals(written.licenseSoonDays(), repository.read().licenseSoonDays());
            }
            for (int[] bad : new int[][] {{0, 30, 7}, {91, 30, 7}, {7, 0, 7}, {7, 60, 7}, {7, 30, 0}, {7, 30, 32}}) {
                assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", bad[0], bad[1], bad[2]));
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'overview_attention_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' and action_id = 'overview_attention_settings_write'")) {
                    rs.next();
                    assertEquals(3, rs.getInt(1), "one audit row per write");
                }
                for (String bad : new String[] {
                        "update overview_attention_settings set backup_stale_days = 0",
                        "update overview_attention_settings set backup_stale_days = 91",
                        "update overview_attention_settings set license_soon_days = 0",
                        "update overview_attention_settings set license_soon_days = 60",
                        "update overview_attention_settings set change_window_days = 0",
                        "update overview_attention_settings set change_window_days = 32",
                        "insert into overview_attention_settings(settings_id) values ('other')"}) {
                    assertThrows(SQLException.class, () -> st.execute(bad), bad);
                }
            }
            var kept = repository.read();
            assertEquals(90, kept.backupStaleDays(), "a refused change leaves the stored values");
            assertEquals(59, kept.licenseSoonDays());
            assertEquals(31, kept.changeWindowDays());
        }
    }

    @Test
    void theMigrationRunsAgainOnADatabaseThatHoldsChangedValuesAndKeepsThem() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("overview_attention_settings_rerun")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            repository.write("actor-synthetic", 14, 45, 3);
            String script = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V362__overview_attention_settings.sql"));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(script);
                st.execute(script);   // the dry run runs the file twice inside one rolled-back transaction
                db.rollback();
                st.execute(script);
                db.commit();
            }
            var kept = repository.read();
            assertEquals(14, kept.backupStaleDays(), "ON CONFLICT DO NOTHING keeps the operator's values");
            assertEquals(45, kept.licenseSoonDays());
            assertEquals(3, kept.changeWindowDays());
            assertEquals("actor-synthetic", kept.updatedBy());
        }
    }

    @Test
    void theServiceReadsAndWritesTheStoredValuesAndTheSameValuesAreNotAuditedTwice() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("overview_attention_settings_service")) {
            fixture.runFlyway();
            var service = new OverviewAttentionSettingsService(repository(fixture));
            assertEquals(7, service.view(true).get("backup_stale_days"));
            assertTrue(service.update("actor-synthetic", Map.of("backup_stale_days", 14, "license_soon_days", 45)).isOk());
            assertEquals(14, service.view(true).get("backup_stale_days"));
            assertEquals(45, service.view(true).get("license_soon_days"));
            assertEquals(7, service.view(true).get("change_window_days"), "a key not sent keeps its stored value");
            assertTrue(service.update("actor-synthetic", Map.of("backup_stale_days", 14)).isOk());
            assertTrue(service.update("actor-synthetic", Map.of("license_soon_days", 45, "change_window_days", 7)).isOk());
            assertEquals(400, service.update("actor-synthetic", Map.of("license_soon_days", 60)).refusal().status());
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, auditRows(db, "overview_attention_settings_write"), "the repeated values wrote nothing");
            }
        }
    }
}
