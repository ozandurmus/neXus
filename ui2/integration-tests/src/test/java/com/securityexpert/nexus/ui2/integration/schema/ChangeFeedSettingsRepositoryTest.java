package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundaryFactory;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.changes.JooqChangeFeedSettingsRepository;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedSettingsService;
import com.securityexpert.nexus.ui2.service.changes.StaleWindow;

/**
 * V354 and V358 on a real database, as the application role: the seeded default (48 hours, 24 hours, 31 days, 7 days; nobody
 * has written it), the CHECKs (6 to 720, 1 to 168, 1 to 31, 1 to 31, one row), the audit row of a write (actor and action),
 * the same value storing nothing, and both migration files running again on a database that already holds an operator's
 * values without touching them.
 */
class ChangeFeedSettingsRepositoryTest {
    private static Ui2PostgresFixture fixture;
    private static JooqChangeFeedSettingsRepository repository;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.create("change_feed_settings");
        fixture.runFlyway();
        repository = new JooqChangeFeedSettingsRepository(TransactionBoundaryFactory.fromDataSource(fixture.appDataSource()));
    }

    @AfterAll
    static void close() {
        if (fixture != null) fixture.close();
    }

    private static long audits(Connection db, String where) throws SQLException {
        return Ui2Rows.count(db, "select count(*) from audit_log where table_name = 'change_feed_settings' " + where);
    }

    @Test
    void theMigrationSeedsTheDefaultRowWrittenByNobodyAndItsSeedIsAudited() throws SQLException {
        try (Connection db = fixture.appConnection()) {
            assertEquals(1, Ui2Rows.count(db, "select count(*) from change_feed_settings"));
            assertEquals(1, audits(db, "and operation = 'INSERT' and actor_fingerprint = 'migration:V354_change_feed_settings' "
                    + "and action_id = 'change_feed_settings_by_migration'"));
        }
    }

    @Test
    void theConstraintsRefuseOutOfRangeHoursASecondRowAndAMissingValue() throws SQLException {
        try (Connection db = fixture.appConnection()) {
            for (String bad : new String[] {
                    "update change_feed_settings set stale_after_hours = 5",
                    "update change_feed_settings set stale_after_hours = 721",
                    "update change_feed_settings set stale_after_hours = 0",
                    "update change_feed_settings set stale_after_hours = NULL",
                    "update change_feed_settings set default_range_hours = 0",
                    "update change_feed_settings set default_range_hours = 169",
                    "update change_feed_settings set default_range_hours = NULL",
                    "update change_feed_settings set max_range_days = 0",
                    "update change_feed_settings set max_range_days = 32",
                    "update change_feed_settings set max_range_days = NULL",
                    "update change_feed_settings set failure_lookback_days = 0",
                    "update change_feed_settings set failure_lookback_days = 32",
                    "update change_feed_settings set failure_lookback_days = NULL",
                    "insert into change_feed_settings(settings_id, stale_after_hours) values ('second', 48)"}) {
                db.setAutoCommit(false);
                try {
                    Ui2Rows.setAuditContext(db, "fixture-actor", "fixture_change_feed");
                    assertThrows(SQLException.class, () -> {
                        try (Statement s = db.createStatement()) {
                            s.execute(bad);
                        }
                    }, bad);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void theEdgesOfTheRangeColumnsAreStoredAndAWriteOfTheThreeIsAuditedOnce() throws SQLException {
        ChangeFeedSettingsService service = new ChangeFeedSettingsService(repository,
                Clock.fixed(Instant.parse("2026-12-05T12:00:00Z"), ZoneOffset.UTC));
        try (Connection db = fixture.appConnection()) {
            long before = audits(db, "and action_id = 'change_feed_settings_write' and actor_fingerprint = 'fixture-range-admin'");
            service.update("fixture-range-admin", Map.of("default_range_hours", 1, "max_range_days", 1, "failure_lookback_days", 1));
            service.update("fixture-range-admin", Map.of("max_range_days", 31, "default_range_hours", 168, "failure_lookback_days", 31));
            assertEquals(before + 2, audits(db, "and action_id = 'change_feed_settings_write' and actor_fingerprint = 'fixture-range-admin' "
                    + "and operation = 'UPDATE'"));
            ChangeFeedSettingsRepository.Settings row = repository.read().orElseThrow();
            assertEquals(168, row.defaultRangeHours());
            assertEquals(31, row.maxRangeDays());
            assertEquals(31, row.failureLookbackDays());
            assertEquals("SETTING", service.feedWindows().source());
            service.update("fixture-range-admin", Map.of("default_range_hours", 24, "max_range_days", 31, "failure_lookback_days", 7));
            assertEquals(24L, service.feedWindows().defaultRange().toHours());
        }
    }

    @Test
    void aWriteIsAuditedWithTheActorAndTheActionAndTheSameValueStoresNothing() throws SQLException {
        ChangeFeedSettingsService service = new ChangeFeedSettingsService(repository,
                Clock.fixed(Instant.parse("2026-12-05T12:00:00Z"), ZoneOffset.UTC));
        try (Connection db = fixture.appConnection()) {
            long before = audits(db, "and action_id = 'change_feed_settings_write' and actor_fingerprint = 'fixture-admin'");
            Map<String, Object> stored = service.update("fixture-admin", Map.of("stale_after_hours", 96));
            assertEquals(96L, stored.get("stale_after_hours"));
            assertEquals("SETTING", stored.get("source"));
            assertEquals(StaleWindow.SETTING_SOURCE, service.get().source());
            assertEquals(before + 1, audits(db, "and action_id = 'change_feed_settings_write' and actor_fingerprint = 'fixture-admin' "
                    + "and operation = 'UPDATE'"));
            ChangeFeedSettingsRepository.Settings row = repository.read().orElseThrow();
            assertEquals(96, row.staleAfterHours());
            assertEquals("fixture-admin", row.updatedBy());
            assertTrue(row.updatedAt() != null);

            service.update("fixture-admin", Map.of("stale_after_hours", 96));
            assertEquals(before + 1, audits(db, "and action_id = 'change_feed_settings_write' and actor_fingerprint = 'fixture-admin'"),
                    "the same value is a no-op: no write, no audit row");
        }
    }

    @Test
    void theMigrationFileRunsAgainOnAPopulatedDatabaseAndKeepsAnOperatorsValue() throws Exception {
        repository.write("fixture-admin", new ChangeFeedSettingsRepository.Values(168, 12, 14, 3));
        String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V354__change_feed_settings.sql"));
        String ranges = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V358__change_feed_range_settings.sql"));
        try (Connection migrate = fixture.migrateConnection()) {
            migrate.setAutoCommit(false);
            try (Statement s = migrate.createStatement()) {
                s.execute(sql);
                s.execute(sql);
                s.execute(ranges);
                s.execute(ranges);
                migrate.commit();
            } catch (SQLException e) {
                migrate.rollback();
                throw e;
            }
        }
        ChangeFeedSettingsRepository.Settings row = repository.read().orElseThrow();
        assertEquals(168, row.staleAfterHours(), "the seed insert does not overwrite what an operator stored");
        assertEquals(12, row.defaultRangeHours(), "the second ADD COLUMN IF NOT EXISTS keeps the operator's range values");
        assertEquals(14, row.maxRangeDays());
        assertEquals(3, row.failureLookbackDays());
        assertEquals("fixture-admin", row.updatedBy());
        try (Connection db = fixture.appConnection()) {
            assertEquals(1, Ui2Rows.count(db, "select count(*) from change_feed_settings"));
        }
    }

    @Test
    void aSeededRowReadsAsNeverWrittenByAnOperator() throws Exception {
        try (Ui2PostgresFixture other = Ui2PostgresFixture.create("change_feed_settings_seed")) {
            other.runFlyway();
            ChangeFeedSettingsRepository.Settings seeded = new JooqChangeFeedSettingsRepository(
                    TransactionBoundaryFactory.fromDataSource(other.appDataSource())).read().orElseThrow();
            assertEquals(48, seeded.staleAfterHours());
            assertEquals(24, seeded.defaultRangeHours());
            assertEquals(31, seeded.maxRangeDays());
            assertEquals(7, seeded.failureLookbackDays());
            assertNull(seeded.updatedBy());
        }
    }
}
