package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSet;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupDeviationSettingsRepository;

/**
 * The Backups major-change window row (V355) on PostgreSQL: seeded with 7 days, the database refuses a value outside 1 to 30
 * and a second row, a write is audited with its actor and action, and the migration is repeatable and applies to a database
 * that already holds data. Synthetic values only.
 */
class BackupDeviationSettingsRepositoryTest {

    private static final String MIGRATION = "V355__backup_deviation_settings.sql";

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("backup_deviation_settings_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(MIGRATION));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void theMigrationSeedsSevenDaysOnAnEmptyAndOnAPopulatedDatabase() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("backup_deviation_settings_seed")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            var seeded = repository.read().orElseThrow();
            assertEquals(7, seeded.windowDays(), "the default reproduces the old constant");
            assertNotNull(seeded.updatedAt());
            assertEquals("backup-deviation-migration", seeded.updatedBy());
            // running the file again on a database that already holds the row (and a changed value) keeps the stored value
            repository.writeWindowDays("actor-synthetic", 21);
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(MIGRATION));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute(sql);
            }
            assertEquals(21, repository.read().orElseThrow().windowDays(), "a second application never resets an operator's value");
        }
    }

    @Test
    void theWriteRoundTripsAndEveryChangeIsAuditedWithTheActorAndTheAction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("backup_deviation_settings")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            var written = repository.writeWindowDays("actor-synthetic", 14);
            assertEquals(14, written.windowDays());
            assertEquals("actor-synthetic", written.updatedBy());
            assertEquals(14, repository.read().orElseThrow().windowDays());
            assertEquals(1, repository.writeWindowDays("actor-synthetic", 1).windowDays());
            assertEquals(30, repository.writeWindowDays("actor-synthetic", 30).windowDays());
            assertEquals(7, repository.writeWindowDays("actor-synthetic", 7).windowDays());

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'backup_deviation_settings' "
                            + "and actor_fingerprint = 'actor-synthetic' and action_id = 'backup_deviation_settings_write'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 4, "the four writes are audited with the actor and the gate action");
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'backup_deviation_settings' "
                            + "and actor_fingerprint = 'migration:V355_backup_deviation_settings'")) {
                rs.next();
                assertEquals(1, rs.getInt(1), "the seed row is audited as the migration's own");
            }
        }
    }

    @Test
    void theDatabaseRefusesAValueOutsideTheRangeAndASecondRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("backup_deviation_settings_checks")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            assertThrows(RuntimeException.class, () -> repository.writeWindowDays("actor-synthetic", 0));
            assertThrows(RuntimeException.class, () -> repository.writeWindowDays("actor-synthetic", 31));
            assertEquals(7, repository.read().orElseThrow().windowDays(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true)");
                st.execute("select set_config('app.action_id', 'backup_deviation_settings_write', true)");
                assertThrows(java.sql.SQLException.class, () -> st.execute(
                        "insert into backup_deviation_settings(settings_id, window_days) values ('second', 7)"));
                db.rollback();
            }
        }
    }

    private static JooqBackupDeviationSettingsRepository repository(Ui2PostgresFixture fixture) {
        return new JooqBackupDeviationSettingsRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }
}
