package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.zonematrix.JooqZoneMatrixSettingsRepository;
import java.sql.ResultSet;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

/**
 * The zone matrix settings row (V311) on PostgreSQL: seeded with no value (the interim 24 hours), the database refuses a
 * value outside 1 to 720 and a second row, a write is audited with its actor and action, and the migration is repeatable.
 * Synthetic values only.
 */
class ZoneMatrixSettingsRepositoryTest {

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("zone_matrix_settings_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(
                    Ui2PostgresFixture.migrationDirectory().resolve("V311__zone_matrix_staleness_threshold_setting.sql"));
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
    void noValueIsSetByDefaultTheWriteRoundTripsAndEveryChangeIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("zone_matrix_settings")) {
            fixture.runFlyway();
            var repository = new JooqZoneMatrixSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var seeded = repository.read();
            assertNull(seeded.stalenessHours(), "no value is set until an operator sets one");
            assertNotNull(seeded.updatedAt());

            var written = repository.writeStalenessHours("actor-synthetic", 6);
            assertEquals(6, written.stalenessHours());
            assertEquals("actor-synthetic", written.updatedBy());
            assertEquals(6, repository.read().stalenessHours());
            assertEquals(1, repository.writeStalenessHours("actor-synthetic", 1).stalenessHours());
            assertEquals(720, repository.writeStalenessHours("actor-synthetic", 720).stalenessHours());

            var cleared = repository.writeStalenessHours("actor-synthetic", null);
            assertNull(cleared.stalenessHours());
            assertNull(repository.read().stalenessHours());

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'zone_matrix_settings' "
                            + "and actor_fingerprint = 'actor-synthetic' and action_id = 'zone_matrix_edit'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 4, "the four writes are audited with the actor and the gate action");
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'zone_matrix_settings' "
                            + "and actor_fingerprint = 'migration:V311_zone_matrix_settings'")) {
                rs.next();
                assertEquals(1, rs.getInt(1), "the seed row is audited as the migration's own");
            }
        }
    }

    @Test
    void theDatabaseRefusesAValueOutsideTheRangeAndASecondRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("zone_matrix_settings_checks")) {
            fixture.runFlyway();
            var repository = new JooqZoneMatrixSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertThrows(RuntimeException.class, () -> repository.writeStalenessHours("actor-synthetic", 0));
            assertThrows(RuntimeException.class, () -> repository.writeStalenessHours("actor-synthetic", 721));
            assertNull(repository.read().stalenessHours(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true)");
                st.execute("select set_config('app.action_id', 'zone_matrix_edit', true)");
                assertThrows(java.sql.SQLException.class, () -> st.execute(
                        "insert into zone_matrix_settings(settings_id, staleness_hours) values ('second', 6)"));
                db.rollback();
            }
        }
    }
}
