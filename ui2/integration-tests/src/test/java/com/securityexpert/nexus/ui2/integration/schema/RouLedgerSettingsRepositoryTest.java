package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerSettingsRepository;
import java.sql.ResultSet;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

/**
 * The rule object usage ledger's upload limits row (V342) on PostgreSQL: seeded with the defaults, the database refuses a value
 * outside the measured bounds and a second row, a write is audited with its actor and action, and the migration is repeatable on an
 * empty and on a populated database. Synthetic values only.
 */
class RouLedgerSettingsRepositoryTest {
    private static final String MIGRATION = "V342__rou_ledger_upload_limits_setting.sql";

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransactionOnAnEmptyAndOnAPopulatedDatabase() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rou_ledger_settings_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(MIGRATION));
            // empty: the seed row only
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
            // populated: an operator's values survive a second run of the file (ON CONFLICT DO NOTHING keeps the row)
            var repository = new JooqRouLedgerSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.write("actor-synthetic", 2_000_000L, 50_000_000L);
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                    try (ResultSet rs = st.executeQuery("select max_rows, max_bytes from rou_ledger_settings where settings_id = 'default'")) {
                        rs.next();
                        assertEquals(2_000_000L, rs.getLong(1));
                        assertEquals(50_000_000L, rs.getLong(2));
                    }
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
            assertEquals(2_000_000L, repository.read().orElseThrow().maxRows());
        }
    }

    @Test
    void theDefaultsAreSeededTheWriteRoundTripsAndEveryChangeIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rou_ledger_settings")) {
            fixture.runFlyway();
            var repository = new JooqRouLedgerSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var seeded = repository.read().orElseThrow();
            assertEquals(10_000_000L, seeded.maxRows());
            assertEquals(1_000_000_000L, seeded.maxBytes());
            assertNotNull(seeded.updatedAt());
            assertEquals("rou-ledger-migration", seeded.updatedBy());

            var written = repository.write("actor-synthetic", 2_000_000L, 50_000_000L);
            assertEquals(2_000_000L, written.maxRows());
            assertEquals(50_000_000L, written.maxBytes());
            assertEquals("actor-synthetic", written.updatedBy());
            assertEquals(2_000_000L, repository.read().orElseThrow().maxRows());
            repository.write("actor-synthetic", 100_000L, 10_000_000L);
            repository.write("actor-synthetic", 20_000_000L, 1_000_000_000L);

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'rou_ledger_settings' "
                            + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_offline_write'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 3, "the three writes are audited with the actor and the gate action");
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'rou_ledger_settings' "
                            + "and actor_fingerprint = 'migration:V333_rou_ledger_settings'")) {
                rs.next();
                assertEquals(1, rs.getInt(1), "the seed row is audited as the migration's own");
            }
        }
    }

    @Test
    void theDatabaseRefusesAValueOutsideTheMeasuredBoundsAndASecondRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rou_ledger_settings_checks")) {
            fixture.runFlyway();
            var repository = new JooqRouLedgerSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", 99_999L, 1_000_000_000L));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", 20_000_001L, 1_000_000_000L));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", 10_000_000L, 9_999_999L));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", 10_000_000L, 1_000_000_001L));
            assertEquals(10_000_000L, repository.read().orElseThrow().maxRows(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true)");
                st.execute("select set_config('app.action_id', 'policy_offline_write', true)");
                assertThrows(java.sql.SQLException.class, () -> st.execute(
                        "insert into rou_ledger_settings(settings_id, max_rows, max_bytes) values ('second', 200000, 20000000)"));
                db.rollback();
            }
        }
    }
}
