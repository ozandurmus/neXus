package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
 * The evidence thresholds of the rule object usage ledger (V365) on PostgreSQL: the three columns are seeded with today's constants,
 * the database refuses a value outside their bounds, a write is audited with the new columns, and the migration is repeatable inside a
 * rolled-back transaction and keeps an operator's values on a second run. Synthetic values only.
 */
class RouLedgerEvidenceSettingsRepositoryTest {
    private static final String MIGRATION = "V365__rou_ledger_evidence_settings.sql";

    private static JooqRouLedgerSettingsRepository repository(Ui2PostgresFixture fixture) {
        return new JooqRouLedgerSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransactionAndKeepsTheOperatorsValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rou_ledger_evidence_dry_run")) {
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
            var repository = repository(fixture);
            repository.write("actor-synthetic", 2_000_000L, 50_000_000L, 60, 200, 250, 350, 45);
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                    try (ResultSet rs = st.executeQuery("select unattributable_tolerance_bp, value_set_max_entries, min_value_set_days "
                            + "from rou_ledger_settings where settings_id = 'default'")) {
                        rs.next();
                        assertEquals(250, rs.getInt(1), "a second run keeps the operator's tolerance");
                        assertEquals(350, rs.getInt(2));
                        assertEquals(45, rs.getInt(3));
                    }
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void theThresholdsAreSeededWithTodaysConstantsAndAWriteIsAuditedWithThem() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rou_ledger_evidence_defaults")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            var seeded = repository.read().orElseThrow();
            assertEquals(0, seeded.unattributableToleranceBp(), "tolerance 0 = any unattributable row, today's behaviour");
            assertEquals(200, seeded.valueSetMaxEntries());
            assertEquals(30, seeded.minValueSetDays());

            var written = repository.write("actor-synthetic", 10_000_000L, 1_000_000_000L, 90, 400, 125, 500, 14);
            assertEquals(125, written.unattributableToleranceBp());
            assertEquals(500, written.valueSetMaxEntries());
            assertEquals(14, written.minValueSetDays());
            repository.write("actor-synthetic", 10_000_000L, 1_000_000_000L, 90, 400, 10_000, 1000, 90);
            repository.write("actor-synthetic", 10_000_000L, 1_000_000_000L, 90, 400, 0, 10, 7);

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'rou_ledger_settings' "
                            + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_offline_write' "
                            + "and cast(after_state as text) like '%\"unattributable_tolerance_bp\": 125%' "
                            + "and cast(after_state as text) like '%\"value_set_max_entries\": 500%' "
                            + "and cast(after_state as text) like '%\"min_value_set_days\": 14%'")) {
                rs.next();
                assertEquals(1, rs.getInt(1), "the audit row of the first write names the three thresholds in full");
            }
        }
    }

    @Test
    void theDatabaseRefusesAValueOutsideTheBoundsAndChangesNothing() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rou_ledger_evidence_checks")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            long rows = 10_000_000L, bytes = 1_000_000_000L;
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", rows, bytes, 90, 400, -1, 200, 30));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", rows, bytes, 90, 400, 10_001, 200, 30));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", rows, bytes, 90, 400, 0, 9, 30));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", rows, bytes, 90, 400, 0, 1001, 30));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", rows, bytes, 90, 400, 0, 200, 6));
            assertThrows(RuntimeException.class, () -> repository.write("actor-synthetic", rows, bytes, 90, 400, 0, 200, 91));
            var kept = repository.read().orElseThrow();
            assertEquals(0, kept.unattributableToleranceBp(), "a refused write changes nothing");
            assertEquals(200, kept.valueSetMaxEntries());
            assertEquals(30, kept.minValueSetDays());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from information_schema.table_constraints where table_name = 'rou_ledger_settings' "
                            + "and constraint_type = 'CHECK' and constraint_name like '%min_value_set_days%'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the minimum-days bound is a named CHECK constraint");
            }
        }
    }
}
