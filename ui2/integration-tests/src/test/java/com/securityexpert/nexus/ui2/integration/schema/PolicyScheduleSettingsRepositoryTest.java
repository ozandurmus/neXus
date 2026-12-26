package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyScheduleSettingsService;

/**
 * The policy schedule settings row (V360) on PostgreSQL: seeded at 14 days with its audit row, the range 1 to 90 and the
 * single row enforced by the table, every write audited with actor and action id, the migration repeatable on a database that
 * already holds a changed value, and the service reading the stored value. Synthetic values only.
 */
class PolicyScheduleSettingsRepositoryTest {
    private static int auditRows(Connection db, String actionId) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                + "and action_id = '" + actionId + "'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void theRowIsSeededAtFourteenDaysAndTheSeedIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_seed")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var stored = repository.read();
            assertEquals(14, stored.expiringHorizonDays());
            assertEquals("policy-schedule-settings-migration", stored.updatedBy());
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, auditRows(db, "policy_schedule_settings_by_migration"));
            }
        }
    }

    @Test
    void aWriteIsStoredAndAuditedWithTheActorAndTheTableRefusesAnythingOutOfRange() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_write")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (int days : new int[] {1, 30, 90}) {
                assertEquals(days, repository.write("actor-synthetic", days, null, null, null).expiringHorizonDays());
                assertEquals(days, repository.read().expiringHorizonDays());
            }
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", 0, null, null, null));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", 91, null, null, null));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_schedule_settings_write'")) {
                    rs.next();
                    assertEquals(3, rs.getInt(1), "one audit row per write");
                }
                for (String bad : new String[] {
                        "update policy_schedule_settings set expiring_horizon_days = 0",
                        "update policy_schedule_settings set expiring_horizon_days = 91",
                        "insert into policy_schedule_settings(settings_id, expiring_horizon_days) values ('other', 14)"}) {
                    assertThrows(SQLException.class, () -> st.execute(bad), bad);
                }
            }
            assertEquals(90, repository.read().expiringHorizonDays(), "a refused change leaves the stored value");
        }
    }

    @Test
    void theMigrationRunsAgainOnADatabaseThatHoldsAChangedValueAndKeepsIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_rerun")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.write("actor-synthetic", 45, 200, 36, 12);
            for (String file : new String[] {"V360__policy_schedule_settings.sql", "V364__policy_unused_days_setting.sql", "V381__policy_snapshot_freshness_setting.sql", "V391__policy_unused_days_default_180.sql"}) {
                String script = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(file));
                try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                    db.setAutoCommit(false);
                    st.execute(script);
                    st.execute(script);   // the dry run runs the file twice inside one rolled-back transaction
                    db.rollback();
                    st.execute(script);
                    db.commit();
                }
            }
            assertEquals(45, repository.read().expiringHorizonDays(), "ON CONFLICT DO NOTHING keeps the operator's value");
            assertEquals(200, repository.read().unusedDays(), "the V364 and V391 files keep the operator's value too");
            assertEquals(36, repository.read().snapshotStaleHours(), "the V381 file keeps the operator's stale threshold");
            assertEquals(12, repository.read().snapshotOldDays(), "and the old threshold");
            assertEquals("actor-synthetic", repository.read().updatedBy());
        }
    }

    @Test
    void theUnusedDaysThresholdIsSeededAtOneHundredEightyRangedOneToThirtySixFiftyAndWrittenAuditedWithoutTouchingTheHorizon() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_unused_days_setting")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(180, repository.read().unusedDays(), "the installation default is 180 since V391 (PO decision D3 of 2026-12-09)");
            assertEquals(14, repository.read().expiringHorizonDays());
            for (int days : new int[] {1, 365, 3650}) {
                var written = repository.write("actor-synthetic", null, days, null, null);
                assertEquals(days, written.unusedDays());
                assertEquals(14, written.expiringHorizonDays(), "a one-key write keeps the other value");
            }
            var both = repository.write("actor-synthetic", 30, 120, null, null);
            assertEquals(30, both.expiringHorizonDays());
            assertEquals(120, both.unusedDays());
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, 0, null, null));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, 3651, null, null));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, null));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                for (String bad : new String[] {
                        "update policy_schedule_settings set unused_days = 0",
                        "update policy_schedule_settings set unused_days = 3651",
                        "update policy_schedule_settings set unused_days = null"}) {
                    assertThrows(SQLException.class, () -> st.execute(bad), bad);
                }
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_schedule_settings_write'")) {
                    rs.next();
                    assertEquals(4, rs.getInt(1), "one audit row per write");
                }
            }
            assertEquals(120, repository.read().unusedDays(), "a refused change leaves the stored value");
        }
    }


    private static final String V391 = "V391__policy_unused_days_default_180.sql";
    private static final String V391_ACTOR = "migration:V391_policy_unused_days_default_180";

    /** Puts the row back into the state V364 left it in before V391 (column default 90) and sets the stored value and editor. */
    private static void resetToPreV391(Ui2PostgresFixture fixture, int unusedDays, String updatedBy) throws Exception {
        try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
            st.execute("select set_config('app.actor_fingerprint', 'test-setup-synthetic', false), set_config('app.action_id', 'test_setup_synthetic', false)");
            st.execute("alter table policy_schedule_settings alter column unused_days set default 90");
            st.execute("update policy_schedule_settings set unused_days = " + unusedDays + ", updated_by = "
                    + (updatedBy == null ? "null" : "'" + updatedBy + "'") + " where settings_id = 'default'");
        }
    }

    private static void runV391Twice(Ui2PostgresFixture fixture) throws Exception {
        String script = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(V391));
        try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
            st.execute(script);
            st.execute(script);   // repeatable: the second run matches nothing
        }
    }

    private static int migrationAuditRows(Connection db) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                + "and actor_fingerprint = '" + V391_ACTOR + "' and action_id = 'policy_schedule_settings_default_change_by_migration'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void aFreshDatabaseDefaultsToOneHundredEightyAndV391MovesOnlyAnUntouchedRowAndAuditsTheMove() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_unused_days_default_180")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            // (iv) a fresh database: the column default and the seeded row are 180, and V391 audited the move of the seeded row.
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                try (ResultSet rs = st.executeQuery("select column_default from information_schema.columns where table_name = 'policy_schedule_settings' "
                        + "and column_name = 'unused_days'")) {
                    assertTrue(rs.next());
                    assertEquals("180", rs.getString(1));
                }
                assertEquals(1, migrationAuditRows(db), "the seeded row moved from 90 to 180 once, audited under the V391 actor");
                try (ResultSet rs = st.executeQuery("select before_state::text, after_state::text from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = '" + V391_ACTOR + "'")) {
                    assertTrue(rs.next());
                    assertTrue(rs.getString(1).contains("\"unused_days\": 90") || rs.getString(1).contains("\"unused_days\":90"), rs.getString(1));
                    assertTrue(rs.getString(2).contains("\"unused_days\": 180") || rs.getString(2).contains("\"unused_days\":180"), rs.getString(2));
                }
            }
            var seeded = repository.read();
            assertEquals(180, seeded.unusedDays());
            assertEquals("policy-schedule-settings-migration", seeded.updatedBy(), "the move leaves the editor as it was, so the row still reads as untouched");
            assertEquals(14, seeded.expiringHorizonDays());

            // (i) an untouched row (90, the seed editor) -> 180, audited; the second run adds no audit row.
            resetToPreV391(fixture, 90, "policy-schedule-settings-migration");
            int before;
            try (var db = fixture.migrateConnection()) { before = migrationAuditRows(db); }
            runV391Twice(fixture);
            assertEquals(180, repository.read().unusedDays());
            try (var db = fixture.migrateConnection()) { assertEquals(before + 1, migrationAuditRows(db), "one audit row for one move, none for the repeat"); }
            // the same for a row with no editor at all
            resetToPreV391(fixture, 90, null);
            runV391Twice(fixture);
            assertEquals(180, repository.read().unusedDays());
            // and for a migration actor fingerprint
            resetToPreV391(fixture, 90, "migration:V364_policy_unused_days_setting");
            runV391Twice(fixture);
            assertEquals(180, repository.read().unusedDays());

            // (ii) an operator chose 90 through the write path -> stays 90.
            resetToPreV391(fixture, 120, null);
            repository.write("actor-synthetic", null, 90, null, null);
            runV391Twice(fixture);
            assertEquals(90, repository.read().unusedDays(), "an operator's 90 is not the untouched default");
            assertEquals("actor-synthetic", repository.read().updatedBy());

            // (iii) an operator chose 120 -> stays 120.
            repository.write("actor-synthetic", null, 120, null, null);
            runV391Twice(fixture);
            assertEquals(120, repository.read().unusedDays());

            // The default word: writing the new default over an edited value stores 180.
            assertEquals(180, repository.write("actor-synthetic", null, PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS, null, null).unusedDays());
        }
    }

    @Test
    void theSnapshotFreshnessThresholdsAreSeededAtTwentyFourHoursAndSevenDaysRangedAndWrittenAuditedWithTheNewColumnsNamed() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_snapshot_freshness_setting")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(24, repository.read().snapshotStaleHours(), "the default is today's 24 h, so nothing changes until an operator edits it");
            assertEquals(7, repository.read().snapshotOldDays(), "the default is today's 7 days");
            assertEquals(14, repository.read().expiringHorizonDays());
            assertEquals(180, repository.read().unusedDays());
            for (int hours : new int[] {1, 12, 168}) {
                var written = repository.write("actor-synthetic", null, null, hours, null);
                assertEquals(hours, written.snapshotStaleHours());
                assertEquals(7, written.snapshotOldDays(), "a one-key write keeps the other value");
                assertEquals(180, written.unusedDays());
            }
            for (int days : new int[] {1, 3, 90}) {
                var written = repository.write("actor-synthetic", null, null, null, days);
                assertEquals(days, written.snapshotOldDays());
                assertEquals(168, written.snapshotStaleHours());
            }
            var all = repository.write("actor-synthetic", 30, 120, 8, 3);
            assertEquals(30, all.expiringHorizonDays());
            assertEquals(120, all.unusedDays());
            assertEquals(8, all.snapshotStaleHours());
            assertEquals(3, all.snapshotOldDays());
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, 0, null));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, 169, null));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, 0));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, 91));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, null));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                for (String bad : new String[] {
                        "update policy_schedule_settings set snapshot_stale_hours = 0",
                        "update policy_schedule_settings set snapshot_stale_hours = 169",
                        "update policy_schedule_settings set snapshot_stale_hours = null",
                        "update policy_schedule_settings set snapshot_old_days = 0",
                        "update policy_schedule_settings set snapshot_old_days = 91",
                        "update policy_schedule_settings set snapshot_old_days = null"}) {
                    assertThrows(SQLException.class, () -> st.execute(bad), bad);
                }
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_schedule_settings_write'")) {
                    rs.next();
                    assertEquals(7, rs.getInt(1), "one audit row per write");
                }
                // The audit row of the last write names both new columns with the before and the after value (no cross CHECK: the service owns that rule).
                try (ResultSet rs = st.executeQuery("select before_state::text, after_state::text from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' order by audit_id desc limit 1")) {
                    assertTrue(rs.next());
                    String audited = rs.getString(1) + " " + rs.getString(2);
                    assertTrue(audited.contains("snapshot_stale_hours"), audited);
                    assertTrue(audited.contains("snapshot_old_days"), audited);
                }
            }
            assertEquals(3, repository.read().snapshotOldDays(), "a refused change leaves the stored value");
            assertTrue(com.securityexpert.nexus.ui2.service.audit.AuditPresentationAllowlist.isPresentInFull("policy_schedule_settings", "snapshot_stale_hours"));
            assertTrue(com.securityexpert.nexus.ui2.service.audit.AuditPresentationAllowlist.isPresentInFull("policy_schedule_settings", "snapshot_old_days"));
        }
    }

    @Test
    void theHistoryObjectCapIsSeededAtTwoHundredRangedOneToTwoThousandAndWrittenAuditedWithTheColumnNamed() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_object_cap_setting")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(200, repository.read().historyObjectCap(), "the default is the 200 of PCI-Q5, so nothing changes until an operator edits it");
            assertEquals(7, repository.read().snapshotOldDays());
            for (int cap : new int[] {1, 500, 2000}) {
                var written = repository.write("actor-synthetic", null, null, null, null, cap);
                assertEquals(cap, written.historyObjectCap());
                assertEquals(7, written.snapshotOldDays(), "a one-key write keeps the other values");
                assertEquals(180, written.unusedDays());
            }
            var all = repository.write("actor-synthetic", 30, 120, 8, 3, 750);
            assertEquals(750, all.historyObjectCap());
            assertEquals(3, all.snapshotOldDays());
            assertEquals(750, repository.write("actor-synthetic", 31, null, null, null).historyObjectCap(), "the four-value write keeps the cap");
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, null, 0));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, null, 2001));
            assertThrows(IllegalArgumentException.class, () -> repository.write("actor-synthetic", null, null, null, null, null));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                for (String bad : new String[] {
                        "update policy_schedule_settings set history_object_cap = 0",
                        "update policy_schedule_settings set history_object_cap = 2001",
                        "update policy_schedule_settings set history_object_cap = null"}) {
                    assertThrows(SQLException.class, () -> st.execute(bad), bad);
                }
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' and action_id = 'policy_schedule_settings_write'")) {
                    rs.next();
                    assertEquals(5, rs.getInt(1), "one audit row per write");
                }
                try (ResultSet rs = st.executeQuery("select before_state::text, after_state::text from audit_log where table_name = 'policy_schedule_settings' "
                        + "and actor_fingerprint = 'actor-synthetic' order by audit_id desc limit 1 offset 1")) {
                    assertTrue(rs.next());
                    String audited = rs.getString(1) + " " + rs.getString(2);
                    assertTrue(audited.contains("history_object_cap"), audited);
                    assertTrue(audited.contains("500") && audited.contains("750") || audited.contains("2000") && audited.contains("750"), audited);
                }
            }
            assertEquals(750, repository.read().historyObjectCap(), "a refused change leaves the stored value");
            assertTrue(com.securityexpert.nexus.ui2.service.audit.AuditPresentationAllowlist.isPresentInFull("policy_schedule_settings", "history_object_cap"));
        }
    }

    @Test
    void theHistoryObjectCapRidesTheServiceValidationAndANewValueIsAuditedOnce() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_object_cap_service")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var service = new PolicyScheduleSettingsService(repository, Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC));
            assertEquals(200, service.view(true).get("history_object_cap"));
            assertTrue(service.update("actor-synthetic", Map.of("history_object_cap", 50)).isOk());
            assertEquals(50, repository.read().historyObjectCap());
            assertTrue(service.update("actor-synthetic", Map.of("history_object_cap", 50)).isOk(), "the same value is a no-op");
            assertEquals(400, service.update("actor-synthetic", Map.of("history_object_cap", 2001)).refusal().status());
            assertEquals(400, service.update("actor-synthetic", Map.of("history_object_cap", 0)).refusal().status());
            assertEquals(50, repository.read().historyObjectCap(), "the refused bodies stored nothing");
            try (var db = fixture.migrateConnection()) {
                assertEquals(1, auditRows(db, "policy_schedule_settings_write"), "one write, audited once");
            }
        }
    }

    @Test
    void theHistoryObjectCapMigrationRunsAgainOnADatabaseThatHoldsAChangedValueAndKeepsIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_object_cap_rerun")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.write("actor-synthetic", null, null, null, null, 300);
            String script = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V409__policy_history_object_definitions.sql"));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(script);
                st.execute(script);
                db.rollback();
                st.execute(script);
                db.commit();
            }
            assertEquals(300, repository.read().historyObjectCap(), "ADD COLUMN IF NOT EXISTS keeps the operator's value");
            assertEquals("actor-synthetic", repository.read().updatedBy());
        }
    }

    @Test
    void theProtectedSitesStartEmptyAreWrittenAuditedAsADigestAndSurviveTheMigrationRunningAgain() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_protected_sites_setting")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(List.of(), repository.read().protectedSites(), "no site is protected until one is chosen");
            var service = new PolicyScheduleSettingsService(repository, Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC));
            var sites = List.of("SITE, TEST \"A\"", "SITE-TEST-B");
            assertTrue(service.update("actor-synthetic", Map.of("protected_sites", sites)).isOk());
            assertEquals(sites, repository.read().protectedSites());
            assertTrue(service.update("actor-synthetic", Map.of("protected_sites", sites)).isOk(), "the same value is a no-op");
            assertEquals(sites, repository.write("actor-synthetic", 30, null, null, null).protectedSites(), "another write keeps the list");
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                assertEquals(2, auditRows(db, "policy_schedule_settings_write"));
                try (ResultSet rs = st.executeQuery("select after_state->>'protected_sites' from audit_log where table_name = "
                        + "'policy_schedule_settings' and actor_fingerprint = 'actor-synthetic' order by audit_id limit 1")) {
                    assertTrue(rs.next());
                    assertTrue(rs.getString(1).startsWith("sha256:"), "the location names are not kept in the audit log");
                }
                st.execute(Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V465__policy_protected_sites.sql")));
            }
            assertEquals(sites, repository.read().protectedSites(), "the repeated migration keeps the choice");
            assertThrows(IllegalArgumentException.class,
                    () -> repository.write("actor-synthetic", null, null, null, null, null, repository.read().cleanup(), List.of(" ")));
            assertEquals(List.of(), repository.write("actor-synthetic", null, null, null, null, null,
                    new PolicyScheduleSettingsRepository.CleanupValues(null, null, null), List.of()).protectedSites(), "an empty list clears it");
        }
    }

    @Test
    void theServiceReadsAndWritesTheStoredValueAndTheSameValueIsNotAuditedTwice() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_schedule_settings_service")) {
            fixture.runFlyway();
            var repository = new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var clock = Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);
            var service = new PolicyScheduleSettingsService(repository, clock);
            assertEquals(Duration.ofDays(14), service.expiringHorizon());
            assertTrue(service.update("actor-synthetic", Map.of("expiring_horizon_days", 21)).isOk());
            assertEquals(Duration.ofDays(21), service.expiringHorizon());
            assertTrue(service.update("actor-synthetic", Map.of("expiring_horizon_days", 21)).isOk());
            assertEquals(400, service.update("actor-synthetic", Map.of("expiring_horizon_days", 91)).refusal().status());
            assertEquals(180, service.unusedDays());
            assertTrue(service.update("actor-synthetic", Map.of("unused_days", 365)).isOk());
            assertEquals(365, service.unusedDays());
            assertEquals(21, service.expiringHorizon().toDays(), "the horizon is kept");
            assertEquals(400, service.update("actor-synthetic", Map.of("unused_days", 3651)).refusal().status());
            assertEquals(24, service.snapshotFreshness().staleHours());
            assertTrue(service.update("actor-synthetic", Map.of("snapshot_stale_hours", 12)).isOk());
            assertEquals(12, service.snapshotFreshness().staleHours());
            assertEquals("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", service.update("actor-synthetic", Map.of("snapshot_old_days", 1, "snapshot_stale_hours", 24)).refusal().code());
            assertEquals(12, service.snapshotFreshness().staleHours(), "the refused body stored nothing");
            try (var db = fixture.migrateConnection()) {
                assertEquals(3, auditRows(db, "policy_schedule_settings_write"), "the repeated value wrote nothing: one horizon write, one threshold write and one freshness write");
            }
        }
    }
}
