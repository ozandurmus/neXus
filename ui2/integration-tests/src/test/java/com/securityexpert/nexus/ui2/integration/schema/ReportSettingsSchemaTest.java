package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactClass;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactValidation;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactManifestRecord;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupArtefactManifestRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqRetentionQueries;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportSettingsRepository;
import com.securityexpert.nexus.ui2.service.report.ReportSettingsService;

/**
 * {@code report_settings} (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05) on PostgreSQL: the seed is 30 days, the CHECK
 * refuses 0 and 366, a write is audited with its actor and action, the migration is repeatable, and the pruner's own expiry
 * query (each file's {@code expires_at}) prunes a file created under a 7-day setting after 8 days and keeps one created
 * under 30 days. Synthetic values only; times are built relative to now.
 */
class ReportSettingsSchemaTest {

    private static JooqTransactionBoundary tx(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    @Test
    void theRowIsSeededWithThirtyDaysAndTheChecksRefuseTheBounds() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("report_settings_seed")) {
            var repository = new JooqReportSettingsRepository(tx(fixture));
            var seeded = repository.read().orElseThrow();
            assertEquals(30, seeded.retentionDays());
            assertEquals("report-settings-migration", seeded.updatedBy());
            try (Connection db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', false), set_config('app.action_id', 'test', false)");
                for (int bad : new int[] {0, 366, -1}) {
                    SQLException e = assertThrows(SQLException.class,
                            () -> st.execute("update report_settings set retention_days = " + bad));
                    assertTrue(e.getMessage().contains("retention_days") || e.getMessage().contains("check"), e.getMessage());
                }
                SQLException second = assertThrows(SQLException.class, () -> st.execute(
                        "insert into report_settings(settings_id, retention_days) values ('other', 30)"));
                assertTrue(second.getMessage().contains("settings_id") || second.getMessage().contains("check"), second.getMessage());
                st.execute("update report_settings set retention_days = 1");
                st.execute("update report_settings set retention_days = 365");
            }
            assertEquals(365, repository.read().orElseThrow().retentionDays());
        }
    }

    @Test
    void aWriteIsAuditedWithItsActorAndAction() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("report_settings_audit")) {
            var repository = new JooqReportSettingsRepository(tx(fixture));
            var written = repository.writeRetentionDays("actor-synthetic", 7);
            assertEquals(7, written.retentionDays());
            assertEquals("actor-synthetic", written.updatedBy());
            assertEquals(7, repository.read().orElseThrow().retentionDays());
            try (Connection db = fixture.migrateConnection(); var st = db.createStatement();
                    var rs = st.executeQuery("select after_state::text from audit_log where table_name = 'report_settings' "
                            + "and actor_fingerprint = 'actor-synthetic' and action_id = 'report_settings_write'")) {
                assertTrue(rs.next(), "an audit row exists after the write");
                assertTrue(rs.getString(1).contains("\"retention_days\": 7"), rs.getString(1));
                assertFalse(rs.next());
            }
            try (Connection db = fixture.migrateConnection(); var st = db.createStatement();
                    var rs = st.executeQuery("select count(*) from audit_log where table_name = 'report_settings' "
                            + "and actor_fingerprint = 'migration:V359_report_settings_retention_days'")) {
                rs.next();
                assertEquals(1, rs.getInt(1), "the seed is recorded with the migration as its source");
            }
        }
    }

    @Test
    void theServiceReadsTheStoredValueAndFallsBackToThirtyWhenTheRowIsGone() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("report_settings_service")) {
            Clock clock = Clock.fixed(Instant.parse("2026-12-05T09:00:00Z"), ZoneOffset.UTC);
            var service = new ReportSettingsService(new JooqReportSettingsRepository(tx(fixture)), clock);
            assertEquals(Duration.ofDays(30), service.retention());
            var result = service.update("actor-synthetic", Map.of("retention_days", 12));
            assertTrue(result.isOk());
            assertEquals(Duration.ofDays(12), service.retention());
            try (Connection db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', false), set_config('app.action_id', 'test', false)");
                st.execute("delete from report_settings");
            }
            var fresh = new ReportSettingsService(new JooqReportSettingsRepository(tx(fixture)), clock);
            assertEquals(Duration.ofDays(30), fresh.retention(), "no row: the default, never a failure");
        }
    }

    @Test
    void thePrunersOwnExpiryQueryHonoursEachFilesExpiryAfterTheSettingChanged() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("report_settings_pruner")) {
            JooqTransactionBoundary tx = tx(fixture);
            var repository = new JooqReportSettingsRepository(tx);
            // Eight days ago (relative to now): one report was generated while the setting said 7 days, another while it said 30.
            Instant created = Instant.now().minus(Duration.ofDays(8));
            Clock then = Clock.fixed(created, ZoneOffset.UTC);
            repository.writeRetentionDays("actor-synthetic", 7);
            Instant expiryUnder7 = created.plus(new ReportSettingsService(repository, then).retention());
            repository.writeRetentionDays("actor-synthetic", 30);
            Instant expiryUnder30 = created.plus(new ReportSettingsService(repository, then).retention());
            assertEquals(created.plus(Duration.ofDays(7)), expiryUnder7);
            assertEquals(created.plus(Duration.ofDays(30)), expiryUnder30);
            new AuditedTransactionBoundary(tx).inTransaction("actor-synthetic", "report_artefact_test", dsl -> {
                JooqBackupArtefactManifestRepository.insert(dsl, report("art-under-7", expiryUnder7));
                JooqBackupArtefactManifestRepository.insert(dsl, report("art-under-30", expiryUnder30));
                return null;
            });
            var expired = new JooqRetentionQueries(tx).expiredReports().stream().map(c -> c.artefactId()).toList();
            assertEquals(List.of("art-under-7"), expired, "pruned at 8 days under a 7-day setting, kept under a 30-day setting");
            // Lowering the setting now does not make the 30-day file expire: the query reads the file's own expiry.
            repository.writeRetentionDays("actor-synthetic", 1);
            assertEquals(List.of("art-under-7"), new JooqRetentionQueries(tx).expiredReports().stream().map(c -> c.artefactId()).toList());
        }
    }

    private static BackupArtefactManifestRecord report(String id, Instant expiresAt) {
        String sha = "a".repeat(64);
        return new BackupArtefactManifestRecord(id, ArtefactClass.REPORT_DEVICE_ID, Optional.empty(), ArtefactClass.REPORT,
                ArtefactClass.REPORT_VENDOR, Optional.empty(), "not_applicable", sha, 10, sha, 26, "key-synthetic",
                new byte[] {1, 2, 3}, ArtefactValidation.reachedWithoutRestore(ArtefactValidation.NOT_APPLICABLE),
                "report_30d", Optional.of(expiresAt), "nexus/platform_reports/" + id + "-" + UUID.randomUUID() + ".enc",
                Optional.empty());
    }
}
