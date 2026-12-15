package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.EventRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingQuery;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.IndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PendingChunk;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;

/**
 * The log detection engine's tables (V272) on PostgreSQL: the P1 switch is off by default, evidence rows are idempotent
 * per chunk, findings round trip with their pointers, an acknowledgement is audited with its note redacted, and no new
 * table has a column that could hold a log line. Synthetic values only.
 */
class LogDetectionRepositoryTest {
    private static final String HEX = "a".repeat(64);
    private static final String DEV = "dev-synthetic";
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);

    /** Every text column of the new tables is an id, a closed vocabulary word or a bounded token; a new one fails here. */
    private static final Set<String> TEXT_COLUMNS = Set.of(
            "log_detection_settings.settings_id", "log_detection_settings.updated_by",
            "log_index_state.chunk_id", "log_index_state.masking_rule_set", "log_index_state.marker_list_version",
            "log_index_state.device_id", "log_index_state.source_key", "log_index_state.job_id", "log_index_state.status",
            "log_event_count.event_id", "log_event_count.chunk_id", "log_event_count.device_id", "log_event_count.source_key",
            "log_event_count.marker_id", "log_event_count.key_token", "log_event_count.time_basis",
            "log_event_count_daily.device_id", "log_event_count_daily.source_key", "log_event_count_daily.marker_id",
            "log_event_count_daily.key_token", "log_event_count_daily.time_basis", "log_retention_state.table_name",
            "log_retention_state.outcome",
            "log_coverage.device_id", "log_coverage.source_key", "log_coverage.job_id", "log_coverage.state", "log_coverage.reason",
            "log_finding.finding_id", "log_finding.device_id", "log_finding.source_key", "log_finding.layer",
            "log_finding.rule_id", "log_finding.rule_version", "log_finding.kind", "log_finding.marker_id",
            "log_finding.key_token", "log_finding.time_basis", "log_finding.severity", "log_finding.severity_rule",
            "log_finding.provenance", "log_finding.incident_group", "log_finding.coverage_state",
            "log_finding.masking_rule_set", "log_finding.marker_list_version", "log_finding.config_version",
            "log_finding.review_state", "log_finding.review_by",
            "log_finding_action.action_id", "log_finding_action.finding_id", "log_finding_action.action",
            "log_finding_action.actor", "log_finding_action.note",
            // V273 (P2). Each is bounded by a CHECK in the migration: a closed set (phase, state, status, class, provenance,
            // segment, time_basis), an id pattern (catalog_version, template_id, marker_id, versions) or the closed-vocabulary
            // template character set with a length cap (template_text, match_form); none can hold a log line.
            "log_finding.phase", "log_finding.template_id", "log_finding.template_text", "log_finding.catalog_version",
            "log_finding.normaliser_version",
            "log_template_catalog.catalog_version", "log_template_catalog.state", "log_template_catalog.previous_version",
            "log_template_catalog.digest", "log_template_catalog.created_by", "log_template_catalog.frozen_by",
            "log_template.catalog_version", "log_template.template_id", "log_template.source_key", "log_template.template_text",
            "log_template.match_form", "log_template.marker_id", "log_template.template_class", "log_template.provenance",
            "log_template_device_window.catalog_version", "log_template_device_window.device_id",
            "log_template_device_window.source_key",
            "log_template_device_stat.catalog_version", "log_template_device_stat.device_id", "log_template_device_stat.source_key",
            "log_template_device_stat.template_id", "log_template_device_stat.segment",
            "log_template_index_state.chunk_id", "log_template_index_state.catalog_version",
            "log_template_index_state.masking_rule_set", "log_template_index_state.normaliser_version",
            "log_template_index_state.device_id", "log_template_index_state.source_key", "log_template_index_state.job_id",
            "log_template_index_state.status",
            "log_template_count.count_id", "log_template_count.chunk_id", "log_template_count.catalog_version",
            "log_template_count.device_id", "log_template_count.source_key", "log_template_count.template_id",
            "log_template_count.time_basis", "log_template_count.marker_id",
            "log_provisional_template.template_id", "log_provisional_template.source_key",
            "log_provisional_template.template_text");
    private static final Set<String> TABLES = Set.of("log_detection_settings", "log_index_state", "log_event_count", "log_coverage",
            "log_finding", "log_finding_action", "log_template_catalog", "log_template", "log_template_device_window",
            "log_template_device_stat", "log_template_index_state", "log_template_count", "log_provisional_template", "log_event_count_daily", "log_retention_state");

    @Test
    void noNewTableHasAColumnThatCouldHoldALogLine() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_schema")) {
            fixture.runFlyway();
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select table_name, column_name, data_type from information_schema.columns "
                            + "where table_schema = 'public' and table_name like 'log\\_%' order by 1, 2")) {
                List<String> unexpected = new ArrayList<>();
                int seenTables = 0;
                String last = "";
                while (rs.next()) {
                    String table = rs.getString(1);
                    String column = rs.getString(2);
                    if (!TABLES.contains(table)) continue;
                    if (!table.equals(last)) {
                        seenTables++;
                        last = table;
                    }
                    String type = rs.getString(3);
                    if ((type.equals("text") || type.contains("char")) && !TEXT_COLUMNS.contains(table + "." + column)) {
                        unexpected.add(table + "." + column);
                    }
                    assertFalse(column.matches("line|text|raw|message|body|content|excerpt|snippet|payload|raw_line|log_line"),
                            "a column named like log text: " + table + "." + column);
                }
                assertEquals(TABLES.size(), seenTables);
                assertEquals(List.of(), unexpected, "a text column outside the reviewed closed-vocabulary list");
            }
        }
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V272__log_detection_p1.sql"));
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
    void theSwitchIsOffByDefaultAndTheWriteIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_settings")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertFalse(repository.settings().enabled());
            var written = repository.writeSettings("actor-synthetic", true, null);
            assertTrue(written.enabled());
            assertTrue(repository.settings().enabled());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-synthetic' and action_id = 'log_detection_settings_write'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1);
            }
        }
    }

    @Test
    void theCriticalNotificationSwitchIsOffByDefaultKeepsItsValueAcrossOtherWritesAndItsChangeIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_notify_critical")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertFalse(repository.settings().notifyCritical(), "V337: off by default");
            var on = repository.writeSettings("actor-notify", true, null, false, true);
            assertTrue(on.notifyCritical());
            // The older write shapes (P1 switch, P1 and P2 switches) do not move it.
            assertTrue(repository.writeSettings("actor-notify", true, null).notifyCritical());
            assertTrue(repository.writeSettings("actor-notify", true, null, true).notifyCritical());
            assertFalse(repository.writeSettings("actor-notify", true, null, true, false).notifyCritical());
            assertTrue(repository.settings().p2Enabled(), "the notification write keeps the P2 switch");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-notify' and action_id = 'log_detection_settings_write' "
                            + "and after_state ? 'notify_critical' and (after_state->>'notify_critical') = 'true'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the change of the switch is an audit row");
            }
        }
    }

    @Test
    void theTuningNumbersDefaultToTheContractWriteOnlyThemselvesAndEveryChangeIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_tuning")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500), repository.settings().tuning(), "V340: the contract defaults");
            repository.writeSettings("actor-tuning", true, null, true, true);
            var written = repository.writeTuning("actor-tuning", new LogDetectionRepository.Tuning(2, 2, 8, 40, 1, 500));
            assertEquals(new LogDetectionRepository.Tuning(2, 2, 8, 40, 1, 500), written.tuning());
            assertEquals(new LogDetectionRepository.Tuning(2, 2, 8, 40, 1, 500), repository.settings().tuning());
            assertTrue(written.enabled() && written.p2Enabled() && written.notifyCritical(), "the tuning write keeps the switches");
            // The switch writes keep the tuning numbers.
            repository.writeSettings("actor-tuning", false, null, false, false);
            assertEquals(new LogDetectionRepository.Tuning(2, 2, 8, 40, 1, 500), repository.settings().tuning());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-tuning' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'fleet_finding_min_devices') = '2' and (after_state->>'budget_fleet_day') = '40'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the change of the tuning numbers is an audit row");
            }
        }
    }

    @Test
    void theFleetFindingSpreadDefaultsToOneDayIsBoundedAuditedByNameAndItsMigrationRunsTwice() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__log_fleet_finding_spread_setting.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.create("log_fleet_finding_spread")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(1, repository.settings().tuning().fleetFindingSpreadDays(), "the shipped reading, 24 hours, is the default");
            assertFalse(repository.settings().tuning().fleetRuleIsOperatorSet());
            var written = repository.writeTuning("actor-spread", new LogDetectionRepository.Tuning(3, 1, 5, 20, 4, 500));
            assertEquals(4, written.tuning().fleetFindingSpreadDays());
            assertTrue(written.tuning().fleetSpreadIsOperatorSet());
            assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-spread", new LogDetectionRepository.Tuning(3, 1, 5, 20, 0, 500)));
            assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-spread", new LogDetectionRepository.Tuning(3, 1, 5, 20, 8, 500)));
            assertEquals(4, repository.settings().tuning().fleetFindingSpreadDays(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-spread' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'fleet_finding_spread_days') = '4'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the audit row names the new column with the stored number");
            }
            // the dry run: the migration file twice inside one rolled-back transaction changes nothing
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rs = st.executeQuery("select count(*) from information_schema.columns where table_name = 'log_detection_settings' "
                        + "and column_name = 'fleet_finding_spread_days'")) {
                    rs.next();
                    assertEquals(1, rs.getInt(1), "the column is not duplicated by a second run");
                }
                db.rollback();
            }
            assertEquals(4, repository.settings().tuning().fleetFindingSpreadDays(), "the rolled-back dry run left the stored number");
        }
    }

    @Test
    void theUnparsedShareDefaultsToFiveHundredBasisPointsIsBoundedAuditedByNameAndItsMigrationRunsTwice() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__log_unparsed_share_setting.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.create("log_unparsed_share")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(500, repository.settings().tuning().unparsedShareBp(), "the shipped 5 % is the default");
            assertFalse(repository.settings().tuning().unparsedShareIsOperatorSet());
            assertEquals(0.05, repository.settings().tuning().unparsedShareLimit(), 0.0);
            var written = repository.writeTuning("actor-unparsed", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 300));
            assertEquals(300, written.tuning().unparsedShareBp());
            assertTrue(written.tuning().unparsedShareIsOperatorSet());
            for (int bad : new int[] {99, 0, 5001, -1}) {
                assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-unparsed", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, bad)),
                        "value " + bad);
            }
            for (int edge : new int[] {100, 5000}) {
                assertEquals(edge, repository.writeTuning("actor-unparsed", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, edge)).tuning().unparsedShareBp());
            }
            repository.writeTuning("actor-unparsed", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 300));
            assertEquals(300, repository.settings().tuning().unparsedShareBp(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-unparsed' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'unparsed_share_bp') = '300'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the audit row names the new column with the stored number");
            }
            // the dry run: the migration file twice inside one rolled-back transaction changes nothing
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rs = st.executeQuery("select count(*) from information_schema.columns where table_name = 'log_detection_settings' "
                        + "and column_name = 'unparsed_share_bp'")) {
                    rs.next();
                    assertEquals(1, rs.getInt(1), "the column is not duplicated by a second run");
                }
                db.rollback();
            }
            assertEquals(300, repository.settings().tuning().unparsedShareBp(), "the rolled-back dry run left the stored number");
        }
    }

    @Test
    void theCardThresholdsDefaultToTenAndThreeAreBoundedAuditedByNameAndTheirMigrationRunsTwice() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__log_card_threshold_settings.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.create("log_card_thresholds")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(10, repository.settings().tuning().cardCeThreshold(), "the shipped 10 is the default");
            assertEquals(3, repository.settings().tuning().cardIoErrorThreshold(), "the shipped 3 is the default");
            assertFalse(repository.settings().tuning().cardThresholdIsOperatorSet());
            var written = repository.writeTuning("actor-card", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 5, 2));
            assertEquals(5, written.tuning().cardCeThreshold());
            assertEquals(2, written.tuning().cardIoErrorThreshold());
            assertTrue(written.tuning().cardThresholdIsOperatorSet());
            for (int bad : new int[] {1, 0, 1001, -1}) {
                assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-card", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, bad, 2)),
                        "ce " + bad);
            }
            for (int bad : new int[] {0, 101, -1}) {
                assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-card", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 5, bad)),
                        "io " + bad);
            }
            for (int[] edge : new int[][] {{2, 1}, {1000, 100}}) {
                var t = repository.writeTuning("actor-card", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, edge[0], edge[1])).tuning();
                assertEquals(edge[0], t.cardCeThreshold());
                assertEquals(edge[1], t.cardIoErrorThreshold());
            }
            repository.writeTuning("actor-card", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 5, 2));
            assertEquals(5, repository.settings().tuning().cardCeThreshold(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-card' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'card_ce_threshold') = '5' and (after_state->>'card_io_error_threshold') = '2'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the audit row names both new columns with the stored numbers");
            }
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rs = st.executeQuery("select count(*) from information_schema.columns where table_name = 'log_detection_settings' "
                        + "and column_name in ('card_ce_threshold', 'card_io_error_threshold')")) {
                    rs.next();
                    assertEquals(2, rs.getInt(1), "the columns are not duplicated by a second run");
                }
                db.rollback();
            }
            assertEquals(5, repository.settings().tuning().cardCeThreshold(), "the rolled-back dry run left the stored number");
        }
    }

    @Test
    void theIncidentGapDefaultsToTenIsBoundedAuditedByNameAndItsMigrationRunsTwice() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__log_incident_gap_setting.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.create("log_incident_gap")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(10, repository.settings().tuning().incidentGapMinutes(), "the shipped 10 minutes is the default");
            assertEquals(java.time.Duration.ofMinutes(10), repository.settings().tuning().incidentGap());
            assertFalse(repository.settings().tuning().incidentGapIsOperatorSet());
            var written = repository.writeTuning("actor-gap", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, 15));
            assertEquals(15, written.tuning().incidentGapMinutes());
            assertTrue(written.tuning().incidentGapIsOperatorSet());
            for (int bad : new int[] {0, 241, -1}) {
                assertThrows(RuntimeException.class,
                        () -> repository.writeTuning("actor-gap", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, bad)),
                        "gap " + bad);
            }
            for (int edge : new int[] {1, 240}) {
                assertEquals(edge, repository.writeTuning("actor-gap",
                        new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, edge)).tuning().incidentGapMinutes());
            }
            repository.writeTuning("actor-gap", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, 15));
            assertEquals(15, repository.settings().tuning().incidentGapMinutes(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-gap' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'incident_gap_minutes') = '15'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the audit row names the new column with the stored number");
            }
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rs = st.executeQuery("select count(*) from information_schema.columns where table_name = 'log_detection_settings' "
                        + "and column_name = 'incident_gap_minutes'")) {
                    rs.next();
                    assertEquals(1, rs.getInt(1), "the column is not duplicated by a second run");
                }
                db.rollback();
            }
            assertEquals(15, repository.settings().tuning().incidentGapMinutes(), "the rolled-back dry run left the stored number");
        }
    }

    @Test
    void theExpectedWindowDefaultsToThirtyIsBoundedAuditedByNameAndItsMigrationRunsTwice() throws Exception {
        Path migration;
        try (Stream<Path> files = Files.list(Path.of("..", "service", "src", "main", "resources", "db", "migration"))) {
            migration = files.filter(p -> p.getFileName().toString().endsWith("__log_expected_window_setting.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = Files.readString(migration);
        try (var fixture = Ui2PostgresFixture.create("log_expected_window")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(30, repository.settings().tuning().expectedWindowMinutes(), "the shipped 30 minutes is the default");
            assertEquals(java.time.Duration.ofMinutes(30), repository.settings().tuning().expectedWindow());
            assertFalse(repository.settings().tuning().expectedWindowIsOperatorSet());
            var written = repository.writeTuning("actor-window", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, 10, 60));
            assertEquals(60, written.tuning().expectedWindowMinutes());
            assertEquals(10, written.tuning().incidentGapMinutes(), "the incident gap is a separate column");
            assertTrue(written.tuning().expectedWindowIsOperatorSet());
            for (int bad : new int[] {0, 241, -1}) {
                assertThrows(RuntimeException.class,
                        () -> repository.writeTuning("actor-window", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, 10, bad)),
                        "window " + bad);
            }
            for (int edge : new int[] {1, 240}) {
                assertEquals(edge, repository.writeTuning("actor-window",
                        new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, 10, edge)).tuning().expectedWindowMinutes());
            }
            repository.writeTuning("actor-window", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 10, 3, 10, 60));
            assertEquals(60, repository.settings().tuning().expectedWindowMinutes(), "a refused write changes nothing");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-window' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'expected_window_minutes') = '60'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the audit row names the new column with the stored number");
            }
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                try (ResultSet rs = st.executeQuery("select count(*) from information_schema.columns where table_name = 'log_detection_settings' "
                        + "and column_name = 'expected_window_minutes'")) {
                    rs.next();
                    assertEquals(1, rs.getInt(1), "the column is not duplicated by a second run");
                }
                db.rollback();
            }
            assertEquals(60, repository.settings().tuning().expectedWindowMinutes(), "the rolled-back dry run left the stored number");
        }
    }

    @Test
    void theTuningColumnsRefuseValuesOutsideTheirRangeAndAMedianAboveTheP95() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_tuning_checks")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            int[][] edges = {{2, 50}, {1, 20}, {1, 50}, {1, 500}, {1, 7}};
            for (int column = 0; column < edges.length; column++) {
                for (int value : new int[] {edges[column][0] - 1, edges[column][1] + 1}) {
                    int[] numbers = {3, 1, 5, 20, 1};
                    numbers[column] = value;
                    var tuning = new LogDetectionRepository.Tuning(numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], 500);
                    assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-check", tuning), "column " + column + " value " + value);
                }
                for (int value : new int[] {edges[column][0], edges[column][1]}) {
                    int[] numbers = {3, 1, 50, 20, 1};
                    numbers[column] = value;
                    repository.writeTuning("actor-check", new LogDetectionRepository.Tuning(numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], 500));
                    assertEquals(value, new int[] {repository.settings().tuning().fleetFindingMinDevices(),
                            repository.settings().tuning().budgetMedianDeviceWeek(), repository.settings().tuning().budgetP95DeviceWeek(),
                            repository.settings().tuning().budgetFleetDay(),
                            repository.settings().tuning().fleetFindingSpreadDays()}[column]);
                }
            }
            repository.writeTuning("actor-check", new LogDetectionRepository.Tuning(3, 5, 5, 20, 1, 500));
            assertThrows(RuntimeException.class, () -> repository.writeTuning("actor-check", new LogDetectionRepository.Tuning(3, 6, 5, 20, 1, 500)),
                    "median above p95");
            assertEquals(new LogDetectionRepository.Tuning(3, 5, 5, 20, 1, 500), repository.settings().tuning(), "a refused write changes nothing");
        }
    }

    @Test
    void theRetentionAgesDefaultToTheOldConstantsWriteOnlyThemselvesAndEveryChangeIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_retention")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(new LogDetectionRepository.Retention(30, 180), repository.settings().retention(),
                    "V356: the defaults equal the compiled constants of the retention pass");
            repository.writeSettings("actor-retention", true, null, true, true);
            repository.writeTuning("actor-retention", new LogDetectionRepository.Tuning(2, 2, 8, 40, 1, 500));
            var written = repository.writeRetention("actor-retention", new LogDetectionRepository.Retention(45, 365));
            assertEquals(new LogDetectionRepository.Retention(45, 365), written.retention());
            assertEquals(new LogDetectionRepository.Retention(45, 365), repository.settings().retention());
            assertTrue(written.enabled() && written.p2Enabled() && written.notifyCritical(), "the retention write keeps the switches");
            assertEquals(new LogDetectionRepository.Tuning(2, 2, 8, 40, 1, 500), written.tuning(), "and the tuning numbers");
            // The switch and tuning writes keep the retention ages.
            repository.writeSettings("actor-retention", false, null, false, false);
            repository.writeTuning("actor-retention", new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500));
            assertEquals(new LogDetectionRepository.Retention(45, 365), repository.settings().retention());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_detection_settings' "
                            + "and actor_fingerprint = 'actor-retention' and action_id = 'log_detection_settings_write' "
                            + "and (after_state->>'retention_event_count_days') = '45' and (after_state->>'retention_keep_days') = '365'")) {
                rs.next();
                assertTrue(rs.getInt(1) >= 1, "the change of the retention ages is an audit row");
            }
        }
    }

    @Test
    void theRetentionColumnsRefuseValuesOutsideTheirRangeAndARollUpAgeAboveTheKeepAge() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_retention_checks")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (int[] bad : new int[][] {{13, 180}, {91, 180}, {30, 89}, {30, 731}, {0, 180}, {30, 0}}) {
                assertThrows(RuntimeException.class,
                        () -> repository.writeRetention("actor-check", new LogDetectionRepository.Retention(bad[0], bad[1])), bad[0] + "/" + bad[1]);
            }
            for (int[] edge : new int[][] {{14, 90}, {90, 730}, {90, 90}, {14, 730}}) {
                repository.writeRetention("actor-check", new LogDetectionRepository.Retention(edge[0], edge[1]));
                assertEquals(new LogDetectionRepository.Retention(edge[0], edge[1]), repository.settings().retention());
            }
            // The table-level order rule holds even where the column ranges would allow the pair: lift the column range inside a
            // transaction that is rolled back, then break the order directly on the row.
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-check', true), set_config('app.action_id', "
                        + "'log_detection_settings_write', true)");
                st.execute("alter table log_detection_settings drop constraint log_detection_settings_retention_event_count_days_check");
                st.execute("alter table log_detection_settings drop constraint log_detection_settings_retention_keep_days_check");
                assertThrows(java.sql.SQLException.class, () -> st.execute("update log_detection_settings set "
                        + "retention_event_count_days = 120, retention_keep_days = 100 where settings_id = 'default'"));
                db.rollback();
            }
            assertEquals(new LogDetectionRepository.Retention(14, 730), repository.settings().retention(), "a refused write changes nothing");
        }
    }

    @Test
    void findingsOfMarkersReadsLayerARowsOfTheNamedMarkersFromTheDayOnNewestDayFirst() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_markers_read")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.upsertFinding(finding("a".repeat(32), "fs.readonly", "ATTENTION"));
            repository.upsertFinding(finding("b".repeat(32), "io.error", "ATTENTION"));
            repository.upsertFinding(finding("c".repeat(32), "kern.panic", "ATTENTION"));
            var rows = repository.findingsOfMarkers(List.of("fs.readonly", "io.error"), DAY, 1000, 0);
            assertEquals(List.of("a".repeat(32), "b".repeat(32)), rows.stream().map(FindingRow::findingId).toList());
            assertTrue(repository.findingsOfMarkers(List.of("fs.readonly"), DAY.plusDays(1), 1000, 0).isEmpty());
            assertEquals(1, repository.findingsOfMarkers(List.of("fs.readonly", "io.error"), DAY, 1000, 1).size());
            assertTrue(repository.findingsOfMarkers(List.of(), DAY, 1000, 0).isEmpty());
        }
    }

    @Test
    void bootAnchorsAreTheDistinctKernBootTimesOfThisDeviceFromTheDayOnNewestKept() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_boot_anchors")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            LocalDate since = LocalDate.of(2026, 11, 20);
            // c1: this device. A boot, a second row at the same second (another source), a late boot of the last second of a day,
            // a boot before the window, another marker, and the first second of the window day itself.
            repository.replaceChunkIndex(new IndexState("c1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-1", DAY, "INDEXED", 10, 5, 0),
                    List.of(event("b1", "c1", "kern.boot", "", "2026-11-23T23:59:59", 1, "2026-11-23T23:59:59", "2026-11-23T23:59:59"),
                            event("b2", "c1", "kern.boot", "", "2026-11-21T04:10:00", 1, "2026-11-21T04:10:00", "2026-11-21T04:10:00"),
                            event("b3", "c1", "kern.boot", "", "2026-11-20T00:00:00", 1, "2026-11-20T00:00:00", "2026-11-20T00:00:00"),
                            event("b4", "c1", "kern.boot", "", "2026-11-19T23:59:59", 1, "2026-11-19T23:59:59", "2026-11-19T23:59:59"),
                            event("m1", "c1", "hw.mce", "", "2026-11-22T01:00:00", 1, "2026-11-22T01:00:00", "2026-11-22T01:00:00")));
            repository.replaceChunkIndex(new IndexState("c2", "logmask-v8", "markers-p1-1", DEV, "cp_audit", "job-2", DAY, "INDEXED", 10, 5, 0),
                    List.of(new EventRow("b5", "c2", DEV, "cp_audit", "kern.boot", "", LocalDateTime.parse("2026-11-21T04:10:00"), 0.1, 1,
                            LocalDateTime.parse("2026-11-21T04:10:00"), LocalDateTime.parse("2026-11-21T04:10:00"), List.of(new Pointer("c2", 1, 2)))));
            repository.replaceChunkIndex(new IndexState("c3", "logmask-v8", "markers-p1-1", "dev-other", "cp_messages", "job-3", DAY, "INDEXED", 10, 5, 0),
                    List.of(new EventRow("o1", "c3", "dev-other", "cp_messages", "kern.boot", "", LocalDateTime.parse("2026-11-22T05:00:00"), 0.1, 1,
                            LocalDateTime.parse("2026-11-22T05:00:00"), LocalDateTime.parse("2026-11-22T05:00:00"), List.of(new Pointer("c3", 1, 2)))));
            assertEquals(List.of(LocalDateTime.parse("2026-11-20T00:00:00"), LocalDateTime.parse("2026-11-21T04:10:00"),
                    LocalDateTime.parse("2026-11-23T23:59:59")), repository.bootAnchors(DEV, since));
            assertEquals(List.of(LocalDateTime.parse("2026-11-22T05:00:00")), repository.bootAnchors("dev-other", since));
            assertEquals(List.of(), repository.bootAnchors("dev-none", since));
            assertEquals(4, repository.bootAnchors(DEV, since.minusDays(1)).size(), "sinceDay is honoured");
            assertEquals(List.of(LocalDateTime.parse("2026-11-23T23:59:59")), repository.bootAnchors(DEV, LocalDate.of(2026, 11, 23)));
        }
    }

    @Test
    void bootAnchorsAreCappedAtTwoHundredKeepingTheNewestInAscendingOrder() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_boot_anchor_cap")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            LocalDateTime first = LocalDateTime.parse("2026-11-20T00:00:00");
            List<EventRow> rows = new ArrayList<>();
            for (int i = 0; i < 205; i++) {
                String at = first.plusSeconds(i).toString();
                rows.add(event("b" + i, "c1", "kern.boot", "", at, 1, at, at));
            }
            repository.replaceChunkIndex(new IndexState("c1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-1", DAY, "INDEXED", 205, 205, 0), rows);
            var anchors = repository.bootAnchors(DEV, LocalDate.of(2026, 11, 20));
            assertEquals(200, anchors.size());
            assertEquals(first.plusSeconds(5), anchors.get(0), "the five oldest are dropped");
            assertEquals(first.plusSeconds(204), anchors.get(199));
            assertEquals(anchors.stream().sorted().toList(), anchors);
        }
    }

    @Test
    void evidenceRowsAreIdempotentPerChunkAndAggregateOverTheDay() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_events")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var state = new IndexState("c1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-1", DAY, "INDEXED", 100, 47, 0);
            String slot = "CPU_SrcID#1_MC#0_Chan#2_DIMM#0";
            var rows = List.of(
                    event("e1", "c1", "hw.edac.ce", slot, "2026-11-24T00:00:00", 10, "2026-11-24T00:30:00", "2026-11-24T00:54:00"),
                    event("e2", "c1", "hw.edac.ce", slot, "2026-11-24T01:00:00", 35, "2026-11-24T01:00:10", "2026-11-24T01:59:00"));
            repository.replaceChunkIndex(state, rows);
            repository.replaceChunkIndex(state, rows); // re-index: same rows, no duplicates
            var evidence = repository.dayEvidence(DEV, DAY);
            assertEquals(1, evidence.size());
            assertEquals(45, evidence.get(0).lineCount());
            assertEquals(35, evidence.get(0).peakBucketCount());
            assertEquals(slot, evidence.get(0).keyToken());
            assertEquals(LocalDateTime.parse("2026-11-24T00:30:00"), evidence.get(0).firstLineTime());
            assertEquals(LocalDateTime.parse("2026-11-24T01:59:00"), evidence.get(0).lastLineTime());
            assertEquals(1, evidence.get(0).pointers().size() > 0 ? 1 : 0);
            assertEquals(List.of(DAY), repository.daysOfJob(DEV, "job-1"));
            assertEquals(1, repository.historyDays(DEV, "cp_messages"));
            assertEquals(1, repository.prevalence("cp_messages", "hw.edac.ce", DAY));
            assertEquals(0, repository.prevalence("cp_messages", "hw.mce", DAY));
        }
    }

    @Test
    void baselineCountsUsableDaysAndSkipsDaysWithAGap() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_baseline")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (int i = 1; i <= 10; i++) {
                LocalDate d = DAY.minusDays(i);
                repository.replaceChunkIndex(new IndexState("b" + i, "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-b" + i, d,
                        "INDEXED", 10, 1, 0), i % 2 == 0 ? List.of() : List.of(
                        event("be" + i, "b" + i, "kern.oops", "", d + "T10:00:00", 2, d + "T10:00:00", d + "T10:00:30")));
            }
            var baseline = repository.baseline(DEV, "cp_messages", "kern.oops", DAY);
            assertEquals(10, baseline.usableDays());
            assertEquals(5, baseline.presenceDays());
            assertEquals(10, baseline.dayCounts().size());
            try (var db = fixture.migrateConnection()) {
                audited(db, "insert into system_log_gap(gap_id, device_id, source_key, job_id, kind, created_at) values "
                        + "('gap1', '" + DEV + "', 'cp_messages', 'job-b1', 'ROTATED_AWAY', timestamptz '" + DAY.minusDays(1)
                        + " 12:00:00+03')");
            }
            assertEquals(9, repository.baseline(DEV, "cp_messages", "kern.oops", DAY).usableDays(), "a day with a gap record is not usable");
        }
    }

    @Test
    void aFindingRoundTripsWithItsPointersAndAnAcknowledgementIsAuditedWithTheNoteRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_findings")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String id = "0123456789abcdef0123456789abcdef";
            repository.upsertFinding(finding(id, "hw.edac.ce", "ATTENTION"));
            var read = repository.finding(id).orElseThrow();
            assertEquals("ATTENTION", read.severity());
            assertEquals(45, read.eventCount());
            assertEquals(List.of("HISTORY_UNDER_7_DAYS"), read.labels());
            assertEquals(List.of(new Pointer("c1", 120, 160), new Pointer("c1", 400, 161)), read.pointers());
            assertEquals("OPEN", read.reviewState());

            var acked = repository.acknowledge("actor-synthetic", id, "known DIMM, case open").orElseThrow();
            assertEquals("ACKNOWLEDGED", acked.reviewState());
            assertTrue(repository.acknowledge("actor-synthetic", "ffffffffffffffffffffffffffffffff", null).isEmpty());
            assertEquals(1, repository.findings(new FindingQuery(DEV, null, "ACKNOWLEDGED", DAY.minusDays(1), 10)).size());

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select after_state::text from audit_log where table_name = 'log_finding_action' "
                            + "and operation = 'INSERT' and action_id = 'log_finding_acknowledge'")) {
                assertTrue(rs.next(), "the acknowledgement is audited");
                assertFalse(rs.getString(1).contains("known DIMM"), "operator free text never reaches the audit log in clear");
            }
        }
    }

    @Test
    void theNewestAcknowledgeRowOfEachFindingIsReadInOneQueryAndAReopenRowIsNotOne() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_latest_ack")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String twice = "0123456789abcdef0123456789abcdef";
            String once = "1123456789abcdef0123456789abcdef";
            String never = "2123456789abcdef0123456789abcdef";
            repository.upsertFinding(finding(twice, "hw.edac.ce", "ATTENTION"));
            repository.upsertFinding(finding(once, "hw.mce", "CRITICAL"));
            repository.upsertFinding(finding(never, "kern.oops", "ATTENTION"));
            repository.acknowledge("actor-synthetic-1", twice, "first note");
            repository.reopenFinding("system:log-detection", finding(twice, "hw.edac.ce", "CRITICAL"), "score doubled");
            repository.acknowledge("actor-synthetic-2", twice, "second note");
            repository.acknowledge("actor-synthetic-1", once, null);

            var rows = repository.latestAcknowledgements(List.of(twice, once, never));
            assertEquals(Set.of(twice, once), rows.keySet(), "a finding never acknowledged is absent");
            assertEquals("actor-synthetic-2", rows.get(twice).actor());
            assertEquals("second note", rows.get(twice).note(), "the newest ACKNOWLEDGE row wins; the REOPEN row is never read");
            assertTrue(rows.get(twice).at() != null);
            assertEquals("actor-synthetic-1", rows.get(once).actor());
            assertNull(rows.get(once).note(), "no note written reads as null");
            assertEquals(Map.of(), repository.latestAcknowledgements(List.of()));
            assertThrows(IllegalArgumentException.class, () -> repository.latestAcknowledgements(List.of("x'; drop table log_finding;--")));
        }
    }

    @Test
    void aReopenIsAnAuditedSystemActionAndTheFindingListPagesWithATotalOrder() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_reopen")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String id = "0123456789abcdef0123456789abcdef";
            repository.upsertFinding(finding(id, "hw.edac.ce", "INFO"));
            repository.acknowledge("actor-synthetic", id, "known");
            repository.reopenFinding("system:log-detection", finding(id, "hw.edac.ce", "ATTENTION"), "severity rose from INFO to ATTENTION");
            var read = repository.finding(id).orElseThrow();
            assertEquals("OPEN", read.reviewState());
            assertEquals("ATTENTION", read.severity());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from log_finding_action where finding_id = '" + id
                            + "' and action = 'REOPEN' and actor = 'system:log-detection'")) {
                assertTrue(rs.next());
                assertEquals(1, rs.getInt(1), "the reopen is recorded in log_finding_action");
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_finding_action' "
                            + "and operation = 'INSERT' and action_id = 'log_finding_reopen'")) {
                assertTrue(rs.next());
                assertEquals(1, rs.getInt(1), "the reopen is audited");
            }

            for (int i = 1; i <= 5; i++) {
                // Distinct (device, marker, key, day) per finding: log_finding_unique allows one finding per key and day.
                repository.upsertFinding(finding(String.format("%032x", i), "kern.oops." + i, "ATTENTION"));
            }
            List<String> all = new ArrayList<>();
            for (int offset = 0; offset < 6; offset += 2) {
                for (var f : repository.findings(new FindingQuery(null, null, null, null, 2, offset))) all.add(f.findingId());
            }
            assertEquals(6, all.size());
            assertEquals(6, new java.util.HashSet<>(all).size(), "pages do not overlap or skip");

            // The grouped severity count follows the same filters as the list and ignores limit and offset.
            for (FindingQuery q : List.of(new FindingQuery(null, null, null, null, 2, 4), new FindingQuery(DEV, null, null, DAY.minusDays(1), 1),
                    new FindingQuery(DEV, "ATTENTION", null, null, 1), new FindingQuery(null, null, "OPEN", null, 1),
                    new FindingQuery(null, "CRITICAL", null, null, 1))) {
                var all6 = repository.findings(new FindingQuery(q.deviceId(), q.severity(), q.reviewState(), q.sinceDay(), 1000));
                var expected = new java.util.TreeMap<String, Integer>();
                for (var f : all6) expected.merge(f.severity(), 1, Integer::sum);
                assertEquals(expected, new java.util.TreeMap<>(repository.findingSeverityCounts(q)), "the count equals the list the same filters select, whatever the limit");
            }
            assertEquals(6, repository.findingSeverityCounts(new FindingQuery(null, null, null, null, 1)).values().stream().mapToInt(Integer::intValue).sum());
            assertTrue(repository.findingSeverityCounts(new FindingQuery(null, "CRITICAL", null, null, 1)).isEmpty(), "a severity without findings is not a key");
        }
    }

    @Test
    void anAcknowledgementBetweenTheEnginesReadAndItsUpsertIsNotOverwrittenAndOnlyAReopenClearsIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_ack_race")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String id = "0123456789abcdef0123456789abcdef";
            repository.upsertFinding(finding(id, "hw.edac.ce", "ATTENTION"));
            FindingRow readByEngine = repository.finding(id).orElseThrow(); // the engine reads the finding: OPEN
            assertEquals("OPEN", readByEngine.reviewState());
            repository.acknowledge("actor-synthetic", id, "known DIMM"); // the operator acknowledges in between
            repository.upsertFinding(withEventCount(readByEngine, 60)); // the engine stores what it built from its read

            var after = repository.finding(id).orElseThrow();
            assertEquals(60, after.eventCount(), "the evidence part is updated");
            assertEquals("ACKNOWLEDGED", after.reviewState(), "the upsert never writes the review columns");
            assertEquals("actor-synthetic", after.reviewBy());
            assertTrue(after.reviewAt() != null);

            repository.reopenFinding("system:log-detection", finding(id, "hw.edac.ce", "CRITICAL"), "severity rose from ATTENTION to CRITICAL");
            var reopened = repository.finding(id).orElseThrow();
            assertEquals("OPEN", reopened.reviewState(), "a reopen is the one engine path that changes the review");
            assertEquals(null, reopened.reviewBy());
            assertEquals(null, reopened.reviewAt());
            assertEquals("CRITICAL", reopened.severity());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select action from log_finding_action where finding_id = '" + id
                            + "' order by created_at, action")) {
                List<String> actions = new ArrayList<>();
                while (rs.next()) actions.add(rs.getString(1));
                assertEquals(List.of("ACKNOWLEDGE", "REOPEN"), actions, "the action log and the review state agree");
            }
        }
    }

    @Test
    void anEvaluationFailureMarksTheWindowsOfThatDeviceDayAndListsThemForTheNextPass() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_eval_failed")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.replaceChunkIndex(new IndexState("f1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-f1", DAY,
                    "INDEXED", 5, 1, 0), List.of(event("fe1", "f1", "kern.oops", "", DAY + "T10:00:00", 1, DAY + "T10:00:00",
                            DAY + "T10:00:00")));
            repository.replaceChunkIndex(new IndexState("f2", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-f2",
                    DAY.minusDays(1), "INDEXED", 5, 1, 0), List.of(event("fe2", "f2", "kern.oops", "", DAY.minusDays(1) + "T10:00:00",
                            1, DAY.minusDays(1) + "T10:00:00", DAY.minusDays(1) + "T10:00:00")));
            var coverage = new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow(
                    DEV, "cp_messages", "job-f1", DAY, "EVALUATED", "LAYER_A_ONLY", 20);
            repository.upsertCoverage(coverage);
            repository.upsertCoverage(new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow(
                    DEV, "cp_messages", "job-f2", DAY.minusDays(1), "EVALUATED", "LAYER_A_ONLY", 20));
            assertTrue(repository.failedEvaluations(10).isEmpty());

            assertEquals(1, repository.markEvaluationFailed(DEV, DAY), "only the window that feeds the failed day");
            var failed = repository.failedEvaluations(10);
            assertEquals(1, failed.size());
            assertEquals("job-f1", failed.get(0).jobId());
            assertEquals("EVALUATION_FAILED", failed.get(0).state());
            assertEquals("EVALUATION_FAILED", failed.get(0).reason());
            assertEquals(0, repository.cohortSize("cp_messages", DAY), "a failed window is not in the evaluable cohort");
            assertEquals(1, repository.markEvaluationFailed(null, DAY.minusDays(1)), "null device: every device of the day");

            repository.upsertCoverage(coverage); // the next pass writes the window again and evaluates the day
            assertEquals(List.of("job-f2"), repository.failedEvaluations(10).stream().map(c -> c.jobId()).toList());
        }
    }

    @Test
    void theExpectedWindowLabelIsAcceptedAndAnUnknownLabelIsStillRefused() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_expected_window_label")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String id = "00000000000000000000000000000e01";
            repository.upsertFinding(withLabels(finding(id, "hw.edac.ce", "INFO"), List.of("HA_ROLE_UNKNOWN", "EXPECTED_WINDOW")));
            assertEquals(List.of("HA_ROLE_UNKNOWN", "EXPECTED_WINDOW"), repository.finding(id).orElseThrow().labels());
            assertThrows(RuntimeException.class, () -> repository.upsertFinding(
                    withLabels(finding("00000000000000000000000000000e02", "hw.edac.ce", "INFO"), List.of("EXPECTED_WINDOW_X"))));
            assertThrows(RuntimeException.class, () -> repository.upsertFinding(
                    withLabels(finding("00000000000000000000000000000e03", "hw.edac.ce", "INFO"), List.of("UPGRADE_NOVELTY"))));
        }
    }

    @Test
    void failoverWindowsAreTheFailoverRunsOfTheAskedDevicesOnly() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_failover_windows")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            try (var db = fixture.migrateConnection()) {
                for (String a : List.of("ap-1", "ap-2", "ap-3", "ap-4", "ap-5")) {
                    audited(db, "insert into failover_approval(approval_id, cluster_ref, vs_id, window_from, window_until, reason, "
                            + "approved_by, vendor) values ('" + a + "', 'cl-" + a + "', null, timestamptz '2026-11-23 00:00:00+03', "
                            + "timestamptz '2026-11-30 00:00:00+03', 'synthetic', 'actor-synthetic', 'check_point')");
                }
                // a finished failover of the pair a/b, inside the asked range
                run(db, "r-done", "cl-ap-1", "ap-1", "FAILOVER", "DONE", "[\"dev-a\", \"dev-b\"]", "2026-11-24 10:00:00+03", "2026-11-24 10:20:00+03");
                // a failover of another pair, a failover whose members are not recorded, and one that never started
                run(db, "r-other", "cl-ap-2", "ap-2", "FAILOVER", "DONE", "[\"dev-c\", \"dev-d\"]", "2026-11-24 11:00:00+03", "2026-11-24 11:20:00+03");
                run(db, "r-nomem", "cl-ap-3", "ap-3", "FAILOVER", "DONE", "[]", "2026-11-24 12:00:00+03", "2026-11-24 12:20:00+03");
                run(db, "r-nostart", "cl-ap-4", "ap-4", "FAILOVER", "STOPPED", "[\"dev-a\", \"dev-b\"]", null, null);
                // a readiness run of the same pair is not a failover
                run(db, "r-ready", "cl-ap-1", null, "READINESS", "DONE", "[\"dev-a\", \"dev-b\"]", "2026-11-24 13:00:00+03", "2026-11-24 13:05:00+03");
                // the previous day: outside the asked range
                run(db, "r-old", "cl-ap-1", "ap-1", "FAILOVER", "DONE", "[\"dev-a\", \"dev-b\"]", "2026-11-23 10:00:00+03", "2026-11-23 10:20:00+03");
                // a run still going: no end yet
                run(db, "r-open", "cl-ap-5", "ap-5", "FAILOVER", "FAILING_OVER", "[\"dev-e\", \"dev-f\"]", "2026-11-24 15:00:00+03", null);
            }
            Instant from = Instant.parse("2026-11-23T21:00:00Z"); // 2026-11-24 00:00 at +03:00
            Instant to = Instant.parse("2026-11-24T21:00:00Z");
            var windows = repository.failoverWindows(List.of("dev-a", "dev-b", "dev-x", "dev-e"), from, to);
            assertEquals(List.of("dev-a|r-done", "dev-b|r-done", "dev-e|r-open"),
                    windows.stream().map(w -> w.deviceId() + "|" + w.runId()).toList());
            assertEquals(Instant.parse("2026-11-24T07:00:00Z"), windows.get(0).start());
            assertEquals(Instant.parse("2026-11-24T07:20:00Z"), windows.get(0).end());
            assertEquals(Instant.parse("2026-11-24T12:00:00Z"), windows.get(2).start());
            assertEquals(null, windows.get(2).end(), "a run without finished_at has no end");
            assertEquals(List.of("dev-a|r-old", "dev-a|r-done"), repository.failoverWindows(List.of("dev-a"), from.minusSeconds(86400), to)
                    .stream().map(w -> w.deviceId() + "|" + w.runId()).toList());
            assertEquals(List.of(), repository.failoverWindows(List.of(), from, to));
            assertEquals(List.of(), repository.failoverWindows(List.of("dev-x"), from, to));
            assertEquals(List.of(), repository.failoverWindows(List.of("dev-a"), Instant.parse("2026-11-24T07:20:00Z"), Instant.parse("2026-11-24T09:00:00Z")),
                    "a window that ended exactly at the start of the range does not overlap it");
        }
    }

    @Test
    void eventWindowsArePolicyInstallsOfTheAskedDevicesOnlyAndNeverVersionHistory() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_event_windows")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            try (var db = fixture.migrateConnection()) {
                String cred = Ui2Rows.insertCredentialReference(db);
                for (String d : List.of("dev-a", "dev-b", "dev-c")) Ui2Rows.insertDevice(db, d, cred, "ENROLLED");
                // dev-a: the first observation (no previous version: not a change) and a real change at 08:00 UTC
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "source) values ('dev-a', 'check_point', 'v-one', timestamptz '2026-11-20 00:00:00+00', timestamptz '2026-11-24 07:00:00+00', 'inventory')");
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "previous_software_version, previous_last_seen_at, source) values ('dev-a', 'check_point', 'v-two', "
                        + "timestamptz '2026-11-24 08:00:00+00', timestamptz '2026-11-24 09:00:00+00', 'v-one', timestamptz '2026-11-24 07:00:00+00', 'inventory')");
                // dev-b: only a first observation inside the range; dev-c: a real change, but not asked for
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "source) values ('dev-b', 'check_point', 'v-one', timestamptz '2026-11-24 08:10:00+00', timestamptz '2026-11-24 08:10:00+00', 'inventory')");
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "previous_software_version, previous_last_seen_at, source) values ('dev-c', 'check_point', 'v-two', "
                        + "timestamptz '2026-11-24 08:20:00+00', timestamptz '2026-11-24 08:20:00+00', 'v-one', timestamptz '2026-11-24 07:00:00+00', 'inventory')");
                // policy installs (one row per device): dev-a inside the range, dev-b without an install time, dev-c not asked for
                audited(db, "insert into device_policy_install(device_id, policy_name, installed_at, source_read) values "
                        + "('dev-a', 'synthetic-policy', timestamptz '2026-11-24 08:00:00+00', 'synthetic')");
                audited(db, "insert into device_policy_install(device_id, policy_name, installed_at, source_read) values "
                        + "('dev-b', 'synthetic-policy', null, 'synthetic')");
                audited(db, "insert into device_policy_install(device_id, policy_name, installed_at, source_read) values "
                        + "('dev-c', 'synthetic-policy', timestamptz '2026-11-24 08:30:00+00', 'synthetic')");
                // install events: the device's own wall clock, no zone
                audited(db, "insert into device_install_event(device_id, kind, product_version, installed_at_local, file_name) values "
                        + "('dev-a', 'JUMBO_INSTALL', 'v-two', timestamp '2026-11-24 11:05:07', 'synthetic-file-b')");
                audited(db, "insert into device_install_event(device_id, kind, product_version, installed_at_local, file_name) values "
                        + "('dev-a', 'BASE_INSTALL', 'v-two', timestamp '2026-11-24 11:00:00', 'synthetic-file-a')");
                audited(db, "insert into device_install_event(device_id, kind, product_version, installed_at_local, file_name) values "
                        + "('dev-b', 'BASE_INSTALL', 'v-two', timestamp '2026-11-24 11:30:00', 'synthetic-file-c')");
                audited(db, "insert into device_install_event(device_id, kind, product_version, installed_at_local, file_name) values "
                        + "('dev-a', 'BASE_INSTALL', 'v-one', timestamp '2026-11-20 11:00:00', 'synthetic-file-old')");
            }
            Instant from = Instant.parse("2026-11-24T00:00:00Z");
            Instant to = Instant.parse("2026-11-25T00:00:00Z");
            var events = repository.eventWindows(List.of("dev-a", "dev-b"), from, to);
            // version history rows only bound an upgrade between two observations: they give no event, even a real change;
            // dev-a gives its policy install only, dev-b nothing (a null install time)
            assertEquals(1, events.size(), events.toString());
            assertEquals(Instant.parse("2026-11-24T08:00:00Z"), events.get(0).event());
            assertEquals("dev-a", events.get(0).deviceId());
            assertEquals("POLICY_INSTALL", events.get(0).kind());
            assertTrue(events.stream().noneMatch(w -> "dev-b".equals(w.deviceId())), "a null install time gives nothing");
            assertEquals(events, repository.eventWindows(List.of("dev-b", "dev-a"), from, to), "the order does not depend on the asked order");
            // dev-c is asked for only when named; the range is half open on both ends
            assertEquals(List.of("dev-c|POLICY_INSTALL"), repository.eventWindows(List.of("dev-c"), from, to)
                    .stream().map(w -> w.deviceId() + "|" + w.kind()).toList());
            assertEquals(List.of(), repository.eventWindows(List.of("dev-a"), Instant.parse("2026-11-24T08:00:01Z"), to));
            assertEquals(1, repository.eventWindows(List.of("dev-a"), Instant.parse("2026-11-24T08:00:00Z"), Instant.parse("2026-11-24T08:00:01Z")).size());
            assertEquals(List.of(), repository.eventWindows(List.of("dev-a"), from, Instant.parse("2026-11-24T08:00:00Z")),
                    "the end of the range is exclusive");
            assertEquals(List.of(), repository.eventWindows(List.of(), from, to), "no device asked, nothing read");
            assertEquals(List.of(), repository.eventWindows(List.of("dev-unknown"), from, to));

            // the install log time is a local time without zone, returned unchanged and ordered by time
            var local = repository.installEventWindows(List.of("dev-a", "dev-b"), LocalDateTime.of(2026, 11, 24, 0, 0), LocalDateTime.of(2026, 11, 25, 0, 0));
            assertEquals(List.of("dev-a|2026-11-24T11:00", "dev-a|2026-11-24T11:05:07", "dev-b|2026-11-24T11:30"),
                    local.stream().map(w -> w.deviceId() + "|" + w.eventLocal()).toList());
            assertTrue(local.get(0).eventRef().matches("[0-9]+"), "an opaque row id, no file name");
            assertEquals(List.of("dev-a|2026-11-24T11:00"), repository.installEventWindows(List.of("dev-a"),
                    LocalDateTime.of(2026, 11, 24, 11, 0), LocalDateTime.of(2026, 11, 24, 11, 5)).stream().map(w -> w.deviceId() + "|" + w.eventLocal()).toList());
            assertEquals(List.of(), repository.installEventWindows(List.of(), LocalDateTime.of(2026, 11, 24, 0, 0), LocalDateTime.of(2026, 11, 25, 0, 0)));
        }
    }

    @Test
    void currentSoftwareStretchesAreTheNewestStretchPerAskedDeviceAsAnOpaqueKey() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_software_stretches")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            try (var db = fixture.migrateConnection()) {
                String cred = Ui2Rows.insertCredentialReference(db);
                for (String d : List.of("dev-a", "dev-b", "dev-c", "dev-d")) Ui2Rows.insertDevice(db, d, cred, "ENROLLED");
                // dev-a: two stretches, the newer one with a hotfix level; the older one must not be returned
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "source) values ('dev-a', 'check_point', 'v-one', timestamptz '2026-11-01 00:00:00+00', timestamptz '2026-11-10 00:00:00+00', 'inventory')");
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, hotfix_level, first_seen_at, "
                        + "last_seen_at, previous_software_version, previous_last_seen_at, source) values ('dev-a', 'check_point', 'V-Two', 'jumbo-9', "
                        + "timestamptz '2026-11-12 08:00:00+00', timestamptz '2026-11-24 09:00:00+00', 'v-one', timestamptz '2026-11-10 00:00:00+00', 'inventory')");
                // dev-b: one stretch without a hotfix level (the key ends with the separator and an empty hotfix)
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "source) values ('dev-b', 'check_point', 'v-one', timestamptz '2026-11-05 00:00:00+00', timestamptz '2026-11-24 00:00:00+00', 'inventory')");
                // dev-c: not asked for; dev-d: no row at all
                audited(db, "insert into device_software_version_history(device_id, vendor, software_version, first_seen_at, last_seen_at, "
                        + "source) values ('dev-c', 'check_point', 'v-one', timestamptz '2026-11-05 00:00:00+00', timestamptz '2026-11-24 00:00:00+00', 'inventory')");
            }
            var stretches = repository.currentSoftwareStretches(List.of("dev-b", "dev-a", "dev-d", "dev-unknown"));
            assertEquals(List.of("dev-a|V-Two|jumbo-9", "dev-b|v-one|"), stretches.stream().map(s -> s.deviceId() + "|" + s.versionKey()).toList(),
                    "the newest stretch per device only, ordered by device id; no row gives no entry; version text is not case folded");
            assertEquals(Instant.parse("2026-11-12T08:00:00Z"), stretches.get(0).firstSeenAt());
            assertEquals("v-one", stretches.get(0).previousSoftwareVersion());
            assertNull(stretches.get(1).previousSoftwareVersion(), "a first observation has no recorded earlier version");
            assertEquals(List.of(), repository.currentSoftwareStretches(List.of()));
        }
    }

    private static void run(Connection db, String runId, String cluster, String approval, String kind, String state, String members,
            String startedAt, String finishedAt) throws SQLException {
        audited(db, "insert into failover_run(run_id, cluster_ref, vs_id, approval_id, requested_by, scheduled_for, state, step, "
                + "started_at, finished_at, run_kind, target_member_ids) values ('" + runId + "', '" + cluster + "', null, "
                + (approval == null ? "null" : "'" + approval + "'") + ", 'actor-synthetic', timestamptz '2026-11-23 09:00:00+03', '"
                + state + "', 'DONE', " + (startedAt == null ? "null" : "timestamptz '" + startedAt + "'") + ", "
                + (finishedAt == null ? "null" : "timestamptz '" + finishedAt + "'") + ", '" + kind + "', '" + members + "'::jsonb)");
    }

    private static FindingRow withLabels(FindingRow f, List<String> labels) {
        return new FindingRow(f.findingId(), f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(),
                f.keyToken(), f.windowDay(), f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), f.severityWeight(),
                f.provenance(), f.eventCount(), f.peakBucketCount(), f.historyDays(), f.baselineDays(), f.presenceDays(),
                f.cohortDevices(), f.prevalenceDevices(), f.chronic(), f.fleetBackground(), labels, f.incidentGroup(),
                f.coverageState(), f.pointers(), f.maskingRuleSet(), f.markerListVersion(), f.configVersion(), f.reviewState(),
                f.reviewBy(), f.reviewAt(), f.firstRaisedAt(), f.updatedAt());
    }

    private static FindingRow withEventCount(FindingRow f, long count) {
        return new FindingRow(f.findingId(), f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(),
                f.keyToken(), f.windowDay(), f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), f.severityWeight(),
                f.provenance(), count, f.peakBucketCount(), f.historyDays(), f.baselineDays(), f.presenceDays(),
                f.cohortDevices(), f.prevalenceDevices(), f.chronic(), f.fleetBackground(), f.labels(), f.incidentGroup(),
                f.coverageState(), f.pointers(), f.maskingRuleSet(), f.markerListVersion(), f.configVersion(), f.reviewState(),
                f.reviewBy(), f.reviewAt(), f.firstRaisedAt(), f.updatedAt());
    }

    @Test
    void aKeyTokenOutsideTheStoredCharacterSetIsRefusedByTheDatabaseAndDevicesWithEvidenceAreListed() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_key")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var state = new IndexState("k1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-k1", DAY, "INDEXED", 5, 1, 0);
            org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, () -> repository.replaceChunkIndex(state,
                    List.of(event("ke1", "k1", "kern.oom", "g++", DAY + "T10:00:00", 1, DAY + "T10:00:00", DAY + "T10:00:00"))));
            assertTrue(repository.devicesWithEvidence(DAY).isEmpty(), "the failed transaction left nothing behind");
            repository.replaceChunkIndex(state, List.of(event("ke2", "k1", "kern.oom", "k-0123456789ab", DAY + "T10:00:00", 1,
                    DAY + "T10:00:00", DAY + "T10:00:00")));
            assertEquals(List.of(DEV), repository.devicesWithEvidence(DAY));
        }
    }

    @Test
    void coverageUpsertsPerWindowAndTheSourceCohortIsCounted() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_coverage")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.upsertCoverage(new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow(
                    DEV, "cp_messages", "job-1", DAY, "EVALUATED", "LAYER_A_ONLY", 20));
            repository.upsertCoverage(new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow(
                    DEV, "cp_messages", "job-1", DAY, "GAP", "GAP_ROTATED_AWAY", 20)); // recomputed: replaces, never duplicates
            repository.upsertCoverage(new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow(
                    "dev-two", "cp_messages", "job-2", DAY, "EVALUATED", "LAYER_A_ONLY", 20));
            assertEquals(1, repository.cohortSize("cp_messages", DAY), "a GAP window is not in the evaluable cohort");
            var rows = repository.coverage(DEV, DAY);
            assertEquals(1, rows.size());
            assertEquals("GAP", rows.get(0).state());
            assertEquals(2, repository.devicesWithCoverage(DAY));
        }
    }

    @Test
    void windowSpansGroupTheChunkLineTimesPerSourceAndJobAndNeverUseTheCollectionTime() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_window_spans")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (String[] w : new String[][] {{"cp_messages", "job-1"}, {"cp_fwd_elg", "job-1"}, {"cp_messages", "job-2"}, {"cp_messages", "job-3"}}) {
                repository.upsertCoverage(new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow(
                        DEV, w[0], w[1], DAY, "EVALUATED", "LAYER_A_ONLY", 20));
            }
            try (var db = fixture.migrateConnection()) {
                // job-1 of cp_messages: two chunks, one of them pruned (its line times still count: the row stays as the ledger).
                insertSpanChunk(db, "s-1", "cp_messages", "job-1", 0, "2026-11-24 03:15:00", "2026-11-24 05:00:07", false);
                insertSpanChunk(db, "s-2", "cp_messages", "job-1", 100, "2026-11-24 01:30:30", "2026-11-24 04:00:00", true);
                // the same job id on another source does not mix; a collected_at far from the line times proves it is not used.
                insertSpanChunk(db, "s-3", "cp_fwd_elg", "job-1", 0, "2026-11-24 10:00:00", "2026-11-24 11:00:00", false);
                // job-2: a chunk without any line time has no span; job-3 has no chunk at all.
                insertSpanChunk(db, "s-4", "cp_messages", "job-2", 200, null, null, false);
                // a chunk of another device with the same source and job.
                audited(db, "insert into system_log_chunk(chunk_id, device_id, source_key, job_id, collected_at, log_day, "
                        + "file_name_hmac, inode, start_offset, end_offset, bytes, lines, first_line_time, last_line_time, artefact_ref, "
                        + "wrapped_data_key, plaintext_hmac, ciphertext_bytes) values ('s-5', 'dev-two', 'cp_messages', 'job-1', "
                        + "timestamptz '2026-11-24 12:00:00+00', date '2026-11-24', '" + HEX + "', '12345', 0, 80, 80, 1, "
                        + "timestamp '2026-11-24 20:00:00', timestamp '2026-11-24 21:00:00', 'art-s-5', '\\x0102'::bytea, '" + HEX + "', 80)");
            }
            var spans = repository.windowSpans(DEV, DAY);
            assertEquals(2, spans.size(), "job-2 has no line time and job-3 no chunk: neither has a span");
            var first = spans.stream().filter(sp -> sp.sourceKey().equals("cp_messages") && sp.jobId().equals("job-1")).findFirst().orElseThrow();
            assertEquals(LocalDateTime.of(2026, 11, 24, 1, 30, 30), first.firstLineTime());
            assertEquals(LocalDateTime.of(2026, 11, 24, 5, 0, 7), first.lastLineTime());
            var other = spans.stream().filter(sp -> sp.sourceKey().equals("cp_fwd_elg")).findFirst().orElseThrow();
            assertEquals(LocalDateTime.of(2026, 11, 24, 10, 0, 0), other.firstLineTime());
            assertEquals(LocalDateTime.of(2026, 11, 24, 11, 0, 0), other.lastLineTime());
            assertTrue(repository.windowSpans(DEV, DAY.plusDays(1)).isEmpty(), "a window before sinceDay is not read");
        }
    }

    private static void insertSpanChunk(Connection db, String chunkId, String source, String jobId, long startOffset,
            String firstLine, String lastLine, boolean pruned) throws SQLException {
        String pruneCols = pruned ? ", now(), 'RETENTION'" : ", null, null";
        String times = firstLine == null ? "null, null" : "timestamp '" + firstLine + "', timestamp '" + lastLine + "'";
        audited(db, "insert into system_log_chunk(chunk_id, device_id, source_key, job_id, collected_at, log_day, "
                + "file_name_hmac, inode, start_offset, end_offset, bytes, lines, first_line_time, last_line_time, artefact_ref, "
                + "wrapped_data_key, plaintext_hmac, ciphertext_bytes, pruned_at, prune_reason) values ('" + chunkId + "', '" + DEV
                + "', '" + source + "', '" + jobId + "', timestamptz '2026-11-30 23:00:00+00', date '" + DAY + "', '" + HEX
                + "', '12345', " + startOffset + ", " + (startOffset + 80) + ", 80, 1, " + times + ", 'art-" + chunkId
                + "', '\\x0102'::bytea, '" + HEX + "', 80" + pruneCols + ")");
    }

    @Test
    void pendingChunksOrdersNewestLogDayFirstThenCollectedAtAndChunkIdAndKeepsEveryFilter() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_pending_order")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var p1 = new JooqLogDetectionRepository(tx);
            var p2 = new JooqLogTemplateRepository(tx);
            try (var db = fixture.migrateConnection()) {
                for (String job : List.of("job-old", "job-new-1", "job-new-2", "job-retry", "job-pruned")) {
                    audited(db, "insert into system_log_run(run_id, device_id, job_id, source_key, outcome) values "
                            + "('run-" + job + "', '" + DEV + "', '" + job + "', 'cp_messages', 'COLLECTED')");
                }
                // Older log_day with a newer collected_at: log_day desc must still rank DAY ahead of DAY - 5.
                insertChunk(db, "c-old", "job-old", DAY.minusDays(5), "2026-11-24 12:00:00+03", 0, false);
                insertChunk(db, "c-new-b", "job-new-1", DAY, "2026-11-24 06:00:00+03", 100, false);
                insertChunk(db, "c-new-a", "job-new-1", DAY, "2026-11-24 06:00:00+03", 200, false);
                insertChunk(db, "c-new-later", "job-new-2", DAY, "2026-11-24 09:00:00+03", 300, false);
                // Filtered out: pruned, window not closed (no system_log_run), and a recent (< 15m) UNREADABLE retry guard.
                insertChunk(db, "c-pruned", "job-pruned", DAY.plusDays(1), "2026-11-25 06:00:00+03", 400, true);
                insertChunk(db, "c-open", "job-open", DAY.plusDays(1), "2026-11-25 06:00:00+03", 500, false);
                insertChunk(db, "c-recent-fail", "job-new-2", DAY, "2026-11-24 09:30:00+03", 600, false);
                insertChunk(db, "c-expired-fail", "job-retry", DAY.minusDays(1), "2026-11-23 06:00:00+03", 700, false);
            }
            p1.recordIndexState(new IndexState("c-recent-fail", "logmask-v8", "markers-p1-1", DEV, "cp_messages",
                    "job-new-2", DAY, "UNREADABLE", 0, 0, 0));
            p1.recordIndexState(new IndexState("c-expired-fail", "logmask-v8", "markers-p1-1", DEV, "cp_messages",
                    "job-retry", DAY.minusDays(1), "MASKING_UNAVAILABLE", 0, 0, 0));
            p2.recordIndexState(new TemplateIndexState("c-recent-fail", "cat-1", "logmask-v8", "norm-v1", DEV,
                    "cp_messages", "job-new-2", DAY, "UNREADABLE", 0, 0, 0, 0));
            p2.recordIndexState(new TemplateIndexState("c-expired-fail", "cat-1", "logmask-v8", "norm-v1", DEV,
                    "cp_messages", "job-retry", DAY.minusDays(1), "MASKING_UNAVAILABLE", 0, 0, 0, 0));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("update log_index_state set indexed_at = now() - interval '20 minutes' where chunk_id = 'c-expired-fail'");
                st.execute("update log_template_index_state set indexed_at = now() - interval '20 minutes' where chunk_id = 'c-expired-fail'");
            }

            List<String> expected = List.of("c-new-a", "c-new-b", "c-new-later", "c-expired-fail", "c-old");
            assertEquals(expected, p1.pendingChunks("logmask-v8", "markers-p1-1", 10).stream().map(PendingChunk::chunkId).toList());
            assertEquals(expected, p2.pendingChunks("cat-1", "logmask-v8", "norm-v1", List.of("cp_messages"), 10).stream()
                    .map(PendingChunk::chunkId).toList());
            assertEquals(List.of("c-new-a", "c-new-b"), p1.pendingChunks("logmask-v8", "markers-p1-1", 2).stream()
                    .map(PendingChunk::chunkId).toList(), "a bounded pass takes the newest log day first");
        }
    }

    @Test
    void aWindowAfterAMarkerListChangeCountsOnlyTheNewestStateOfEachChunk() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_list_change")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.recordIndexState(new IndexState("v1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-v", DAY,
                    "UNREADABLE", 0, 0, 0));
            repository.recordIndexState(new IndexState("v2", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-v", DAY,
                    "INDEXED", 50, 1, 3));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("update log_index_state set indexed_at = now() - interval '1 hour' where marker_list_version = 'markers-p1-1'");
            }
            // The list version changed: v1 is re-indexed under markers-p1-2, v2 is not yet.
            repository.replaceChunkIndex(new IndexState("v1", "logmask-v8", "markers-p1-2", DEV, "cp_messages", "job-v", DAY,
                    "INDEXED", 100, 4, 2), List.of());
            assertEquals(Map.of("INDEXED", 2), repository.indexStatuses(DEV, "cp_messages", "job-v"),
                    "one state per chunk: the old UNREADABLE row of v1 is superseded, never counted beside its new INDEXED row");
            assertArrayEquals(new long[] {150, 5}, repository.lineCounts(DEV, "cp_messages", "job-v"),
                    "lines are counted once per chunk, not once per list version");
        }
    }

    @Test
    void newestFirstArrivalWithholdsBaselineUntilHistoryIsIndexedAndNeverLooksAhead() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_newest_first_history")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            try (var db = fixture.migrateConnection()) {
                for (int i = 0; i <= 2; i++) {
                    LocalDate d = DAY.minusDays(i);
                    String job = "job-h" + i;
                    audited(db, "insert into system_log_run(run_id, device_id, job_id, source_key, outcome) values "
                            + "('run-h" + i + "', '" + DEV + "', '" + job + "', 'cp_messages', 'COLLECTED')");
                    insertChunk(db, "ch" + i, job, d, d + " 06:00:00+03", i * 100L, false);
                }
            }
            // Index DAY and DAY - 1 newest-first while DAY - 2 is still unprocessed in system_log_chunk.
            repository.replaceChunkIndex(new IndexState("ch0", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-h0", DAY,
                    "INDEXED", 10, 1, 0), List.of(event("eh0", "ch0", "kern.oops", "", DAY + "T10:00:00", 2, DAY + "T10:00:00", DAY + "T10:00:30")));
            repository.upsertCoverage(new CoverageRow(DEV, "cp_messages", "job-h0", DAY, "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 1));
            repository.replaceChunkIndex(new IndexState("ch1", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-h1",
                    DAY.minusDays(1), "INDEXED", 10, 1, 0), List.of(event("eh1", "ch1", "kern.oops", "",
                            DAY.minusDays(1) + "T10:00:00", 2, DAY.minusDays(1) + "T10:00:00", DAY.minusDays(1) + "T10:00:30")));
            repository.upsertCoverage(new CoverageRow(DEV, "cp_messages", "job-h1", DAY.minusDays(1), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 1));

            assertEquals(1, repository.historyDays(DEV, "cp_messages", DAY), "unprocessed older chunks keep history honest");
            assertEquals(0, repository.baseline(DEV, "cp_messages", "kern.oops", DAY).usableDays(),
                    "baseline is withheld while an earlier closed chunk in the 28-day window is unprocessed");
            assertTrue(repository.readyCoverageAfter(DEV, "cp_messages", DAY.minusDays(1)).isEmpty());
            assertTrue(repository.readyEvidenceDaysAfter(DEV, "cp_messages", DAY.minusDays(1)).isEmpty());

            // Now backfill DAY - 2: no unprocessed history remains; DAY - 2 never counts newer days, and newer days become ready.
            repository.replaceChunkIndex(new IndexState("ch2", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-h2",
                    DAY.minusDays(2), "INDEXED", 10, 0, 0), List.of());
            assertEquals(1, repository.historyDays(DEV, "cp_messages", DAY.minusDays(2)), "no look-ahead into newer days");
            assertEquals(2, repository.historyDays(DEV, "cp_messages", DAY.minusDays(1)));
            assertEquals(3, repository.historyDays(DEV, "cp_messages", DAY));
            var base = repository.baseline(DEV, "cp_messages", "kern.oops", DAY);
            assertEquals(2, base.usableDays());
            assertEquals(1, base.presenceDays());
            assertEquals(List.of("job-h1", "job-h0"), repository.readyCoverageAfter(DEV, "cp_messages", DAY.minusDays(2))
                    .stream().map(CoverageRow::jobId).toList());
            assertEquals(List.of(DAY.minusDays(1), DAY), repository.readyEvidenceDaysAfter(DEV, "cp_messages", DAY.minusDays(2)));
        }
    }

    @Test
    void indexProgressCountsStatusesPendingAndUnparsedPerSourceOfTheCurrentVersionsOnly() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_index_progress")) {
            fixture.runFlyway();
            var repo = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var empty = repo.indexProgress("logmask-v8", "markers-p1-2");
            assertEquals(0, empty.storedChunks());
            assertEquals(0, empty.pendingChunks());
            assertTrue(empty.statusChunks().isEmpty() && empty.sources().isEmpty() && empty.findingsBySeverity().isEmpty());
            assertNull(empty.newestIndexedAt(), "no indexed chunk: no age, not a zero");
            assertEquals(0, empty.findingDevices());

            try (var db = fixture.migrateConnection()) {
                for (String job : List.of("job-a", "job-b")) {
                    audited(db, "insert into system_log_run(run_id, device_id, job_id, source_key, outcome) values "
                            + "('run-" + job + "', '" + DEV + "', '" + job + "', 'cp_messages', 'COLLECTED')");
                }
                // 7 chunks of closed windows: 2 indexed, 1 unreadable (recent), 1 refused for line length, 1 indexed under an older
                // marker list only, 1 never seen, 1 pruned (not stored); c-open has no closed window (not counted at all).
                insertChunk(db, "c-1", "job-a", DAY, "2026-11-24 06:00:00+03", 100, false);
                insertChunk(db, "c-2", "job-a", DAY, "2026-11-24 06:10:00+03", 200, false);
                insertChunk(db, "c-3", "job-a", DAY, "2026-11-24 06:20:00+03", 300, false);
                insertChunk(db, "c-4", "job-b", DAY, "2026-11-24 06:30:00+03", 400, false);
                insertChunk(db, "c-5", "job-b", DAY, "2026-11-24 06:40:00+03", 500, false);
                insertChunk(db, "c-6", "job-b", DAY, "2026-11-24 06:50:00+03", 600, false);
                insertChunk(db, "c-pruned", "job-b", DAY, "2026-11-24 07:00:00+03", 700, true);
                insertChunk(db, "c-open", "job-open", DAY, "2026-11-24 07:10:00+03", 800, false);
            }
            repo.recordIndexState(new IndexState("c-1", "logmask-v8", "markers-p1-2", DEV, "cp_messages", "job-a", DAY, "INDEXED", 100, 4, 5));
            repo.recordIndexState(new IndexState("c-2", "logmask-v8", "markers-p1-2", DEV, "cp_messages", "job-a", DAY, "INDEXED", 300, 6, 15));
            repo.recordIndexState(new IndexState("c-3", "logmask-v8", "markers-p1-2", DEV, "cp_messages", "job-a", DAY, "UNREADABLE", 0, 0, 0));
            repo.recordIndexState(new IndexState("c-4", "logmask-v8", "markers-p1-2", DEV, "cp_messages", "job-b", DAY, "LINE_TOO_LONG", 7, 0, 0));
            repo.recordIndexState(new IndexState("c-5", "logmask-v8", "markers-p1-1", DEV, "cp_messages", "job-b", DAY, "INDEXED", 999, 9, 9));
            repo.upsertFinding(finding("f".repeat(32), "hw.edac.ce", "ATTENTION"));
            repo.upsertFinding(finding("e".repeat(32), "hw.mce", "CRITICAL"));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("update log_index_state set indexed_at = timestamptz '2026-11-24 10:00:00+00' where chunk_id = 'c-1'");
                st.execute("update log_index_state set indexed_at = timestamptz '2026-11-24 11:30:00+00' where chunk_id = 'c-2'");
                // The older-version row is the newest of all: it must not make the current version look fresh.
                st.execute("update log_index_state set indexed_at = timestamptz '2026-11-25 00:00:00+00' where chunk_id = 'c-5'");
            }

            var progress = repo.indexProgress("logmask-v8", "markers-p1-2");
            assertEquals(6, progress.storedChunks(), "pruned and open-window chunks are not stored chunks of a closed window");
            // c-3 (UNREADABLE, within 15 minutes) is not offered again yet; c-5 (older version only) and c-6 (never seen) are pending.
            assertEquals(2, progress.pendingChunks());
            assertEquals(List.of("c-5", "c-6"), repo.pendingChunks("logmask-v8", "markers-p1-2", 500).stream()
                    .map(PendingChunk::chunkId).sorted().toList(), "the count is the pendingChunks definition without a limit");
            assertEquals(Map.of("INDEXED", 2L, "UNREADABLE", 1L, "LINE_TOO_LONG", 1L), progress.statusChunks());
            assertEquals(1, progress.sources().size());
            var cp = progress.sources().get(0);
            assertEquals("cp_messages", cp.sourceKey());
            assertEquals(400, cp.lines());
            assertEquals(10, cp.matched());
            assertEquals(20, cp.unparsed());
            assertEquals(Instant.parse("2026-11-24T11:30:00Z"), progress.newestIndexedAt());
            assertEquals(Map.of("ATTENTION", 1L, "CRITICAL", 1L), progress.findingsBySeverity());
            assertEquals(1, progress.findingDevices());

            var older = repo.indexProgress("logmask-v8", "markers-p1-1");
            assertEquals(Map.of("INDEXED", 1L), older.statusChunks());
            assertEquals(5, older.pendingChunks());
            assertEquals(Instant.parse("2026-11-25T00:00:00Z"), older.newestIndexedAt());
        }
    }

    @Test
    void collectionRunsCountsRunsAndDistinctDevicesPerSourceOutcomeAndTheOneClosedReasonSinceTheInstant() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_collection_runs")) {
            fixture.runFlyway();
            var repo = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Instant since = Instant.parse("2026-12-06T09:00:00Z");
            var none = repo.collectionRuns(since);
            assertEquals(0, none.runs(), "a readable store with no run: zero runs, not an error");
            assertEquals(0, none.devices());
            assertTrue(none.rows().isEmpty() && none.outcomeDevices().isEmpty());

            String other = "dev-other";
            try (var db = fixture.migrateConnection()) {
                runRow(db, "job-1", DEV, "cp_messages", "COLLECTED", "{}", "2026-12-10 08:00:00+00");
                runRow(db, "job-2", other, "cp_messages", "STORAGE_REFUSED", "{\"reason\":\"ARTEFACT_VOLUME_LOW_SPACE\"}", "2026-12-12 12:00:00+00");
                runRow(db, "job-3", DEV, "pan_system", "STORAGE_REFUSED", "{\"reason\":\"ARTEFACT_VOLUME_LOW_SPACE\"}", "2026-12-12 12:05:00+00");
                runRow(db, "job-4", other, "pan_system", "UNKNOWN", "{\"reason\":\"SOME_OTHER_WORD\"}", "2026-12-11 10:00:00+00");
                // Exactly at the instant: in. One second before: out.
                runRow(db, "job-5", DEV, "cp_messages", "COLLECTED", "{}", "2026-12-06 09:00:00+00");
                runRow(db, "job-6", DEV, "cp_messages", "ABSENT", "{}", "2026-12-06 08:59:59+00");
            }
            var runs = repo.collectionRuns(since);
            assertEquals(5, runs.runs());
            assertEquals(2, runs.devices());
            assertEquals(List.of("cp_messages/COLLECTED/null/2/1", "cp_messages/STORAGE_REFUSED/ARTEFACT_VOLUME_LOW_SPACE/1/1",
                    "pan_system/STORAGE_REFUSED/ARTEFACT_VOLUME_LOW_SPACE/1/1", "pan_system/UNKNOWN/null/1/1"),
                    runs.rows().stream().map(r -> r.sourceKey() + "/" + r.outcome() + "/" + r.reason() + "/" + r.runs() + "/" + r.devices())
                            .toList(), "any reason value other than the one closed word reads as no reason");
            assertEquals(Instant.parse("2026-12-10T08:00:00Z"), runs.rows().get(0).newestAt());
            assertEquals(Instant.parse("2026-12-12T12:05:00Z"), runs.rows().get(2).newestAt());
            assertEquals(Map.of("COLLECTED", 1L, "STORAGE_REFUSED", 2L, "UNKNOWN", 1L), runs.outcomeDevices());
            assertEquals(2, runs.notCollectedDevices());
            assertEquals(6, repo.collectionRuns(since.minusSeconds(1)).runs(), "one second earlier takes the older run in");
        }
    }

    @Test
    void collectionRunsReadsTheFreePercentAndTheGuardARefusedRunRecordedAsIntegersAndNothingElse() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_detection_collection_runs_free_percent")) {
            fixture.runFlyway();
            var repo = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Instant since = Instant.parse("2026-12-06T09:00:00Z");
            String low = "\"reason\":\"ARTEFACT_VOLUME_LOW_SPACE\"";
            try (var db = fixture.migrateConnection()) {
                runRow(db, "job-1", DEV, "cp_messages", "STORAGE_REFUSED", "{" + low + ",\"free_percent\":14,\"guard_percent\":15}", "2026-12-12 12:00:00+00");
                runRow(db, "job-2", "dev-other", "cp_messages", "STORAGE_REFUSED", "{" + low + ",\"free_percent\":9,\"guard_percent\":15}", "2026-12-12 11:00:00+00");
                runRow(db, "job-3", "dev-third", "cp_messages", "STORAGE_REFUSED", "{" + low + ",\"free_percent\":21,\"guard_percent\":25}", "2026-12-13 08:00:00+00");
                // An older run that recorded nothing, and a run whose volume could not be measured (the guard only).
                runRow(db, "job-4", "dev-fourth", "cp_messages", "STORAGE_REFUSED", "{" + low + "}", "2026-12-13 09:00:00+00");
                runRow(db, "job-5", DEV, "pan_system", "STORAGE_REFUSED", "{" + low + ",\"volume_unreadable\":true,\"guard_percent\":20}", "2026-12-12 12:05:00+00");
                runRow(db, "job-6", DEV, "cp_fwk_elg", "STORAGE_REFUSED", "{" + low + "}", "2026-12-12 12:06:00+00");
                // Not read: a value that is not a plain whole number, a run before the window, another outcome and another reason.
                runRow(db, "job-7", DEV, "cp_cpd_elg", "STORAGE_REFUSED", "{" + low + ",\"free_percent\":\"7\",\"guard_percent\":1.5}", "2026-12-12 12:07:00+00");
                runRow(db, "job-8", DEV, "cp_messages", "STORAGE_REFUSED", "{" + low + ",\"free_percent\":1,\"guard_percent\":50}", "2026-12-06 08:59:59+00");
                runRow(db, "job-9", DEV, "cp_messages", "COLLECTED", "{\"free_percent\":2,\"guard_percent\":50}", "2026-12-12 12:08:00+00");
                runRow(db, "job-10", DEV, "pan_config", "STORAGE_REFUSED", "{\"reason\":\"SOME_OTHER_WORD\",\"free_percent\":3,\"guard_percent\":15}", "2026-12-12 12:09:00+00");
            }
            var seen = repo.collectionRuns(since).lowSpaceSeen().stream()
                    .map(l -> l.sourceKey() + "/" + l.lowestFreePercent() + "/" + l.newestGuardPercent()).toList();
            assertEquals(List.of("cp_cpd_elg/null/null", "cp_fwk_elg/null/null", "cp_messages/9/25", "pan_system/null/20"), seen,
                    "the minimum free percent, the guard of the newest run that has one, and null (never 0) for what was not recorded");
            assertTrue(repo.collectionRuns(Instant.parse("2026-12-20T00:00:00Z")).lowSpaceSeen().isEmpty());
        }
    }

    private static void runRow(Connection db, String job, String device, String source, String outcome, String detail,
            String createdAt) throws SQLException {
        audited(db, "insert into system_log_run(run_id, device_id, job_id, source_key, outcome, detail, created_at) values ('run-"
                + job + "', '" + device + "', '" + job + "', '" + source + "', '" + outcome + "', '" + detail + "'::jsonb, timestamptz '"
                + createdAt + "')");
    }

    private static void insertChunk(Connection db, String chunkId, String jobId, LocalDate logDay, String collectedAt,
            long startOffset, boolean pruned) throws SQLException {
        String pruneCols = pruned ? ", now(), 'RETENTION'" : ", null, null";
        audited(db, "insert into system_log_chunk(chunk_id, device_id, source_key, job_id, collected_at, log_day, "
                + "file_name_hmac, inode, start_offset, end_offset, bytes, lines, artefact_ref, wrapped_data_key, "
                + "plaintext_hmac, ciphertext_bytes, pruned_at, prune_reason) values ('" + chunkId + "', '" + DEV
                + "', 'cp_messages', '" + jobId + "', timestamptz '" + collectedAt + "', date '" + logDay + "', '" + HEX
                + "', '12345', " + startOffset + ", " + (startOffset + 80) + ", 80, 1, 'art-" + chunkId
                + "', '\\x0102'::bytea, '" + HEX + "', 80" + pruneCols + ")");
    }

    private static EventRow event(String id, String chunk, String marker, String key, String bucket, int count, String first, String last) {
        return new EventRow(id, chunk, DEV, "cp_messages", marker, key, LocalDateTime.parse(bucket), 0.8, count,
                LocalDateTime.parse(first), LocalDateTime.parse(last), List.of(new Pointer(chunk, 120, 160)));
    }

    private static FindingRow finding(String id, String marker, String severity) {
        return new FindingRow(id, DEV, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "CPU_SrcID#1_MC#0_Chan#2_DIMM#0",
                DAY, DAY.atTime(0, 30), DAY.atTime(4, 54), severity, "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0,
                false, false, List.of("HISTORY_UNDER_7_DAYS"), "0123456789abcdef", "NOT_EVALUABLE",
                List.of(new Pointer("c1", 120, 160), new Pointer("c1", 400, 161)), "logmask-v8", "markers-p1-1", "p1-config-1",
                "OPEN", null, null, null, null);
    }

    private static void audited(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (var statement = db.createStatement()) { statement.execute(sql); }
            db.commit();
        } catch (SQLException failure) {
            db.rollback();
            throw failure;
        } finally {
            db.setAutoCommit(true);
        }
    }
}
