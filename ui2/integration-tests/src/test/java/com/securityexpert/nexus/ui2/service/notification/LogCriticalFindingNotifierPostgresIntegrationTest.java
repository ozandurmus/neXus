package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards;

/**
 * V309 on real PostgreSQL 16: the CRITICAL card notifier reads the stored layer A findings, announces a CRITICAL card of the
 * closed list once through the {@code notification_state} row, and the {@code log_finding_critical} digest route reads that
 * row (device label, card, counts, device-local times). The stored provenance constants cap every derived card below
 * CRITICAL today, so the derivation is injected here; everything else (the reads, the lock, the state row, the route flag,
 * the digest collector) is the production code.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class LogCriticalFindingNotifierPostgresIntegrationTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");
    private static final LocalDate DAY = LocalDate.parse("2026-12-05");
    private static final String DEVICE = "dev-notify-1";

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static JooqLogDetectionRepository repository;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("log_critical_notifier_pg");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repository = new JooqLogDetectionRepository(tx);
        try (Connection db = fixture.migrateConnection()) {
            Ui2Rows.insertDevice(db, DEVICE, Ui2Rows.insertCredentialReference(db), "ENROLLED");
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (var st = db.createStatement()) {
                st.execute("update devices set observed_hostname = 'FW-TANGO-04' where device_id = '" + DEVICE + "'");
            }
            db.commit();
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static FindingRow finding(String id, String marker, long count) {
        return new FindingRow(id, DEVICE, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "", DAY,
                DAY.atTime(7, 0), LocalDateTime.of(DAY, java.time.LocalTime.of(9, 55)), "ATTENTION", "WEIGHT_1_PROVISIONAL_CAPPED",
                1.0, "PROVISIONAL", count, 4, 0, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(),
                "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN", null, null, null, null);
    }

    private static NotificationSettings settings(boolean syslog) {
        return new NotificationSettings(syslog, "192.0.2.10", 514, "udp", 16, false, null, 25, false, null, null, false, false,
                null, List.of(), NotificationSettings.IDENTITY_RAW, null);
    }

    private LogCriticalFindingNotifier notifier(boolean syslog, List<String> lines) {
        NotificationSettingsStore store = new NotificationSettingsStore(tx) {
            @Override
            public NotificationSettings read() {
                return settings(syslog);
            }
        };
        return new LogCriticalFindingNotifier(store, tx, repository, null, null, Clock.fixed(NOW, ZoneOffset.UTC), 3,
                rows -> rows.isEmpty() ? List.of() : List.of(new LogScenarioCards.Card("card.disk", "Disk", DEVICE, DAY, "CRITICAL",
                        "FS_READONLY", "MEASURED", List.of(), List.of(), "action", rows.stream().map(FindingRow::findingId).sorted().toList(),
                        LogScenarioCards.RAISED, null, "OPEN")))
                .withSyslog((s, severity, msgId, message) -> lines.add(message));
    }

    private static long stateRows() throws SQLException {
        try (Connection db = fixture.migrateConnection(); var st = db.createStatement();
                ResultSet rs = st.executeQuery("select count(*) from notification_state where key like 'log_finding_notified:%'")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    @Test
    @Order(1)
    void theRouteIsSeededEnabledAndTheSwitchIsOffSoNothingIsSentOrRecorded() throws Exception {
        try (Connection db = fixture.migrateConnection(); var st = db.createStatement();
                ResultSet rs = st.executeQuery("select enabled from notification_routes where type = 'log_finding_critical'")) {
            assertTrue(rs.next());
            assertTrue(rs.getBoolean(1));
        }
        repository.upsertFinding(finding("a".repeat(32), "fs.readonly", 3));
        repository.upsertFinding(finding("b".repeat(32), "io.error", 9));
        List<String> lines = new ArrayList<>();
        repository.writeSettings("actor-synthetic", true, null); // engine on, no shadow, notify_critical still false
        assertEquals(0, notifier(true, lines).run(NOW));
        assertTrue(lines.isEmpty());
        assertEquals(0, stateRows());
    }

    @Test
    @Order(2)
    void withTheSwitchOnAndShadowOverOneCardIsAnnouncedOnceAndTheDigestRouteReadsIt() throws Exception {
        List<String> lines = new ArrayList<>();
        repository.writeSettings("actor-synthetic", true, null, false, true);
        LogCriticalFindingNotifier notifier = notifier(true, lines);

        assertEquals(1, notifier.run(NOW));
        assertEquals(0, notifier.run(NOW.plusSeconds(300)), "the second tick sends nothing");
        assertEquals(1, lines.size());
        assertTrue(lines.getFirst().startsWith("critical log finding: card.disk on FW-TANGO-04, severity CRITICAL, 12 line(s)"),
                lines.getFirst());
        assertEquals(1, stateRows());

        // The mail digest route: one row, device label, card, counts, device-local times; nothing else.
        var batch = tx.inTransaction(dsl -> {
            try {
                return NotificationMailRouter.collect(dsl, "log_finding_critical", 0, Instant.parse("2026-12-05T00:00:00Z"),
                        NotificationIdentity.raw());
            } catch (java.io.IOException e) {
                throw new IllegalStateException(e);
            }
        });
        assertEquals(1, batch.rows().size());
        assertEquals(List.of("FW-TANGO-04", "card.disk", "CRITICAL", "12", "2026-12-05T07:00", "2026-12-05T09:55"),
                batch.rows().getFirst().subList(1, 7));
        assertFalse(batch.lines().getFirst().contains(DEVICE));
    }

    @Test
    @Order(3)
    void theShadowPeriodHoldsAnnouncementsAndAClearedStateRowIsTheOnlyWayToAnnounceAgain() throws Exception {
        List<String> lines = new ArrayList<>();
        try (Connection db = fixture.migrateConnection(); var st = db.createStatement()) {
            st.execute("delete from notification_state where key like 'log_finding_notified:%'");
        }
        repository.writeSettings("actor-synthetic", true, NOW.plusSeconds(86_400), false, true);
        assertEquals(0, notifier(true, lines).run(NOW), "shadow findings never notify");
        assertEquals(0, stateRows());
        repository.writeSettings("actor-synthetic", true, NOW.minusSeconds(1), false, true);
        assertEquals(1, notifier(true, lines).run(NOW));
        assertEquals(1, lines.size());
    }
}
