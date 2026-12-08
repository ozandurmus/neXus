package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Reports setting {@code report_settings.retention_days} (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05): a new run
 * and its stored file expire after the stored number of days (30 with no row), a failing read never fails a report, a
 * change reaches only reports generated afterwards, and the service validates and warns. The clock is pinned.
 */
class ReportRetentionSettingTest {

    static final Instant START = Instant.parse("2026-12-05T09:00:00Z");

    @TempDir Path root;
    MutableClock clock;
    InMemoryReportRunStore runs;
    FileArtefactStore store;
    InMemoryReportSettings settings;
    ReportSettingsService settingsService;
    ReportService service;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(START);
        runs = new InMemoryReportRunStore();
        store = ReportServiceTest.store(root);
        settings = new InMemoryReportSettings();
        settingsService = new ReportSettingsService(settings, clock);
        service = new ReportService(new ReportFixtures.Data(), runs, store, ReportFixtures.masker(), ReportServiceTest.direct(),
                new ReportAccess(ReportServiceTest.rbac(), new ActionRegistry()), clock, settingsService);
    }

    private com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow generate() {
        return service.submit("synthetic-secadmin", false, ReportTemplate.RPT_03,
                ReportParameters.parse(ReportTemplate.RPT_03, null, null, null, service.now()), ProjectionMode.MASKED,
                ReportFormat.CSV);
    }

    private void assertExpiry(com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow row, Instant expected) {
        assertEquals(expected, row.expiresAt());
        assertEquals(expected, runs.artefacts.get(row.artefactId()).expiresAt().orElseThrow(),
                "the stored file carries the run's own expiry");
    }

    @Test
    void noRowMeansExactlyThirtyDays() {
        settings.row = null;
        assertExpiry(generate(), START.plus(Duration.ofDays(30)));
    }

    @Test
    void theDefaultRowAndTheLegacyConstructorGiveThirtyDays() {
        assertExpiry(generate(), START.plus(Duration.ofDays(30)));
        var legacy = new ReportService(new ReportFixtures.Data(), new InMemoryReportRunStore(), store, ReportFixtures.masker(),
                ReportServiceTest.direct(), new ReportAccess(ReportServiceTest.rbac(), new ActionRegistry()), clock);
        assertEquals(Duration.ofDays(30), legacy.settings().retention());
        assertEquals(ReportService.DEFAULT_RETENTION, legacy.settings().retention());
    }

    @Test
    void sevenAndThreeHundredSixtyFiveDaysAreHonoured() {
        settings.row = InMemoryReportSettings.withDays(7).row;
        assertExpiry(generate(), START.plus(Duration.ofDays(7)));
        clock.advance(Duration.ofSeconds(61)); // past the cache
        settings.row = InMemoryReportSettings.withDays(365).row;
        var later = generate();
        assertExpiry(later, START.plusSeconds(61).plus(Duration.ofDays(365)));
    }

    @Test
    void aFailingSettingsReadGivesThirtyDaysAndTheReportStillRuns() {
        settings.readFailure = new IllegalStateException("database unavailable");
        var row = generate();
        assertEquals("SUCCEEDED", row.state());
        assertExpiry(row, START.plus(Duration.ofDays(30)));
        assertEquals(30, service.settings().view(true).get("retention_days"));
    }

    @Test
    void anUnexpectedStoredValueNeverLengthensOrZeroesTheRetention() {
        settings.row = new com.securityexpert.nexus.ui2.persistence.report.ReportSettingsRepository.Settings(0, START, "x");
        assertEquals(Duration.ofDays(30), settingsService.retention());
        clock.advance(Duration.ofSeconds(61));
        settings.row = new com.securityexpert.nexus.ui2.persistence.report.ReportSettingsRepository.Settings(4000, START, "x");
        assertEquals(Duration.ofDays(30), settingsService.retention());
    }

    @Test
    void loweringTheSettingNeverChangesAStoredRunsExpiry() {
        settings.row = InMemoryReportSettings.withDays(60).row;
        var first = generate();
        assertExpiry(first, START.plus(Duration.ofDays(60)));
        var result = settingsService.update("synthetic-secadmin", Map.of("retention_days", 7));
        assertTrue(result.isOk());
        assertEquals(7, result.body().get("retention_days"));
        // the stored run and its file still carry the 60-day expiry they were created with
        assertExpiry(runs.rows.get(first.runId()), START.plus(Duration.ofDays(60)));
        var second = generate();
        assertExpiry(second, START.plus(Duration.ofDays(7)));
    }

    @Test
    void theReadIsCachedForAMinuteAndRefreshedAfterwards() {
        settings.row = InMemoryReportSettings.withDays(10).row;
        assertEquals(Duration.ofDays(10), settingsService.retention());
        settings.row = InMemoryReportSettings.withDays(20).row;
        clock.advance(Duration.ofSeconds(59));
        assertEquals(Duration.ofDays(10), settingsService.retention(), "still the cached value");
        assertEquals(1, settings.reads);
        clock.advance(Duration.ofSeconds(2));
        assertEquals(Duration.ofDays(20), settingsService.retention());
    }

    @Test
    void aWriteOnThisPodIsSeenByTheNextReportAtOnce() {
        assertEquals(Duration.ofDays(30), settingsService.retention());
        assertTrue(settingsService.update("synthetic-secadmin", Map.of("retention_days", 14)).isOk());
        assertEquals(Duration.ofDays(14), settingsService.retention());
    }

    @Test
    void aReadFailureIsLoggedByClassAtMostOncePerMinute() {
        var records = new java.util.ArrayList<LogRecord>();
        Handler handler = new Handler() {
            @Override public void publish(LogRecord r) { records.add(r); }
            @Override public void flush() { }
            @Override public void close() { }
        };
        Logger log = Logger.getLogger(ReportSettingsService.class.getName());
        log.addHandler(handler);
        try {
            settings.readFailure = new IllegalStateException("password=do-not-log");
            for (int i = 0; i < 5; i++) {
                settingsService.view(false);
            }
            assertEquals(1, records.size());
            assertEquals("report_settings_read_failed: {0}", records.get(0).getMessage());
            assertEquals("IllegalStateException", records.get(0).getParameters()[0]);
            clock.advance(Duration.ofSeconds(61));
            settingsService.view(false);
            assertEquals(2, records.size());
        } finally {
            log.removeHandler(handler);
        }
    }

    // ---- the change itself ------------------------------------------------------------------------------

    @Test
    void validWholeNumbersInTheRangeAreStored() {
        for (int days : new int[] {1, 7, 365}) {
            var r = settingsService.update("synthetic-secadmin", Map.of("retention_days", days));
            assertTrue(r.isOk(), "days=" + days);
            assertEquals(days, r.body().get("retention_days"));
            assertEquals(days, settings.row.retentionDays());
        }
    }

    @Test
    void everyOtherBodyIsRefusedWithTheRangeAndNothingIsWritten() {
        Map<String, Object> nullValue = new HashMap<>();
        nullValue.put("retention_days", null);
        Object[] bad = {0, -1, 366, 100000, "abc", "7", 7.5, 7.0, true, nullValue, Map.of("retention_days", 7, "other", 1),
                Map.of("days", 7), Map.of(), null, Long.MAX_VALUE};
        for (Object b : bad) {
            @SuppressWarnings("unchecked")
            Map<String, Object> body = b instanceof Map<?, ?> m ? (Map<String, Object>) m
                    : b == null ? null : Map.of("retention_days", b);
            var r = settingsService.update("synthetic-secadmin", body);
            assertFalse(r.isOk(), String.valueOf(b));
            assertEquals(400, r.refusal().status(), String.valueOf(b));
            assertTrue(r.refusal().message().contains("1") && r.refusal().message().contains("365"),
                    "names the range: " + r.refusal().message());
        }
        assertEquals(0, settings.writes.size());
    }

    @Test
    void theSameValueIsANoOpWithoutAWrite() {
        var r = settingsService.update("synthetic-secadmin", Map.of("retention_days", 30));
        assertTrue(r.isOk());
        assertEquals(false, r.body().get("changed"));
        assertNull(r.body().get("warning"));
        assertEquals(0, settings.writes.size());
    }

    @Test
    void loweringWarnsInPlainWordsAndStillStores() {
        var r = settingsService.update("synthetic-secadmin", Map.of("retention_days", 7));
        assertTrue(r.isOk());
        assertEquals(true, r.body().get("changed"));
        String warning = (String) r.body().get("warning");
        assertNotNull(warning);
        assertTrue(warning.contains("Files already stored keep the expiry they were created with"), warning);
        assertEquals(7, settings.row.retentionDays());
        var raise = settingsService.update("synthetic-secadmin", Map.of("retention_days", 90));
        assertTrue(raise.isOk());
        assertNull(raise.body().get("warning"));
    }

    @Test
    void aFailedWriteIsReportedAndNothingChanges() {
        settings.writeFailure = new IllegalStateException("database unavailable");
        var r = settingsService.update("synthetic-secadmin", Map.of("retention_days", 7));
        assertFalse(r.isOk());
        assertEquals(503, r.refusal().status());
        assertEquals(30, settings.row.retentionDays());
    }

    @Test
    void withoutAStoreTheDefaultAppliesAndAChangeIsRefused() {
        var none = ReportSettingsService.defaults(clock);
        assertEquals(Duration.ofDays(30), none.retention());
        assertEquals(false, none.view(true).get("can_write"));
        assertEquals(503, none.update("synthetic-secadmin", Map.of("retention_days", 7)).refusal().status());
    }

    @Test
    void theViewNamesTheDaysTheDefaultTheBoundsAndTheWriteRight() {
        var v = settingsService.view(true);
        assertEquals(30, v.get("retention_days"));
        assertEquals(30, v.get("default_days"));
        assertEquals(1, v.get("min_days"));
        assertEquals(365, v.get("max_days"));
        assertEquals(true, v.get("can_write"));
        assertEquals("2026-12-05T08:00:00Z", v.get("updated_at"));
        assertEquals(false, settingsService.view(false).get("can_write"));
    }

    @Test
    void theWriteRightIsSecurityAdminOnlyAndNeverTheMaskedPersona() {
        assertTrue(service.maySetSettings("synthetic-secadmin", false));
        assertFalse(service.maySetSettings("synthetic-secadmin", true), "a masked session never writes, even with the role");
        assertFalse(service.maySetSettings("synthetic-viewer", false));
        assertFalse(service.maySetSettings("synthetic-aiview", true));
        assertFalse(service.maySetSettings(null, false));
        assertEquals(java.util.Set.of(com.securityexpert.nexus.ui2.platform.RoleToken.SECURITY_ADMIN),
                new ActionRegistry().find(ActionRegistry.REPORT_SETTINGS_WRITE).orElseThrow().requiredRoleTokens());
    }
}
