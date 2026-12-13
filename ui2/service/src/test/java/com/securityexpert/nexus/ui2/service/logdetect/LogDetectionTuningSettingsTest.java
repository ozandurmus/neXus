package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning;

/**
 * The tuning numbers of the log detection read side (V340): the live defaults, the budget counters that follow the stored
 * targets, the validation of the settings write (every range edge, the median and p95 pair, the types, no echo of the input)
 * and the no-op write. The role gate of the route is covered by {@code LogFindingSecurityRouteTest}.
 */
class LogDetectionTuningSettingsTest {
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);

    /** A clock the test moves. */
    private static final class MovableClock extends Clock {
        private Instant now = NOW;

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return Clock.fixed(now, zone);
        }

        @Override
        public Instant instant() {
            return now;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }
    }

    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final MovableClock clock = new MovableClock();
    private final LogFindingReadService service = new LogFindingReadService(repo, clock);

    private static FindingRow finding(String id, String device) {
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", "hw.edac.ce", "", DAY, DAY.atTime(1, 0),
                DAY.atTime(2, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false, false, List.of(),
                "0123456789abcdef", "NOT_EVALUABLE", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN",
                null, null, NOW, NOW);
    }

    private void windows(String device) {
        repo.coverage.put(device, new CoverageRow(device, "cp_messages", "job-" + device, DAY, "EVALUATED", "R", 30));
    }

    private void findings(String device, int count) {
        for (int i = 0; i < count; i++) {
            String id = String.format("%016x%016x", Math.abs(device.hashCode()), i + 1);
            repo.findings.put(id, finding(id, device));
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    private static Map<String, Object> body(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    // ------------------------------------------------------------------ read

    @Test
    void theSettingsCarryTheDefaultsTheirRangesAndNothingChangesWhenNothingIsSet() {
        Map<String, Object> s = service.settings();
        assertEquals(3, s.get("fleet_finding_min_devices"));
        assertEquals(1, s.get("budget_median_device_week"));
        assertEquals(5, s.get("budget_p95_device_week"));
        assertEquals(20, s.get("budget_fleet_day"));
        assertEquals(1, s.get("fleet_finding_spread_days"));
        assertEquals(500, s.get("unparsed_share_bp"), "the shipped 5 % is the default");
        Map<String, Object> limits = map(s.get("tuning_limits"));
        assertEquals(Map.of("default", 3, "min", 2, "max", 50), limits.get("fleet_finding_min_devices"));
        assertEquals(Map.of("default", 1, "min", 1, "max", 20), limits.get("budget_median_device_week"));
        assertEquals(Map.of("default", 5, "min", 1, "max", 50), limits.get("budget_p95_device_week"));
        assertEquals(Map.of("default", 20, "min", 1, "max", 500), limits.get("budget_fleet_day"));
        assertEquals(Map.of("default", 1, "min", 1, "max", 7), limits.get("fleet_finding_spread_days"));
        assertEquals(Map.of("default", 500, "min", 100, "max", 5000), limits.get("unparsed_share_bp"));
        assertEquals(10, s.get("card_ce_threshold"), "the shipped 10 is the default");
        assertEquals(3, s.get("card_io_error_threshold"), "the shipped 3 is the default");
        assertEquals(Map.of("default", 10, "min", 2, "max", 1000), limits.get("card_ce_threshold"));
        assertEquals(Map.of("default", 3, "min", 1, "max", 100), limits.get("card_io_error_threshold"));
        assertEquals(10, s.get("incident_gap_minutes"), "the shipped 10 minutes is the default");
        assertEquals(Map.of("default", 10, "min", 1, "max", 240), limits.get("incident_gap_minutes"));
        assertEquals(java.time.Duration.ofMinutes(10), repo.settings.tuning().incidentGap());
        assertFalse(repo.settings.tuning().incidentGapIsOperatorSet());
        assertEquals(30, s.get("expected_window_minutes"), "the shipped 30 minutes is the default");
        assertEquals(Map.of("default", 30, "min", 1, "max", 240), limits.get("expected_window_minutes"));
        assertEquals(java.time.Duration.ofMinutes(30), repo.settings.tuning().expectedWindow());
        assertFalse(repo.settings.tuning().expectedWindowIsOperatorSet());
    }

    @Test
    void theBudgetObjectCarriesTheDefaultsAndSourceDefaultWhenNothingIsSet() {
        windows("FW-TANGO-04");
        Map<String, Object> budget = map(service.budget().body().get("budget"));
        assertEquals(1, budget.get("median_device_week"));
        assertEquals(5, budget.get("p95_device_week"));
        assertEquals(20, budget.get("fleet_day"));
        assertEquals("PROVISIONAL", budget.get("status"));
        assertEquals("DEFAULT", budget.get("source"));
    }

    @Test
    void withinBudgetFollowsTheStoredTargetsAfterTheCacheTimeAndSaysOperator() {
        windows("FW-TANGO-04");
        findings("FW-TANGO-04", 6); // all today: p95 device-week 6, fleet day 6
        assertEquals(false, service.budget().body().get("within_budget"), "p95 6 > the default 5");
        repo.settings = new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings(true, null, null, null, false,
                false, new Tuning(3, 1, 6, 20, 1, 500));
        assertEquals(false, service.budget().body().get("within_budget"), "inside the cache time the old targets stand");
        clock.advance(Duration.ofSeconds(61));
        var body = service.budget().body();
        assertEquals(true, body.get("within_budget"), "p95 6 <= the stored 6");
        assertEquals(6, map(body.get("budget")).get("p95_device_week"));
        assertEquals("OPERATOR", map(body.get("budget")).get("source"));
        repo.settings = new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings(true, null, null, null, false,
                false, new Tuning(3, 1, 5, 5, 1, 500));
        clock.advance(Duration.ofSeconds(61));
        assertEquals(false, service.budget().body().get("within_budget"), "fleet day 6 > the stored 5");
    }

    @Test
    void aFailingReadFallsBackToTheDefaultsAndFlagsDefault() {
        windows("FW-TANGO-04");
        repo.settings = new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings(true, null, null, null, false,
                false, new Tuning(3, 2, 9, 40, 1, 500));
        repo.failNextSettingsReads = 1;
        Map<String, Object> budget = map(service.budget().body().get("budget"));
        assertEquals(5, budget.get("p95_device_week"));
        assertEquals(20, budget.get("fleet_day"));
        assertEquals("DEFAULT", budget.get("source"));
    }

    @Test
    void aWriteMadeThroughTheServiceIsSeenByTheBudgetAtOnce() {
        windows("FW-TANGO-04");
        assertEquals("DEFAULT", map(service.budget().body().get("budget")).get("source"));
        assertTrue(service.updateSettings("actor", body("budget_fleet_day", 30)).isOk());
        Map<String, Object> budget = map(service.budget().body().get("budget"));
        assertEquals(30, budget.get("fleet_day"));
        assertEquals("OPERATOR", budget.get("source"));
    }

    // ------------------------------------------------------------------ write

    @Test
    void everyRangeEdgeIsAcceptedAndOneOutsideEachEdgeIsRefusedWithTheRangeNotTheInput() {
        Object[][] edges = {
                {"fleet_finding_min_devices", 2, 50}, {"budget_median_device_week", 1, 20},
                {"budget_p95_device_week", 1, 50}, {"budget_fleet_day", 1, 500}, {"fleet_finding_spread_days", 1, 7},
                {"unparsed_share_bp", 100, 5000}, {"card_ce_threshold", 2, 1000}, {"card_io_error_threshold", 1, 100},
                {"incident_gap_minutes", 1, 240}, {"expected_window_minutes", 1, 240}};
        for (Object[] e : edges) {
            String key = (String) e[0];
            int min = (Integer) e[1];
            int max = (Integer) e[2];
            // Reset the pair first so an edge of one is not tripped by the pair rule against the other.
            assertTrue(service.updateSettings("actor", body("budget_median_device_week", 1, "budget_p95_device_week", 50)).isOk());
            assertTrue(service.updateSettings("actor", body(key, min)).isOk(), key + " at " + min);
            assertTrue(service.updateSettings("actor", body("budget_median_device_week", 1, "budget_p95_device_week", 50)).isOk());
            assertTrue(service.updateSettings("actor", body(key, max)).isOk(), key + " at " + max);
            assertTrue(service.updateSettings("actor", body("budget_median_device_week", 1, "budget_p95_device_week", 50)).isOk());
            for (int bad : new int[] {min - 1, max + 1, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
                var refused = service.updateSettings("actor", body(key, bad)).refusal();
                assertNotNull(refused, key + " " + bad);
                assertEquals(400, refused.status());
                assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
                assertEquals(key + ": must be a whole number from " + min + " to " + max, refused.message());
            }
        }
    }

    @Test
    void aWrongTypeIsRefusedWithoutEchoingTheValue() {
        String secretShaped = "tok" + "en-" + Long.toHexString(123456789L);
        for (Object bad : new Object[] {"7", true, 3.5, secretShaped, List.of(1), Map.of("a", 1), Double.NaN}) {
            var refused = service.updateSettings("actor", body("fleet_finding_min_devices", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals("fleet_finding_min_devices: must be a whole number from 2 to 50", refused.message());
            assertFalse(refused.message().contains(secretShaped));
        }
        assertEquals(3, service.settings().get("fleet_finding_min_devices"));
    }

    @Test
    void aWholeNumberSentAsADecimalOrALongIsAccepted() {
        assertTrue(service.updateSettings("actor", body("fleet_finding_min_devices", 4.0)).isOk());
        assertEquals(4, service.settings().get("fleet_finding_min_devices"));
        assertTrue(service.updateSettings("actor", body("fleet_finding_min_devices", 5L)).isOk());
        assertEquals(5, service.settings().get("fleet_finding_min_devices"));
    }

    @Test
    void theMedianMayNotBeAboveTheEffectiveP95NorTheP95BelowTheEffectiveMedian() {
        // defaults: median 1, p95 5
        var medianHigh = service.updateSettings("actor", body("budget_median_device_week", 6)).refusal();
        assertEquals(400, medianHigh.status());
        assertEquals("LOG_DETECTION_SETTINGS_INVALID", medianHigh.code());
        assertEquals("budget_median_device_week: must not be above budget_p95_device_week", medianHigh.message());
        assertTrue(service.updateSettings("actor", body("budget_median_device_week", 5)).isOk(), "equal is allowed");
        var p95Low = service.updateSettings("actor", body("budget_p95_device_week", 4)).refusal();
        assertEquals("budget_p95_device_week: must not be below budget_median_device_week", p95Low.message());
        // both in one body are checked together: a raised median with a raised p95 passes
        assertTrue(service.updateSettings("actor", body("budget_median_device_week", 9, "budget_p95_device_week", 12)).isOk());
        assertEquals(9, service.settings().get("budget_median_device_week"));
        assertEquals(12, service.settings().get("budget_p95_device_week"));
        var pair = service.updateSettings("actor", body("budget_median_device_week", 13, "budget_p95_device_week", 12)).refusal();
        assertEquals(400, pair.status());
        assertEquals(9, service.settings().get("budget_median_device_week"), "nothing was written");
    }

    @Test
    void aRefusedKeyWritesNothingEvenWhenAnotherKeyIsValid() {
        var refused = service.updateSettings("actor", body("fleet_finding_min_devices", 4, "budget_fleet_day", 0)).refusal();
        assertNotNull(refused);
        assertEquals(3, service.settings().get("fleet_finding_min_devices"));
        assertEquals(null, repo.settings.updatedBy(), "no audited write happened");
    }

    @Test
    void aValidWriteIsAuditedByTheActorAndKeepsTheSwitches() {
        service.updateSettings("actor-1", body("enabled", true, "notify_critical", true));
        var ok = service.updateSettings("actor-2", body("fleet_finding_min_devices", 2, "budget_fleet_day", 40));
        assertTrue(ok.isOk());
        assertEquals("actor-2", repo.settings.updatedBy());
        assertEquals(new Tuning(2, 1, 5, 40, 1, 500), repo.settings.tuning());
        assertEquals(true, ok.body().get("enabled"));
        assertEquals(true, ok.body().get("notify_critical"));
        assertEquals(2, ok.body().get("fleet_finding_min_devices"));
        assertEquals(40, ok.body().get("budget_fleet_day"));
    }

    @Test
    void aValueEqualToTheStoredOneIsNotWritten() {
        assertTrue(service.updateSettings("actor-1", body("fleet_finding_min_devices", 4)).isOk());
        var before = repo.settings;
        var again = service.updateSettings("actor-2", body("fleet_finding_min_devices", 4));
        assertTrue(again.isOk());
        assertEquals(before, repo.settings, "no write, so no audit row and no new updated_by");
        assertEquals("actor-1", repo.settings.updatedBy());
    }

    @Test
    void theFleetFindingSpreadIsWrittenAloneAuditedAndAnUnchangedValueWritesNothing() {
        assertEquals(1, service.settings().get("fleet_finding_spread_days"));
        var ok = service.updateSettings("actor-1", body("fleet_finding_spread_days", 3));
        assertTrue(ok.isOk());
        assertEquals(3, ok.body().get("fleet_finding_spread_days"));
        assertEquals(new Tuning(3, 1, 5, 20, 3, 500), repo.settings.tuning(), "only the spread moved");
        assertEquals("actor-1", repo.settings.updatedBy());
        var before = repo.settings;
        assertTrue(service.updateSettings("actor-2", body("fleet_finding_spread_days", 3)).isOk());
        assertEquals(before, repo.settings, "the same value is a no-op: no write, no audit row, no new updated_by");
        // back to the default is a write like any other
        assertTrue(service.updateSettings("actor-3", body("fleet_finding_spread_days", 1)).isOk());
        assertEquals("actor-3", repo.settings.updatedBy());
        assertEquals(1, repo.settings.tuning().fleetFindingSpreadDays());
    }

    @Test
    void theFleetFindingSpreadRefusesNonIntegersAndEveryBodyIsValidatedBeforeAnythingIsStored() {
        for (Object bad : new Object[] {2.5, "3", true, List.of(3), Map.of("a", 3), 0, 8, -1}) {
            var refused = service.updateSettings("actor", body("fleet_finding_spread_days", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals(400, refused.status());
            assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
            assertEquals("fleet_finding_spread_days: must be a whole number from 1 to 7", refused.message());
        }
        // a valid spread next to an invalid key stores nothing at all
        assertNotNull(service.updateSettings("actor", body("fleet_finding_spread_days", 4, "budget_fleet_day", 0)).refusal());
        assertNotNull(service.updateSettings("actor", body("fleet_finding_spread_days", 4, "fleet_finding_min_devices", 1)).refusal());
        assertEquals(1, service.settings().get("fleet_finding_spread_days"));
        assertEquals(null, repo.settings.updatedBy(), "no audited write happened");
        // and with all five keys valid the whole body is stored together
        assertTrue(service.updateSettings("actor", body("fleet_finding_min_devices", 4, "budget_median_device_week", 2,
                "budget_p95_device_week", 9, "budget_fleet_day", 30, "fleet_finding_spread_days", 2)).isOk());
        assertEquals(new Tuning(4, 2, 9, 30, 2, 500), repo.settings.tuning());
    }

    @Test
    void theUnparsedShareIsWrittenAloneAuditedARaiseOrALowerValueIsNeverRefusedAndAnUnchangedValueWritesNothing() {
        assertEquals(500, service.settings().get("unparsed_share_bp"));
        var ok = service.updateSettings("actor-1", body("unparsed_share_bp", 300));
        assertTrue(ok.isOk());
        assertEquals(300, ok.body().get("unparsed_share_bp"));
        assertEquals(new Tuning(3, 1, 5, 20, 1, 300), repo.settings.tuning(), "only the unparsed share moved");
        assertEquals("actor-1", repo.settings.updatedBy());
        var before = repo.settings;
        assertTrue(service.updateSettings("actor-2", body("unparsed_share_bp", 300)).isOk());
        assertEquals(before, repo.settings, "the same value is a no-op: no write, no audit row, no new updated_by");
        // lower and higher than the default are both accepted: the screen warns, the server does not refuse on policy grounds
        assertTrue(service.updateSettings("actor-3", body("unparsed_share_bp", 100)).isOk());
        assertTrue(service.updateSettings("actor-4", body("unparsed_share_bp", 5000)).isOk());
        assertEquals(5000, repo.settings.tuning().unparsedShareBp());
        assertTrue(service.updateSettings("actor-5", body("unparsed_share_bp", 500)).isOk());
        assertEquals("actor-5", repo.settings.updatedBy());
        assertFalse(repo.settings.tuning().unparsedShareIsOperatorSet());
    }

    @Test
    void theCardThresholdsAreWrittenAuditedARaiseOrALowerValueIsNeverRefusedAndAnUnchangedValueWritesNothing() {
        var ok = service.updateSettings("actor-1", body("card_ce_threshold", 5, "card_io_error_threshold", 2));
        assertTrue(ok.isOk());
        assertEquals(5, ok.body().get("card_ce_threshold"));
        assertEquals(2, ok.body().get("card_io_error_threshold"));
        assertEquals(new Tuning(3, 1, 5, 20, 1, 500, 5, 2), repo.settings.tuning(), "only the two card thresholds moved");
        assertTrue(repo.settings.tuning().cardThresholdIsOperatorSet());
        assertEquals("actor-1", repo.settings.updatedBy());
        var before = repo.settings;
        assertTrue(service.updateSettings("actor-2", body("card_ce_threshold", 5)).isOk());
        assertEquals(before, repo.settings, "the same value is a no-op: no write, no audit row, no new updated_by");
        assertTrue(service.updateSettings("actor-3", body("card_ce_threshold", 1000)).isOk());
        assertTrue(service.updateSettings("actor-4", body("card_io_error_threshold", 100)).isOk());
        assertTrue(service.updateSettings("actor-5", body("card_ce_threshold", 10, "card_io_error_threshold", 3)).isOk());
        assertFalse(repo.settings.tuning().cardThresholdIsOperatorSet());
    }

    @Test
    void theCardThresholdsRefuseNonIntegersAndAnythingOutsideTheirRangeWithoutEchoingTheInputAndStoreNothing() {
        for (Object bad : new Object[] {2.5, "7", true, List.of(7), 1, 1001, 0, -1}) {
            var refused = service.updateSettings("actor", body("card_ce_threshold", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals("card_ce_threshold: must be a whole number from 2 to 1000", refused.message());
        }
        for (Object bad : new Object[] {1.5, "2", false, 0, 101, -3}) {
            var refused = service.updateSettings("actor", body("card_io_error_threshold", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals("card_io_error_threshold: must be a whole number from 1 to 100", refused.message());
        }
        assertNotNull(service.updateSettings("actor", body("card_ce_threshold", 5, "card_io_error_threshold", 0)).refusal());
        assertEquals(10, service.settings().get("card_ce_threshold"));
        assertEquals(null, repo.settings.updatedBy(), "no audited write happened");
    }

    @Test
    void theIncidentGapIsWrittenAuditedOnceAWiderOrNarrowerValueIsNeverRefusedAndAnUnchangedValueWritesNothing() {
        var ok = service.updateSettings("actor-1", body("incident_gap_minutes", 15));
        assertTrue(ok.isOk());
        assertEquals(15, ok.body().get("incident_gap_minutes"));
        assertEquals(new Tuning(3, 1, 5, 20, 1, 500, 10, 3, 15), repo.settings.tuning(), "only the incident gap moved");
        assertTrue(repo.settings.tuning().incidentGapIsOperatorSet());
        assertEquals(java.time.Duration.ofMinutes(15), repo.settings.tuning().incidentGap());
        assertEquals("actor-1", repo.settings.updatedBy());
        assertEquals(1, repo.tuningWrites, "one audited write for one change");
        var before = repo.settings;
        assertTrue(service.updateSettings("actor-2", body("incident_gap_minutes", 15)).isOk());
        assertEquals(before, repo.settings, "the same value is a no-op: no write, no audit row, no new updated_by");
        assertEquals(1, repo.tuningWrites, "an unchanged value writes nothing");
        assertTrue(service.updateSettings("actor-3", body("incident_gap_minutes", 240)).isOk());
        assertTrue(service.updateSettings("actor-4", body("incident_gap_minutes", 1)).isOk());
        assertEquals(3, repo.tuningWrites);
        assertTrue(service.updateSettings("actor-5", body("incident_gap_minutes", 10)).isOk());
        assertFalse(repo.settings.tuning().incidentGapIsOperatorSet());
    }

    @Test
    void theIncidentGapRefusesNonIntegersAndAnythingOutsideItsRangeWithoutEchoingTheInputAndStoresNothing() {
        for (Object bad : new Object[] {2.5, "30", true, List.of(30), Map.of("a", 30), 0, 241, -1}) {
            var refused = service.updateSettings("actor", body("incident_gap_minutes", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals(400, refused.status());
            assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
            assertEquals("incident_gap_minutes: must be a whole number from 1 to 240", refused.message());
        }
        assertNotNull(service.updateSettings("actor", body("incident_gap_minutes", 30, "budget_fleet_day", 0)).refusal());
        assertEquals(10, service.settings().get("incident_gap_minutes"));
        assertEquals(0, repo.tuningWrites, "no audited write happened");
        assertEquals(null, repo.settings.updatedBy());
    }

    @Test
    void theIncidentGapWriteNeedsASessionAndItsActionStaysSecurityAdminOnly() {
        for (String actor : new String[] {null, "", "  "}) {
            var refused = service.updateSettings(actor, body("incident_gap_minutes", 30)).refusal();
            assertNotNull(refused, "actor [" + actor + "]");
            assertEquals(403, refused.status());
        }
        assertEquals(0, repo.tuningWrites);
        assertEquals(java.util.Set.of(com.securityexpert.nexus.ui2.platform.RoleToken.SECURITY_ADMIN),
                new com.securityexpert.nexus.ui2.service.security.ActionRegistry()
                        .find(com.securityexpert.nexus.ui2.service.security.ActionRegistry.LOG_DETECTION_SETTINGS_WRITE)
                        .orElseThrow().requiredRoleTokens(),
                "the setting is written through the one security_admin action, so aiview and the operator roles cannot write it");
    }

    @Test
    void theExpectedWindowIsWrittenAuditedOnceALongerOrShorterValueIsNeverRefusedAndAnUnchangedValueWritesNothing() {
        var ok = service.updateSettings("actor-1", body("expected_window_minutes", 60));
        assertTrue(ok.isOk());
        assertEquals(60, ok.body().get("expected_window_minutes"));
        assertEquals(new Tuning(3, 1, 5, 20, 1, 500, 10, 3, 10, 60), repo.settings.tuning(), "only the expected window moved");
        assertTrue(repo.settings.tuning().expectedWindowIsOperatorSet());
        assertEquals(java.time.Duration.ofMinutes(60), repo.settings.tuning().expectedWindow());
        assertEquals("actor-1", repo.settings.updatedBy());
        assertEquals(1, repo.tuningWrites, "one audited write for one change");
        var before = repo.settings;
        assertTrue(service.updateSettings("actor-2", body("expected_window_minutes", 60)).isOk());
        assertEquals(before, repo.settings, "the same value is a no-op: no write, no audit row, no new updated_by");
        assertEquals(1, repo.tuningWrites, "an unchanged value writes nothing");
        assertTrue(service.updateSettings("actor-3", body("expected_window_minutes", 240)).isOk());
        assertTrue(service.updateSettings("actor-4", body("expected_window_minutes", 1)).isOk());
        assertEquals(3, repo.tuningWrites);
        assertTrue(service.updateSettings("actor-5", body("expected_window_minutes", 30)).isOk());
        assertFalse(repo.settings.tuning().expectedWindowIsOperatorSet());
        assertEquals(10, repo.settings.tuning().incidentGapMinutes(), "the incident gap is a separate setting");
    }

    @Test
    void theExpectedWindowRefusesNonIntegersAndAnythingOutsideItsRangeWithTheClosedWordWithoutEchoingTheInputAndStoresNothing() {
        for (Object bad : new Object[] {2.5, "30", true, List.of(30), Map.of("a", 30), 0, 241, -1}) {
            var refused = service.updateSettings("actor", body("expected_window_minutes", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals(400, refused.status());
            assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
            assertEquals("expected_window_minutes: must be a whole number from 1 to 240", refused.message());
        }
        assertNotNull(service.updateSettings("actor", body("expected_window_minutes", 45, "budget_fleet_day", 0)).refusal());
        assertEquals(30, service.settings().get("expected_window_minutes"));
        assertEquals(0, repo.tuningWrites, "no audited write happened");
        assertEquals(null, repo.settings.updatedBy());
    }

    @Test
    void theExpectedWindowWriteNeedsASessionAndItsActionStaysSecurityAdminOnly() {
        for (String actor : new String[] {null, "", "  "}) {
            var refused = service.updateSettings(actor, body("expected_window_minutes", 45)).refusal();
            assertNotNull(refused, "actor [" + actor + "]");
            assertEquals(403, refused.status());
        }
        assertEquals(0, repo.tuningWrites);
        assertEquals(java.util.Set.of(com.securityexpert.nexus.ui2.platform.RoleToken.SECURITY_ADMIN),
                new com.securityexpert.nexus.ui2.service.security.ActionRegistry()
                        .find(com.securityexpert.nexus.ui2.service.security.ActionRegistry.LOG_DETECTION_SETTINGS_WRITE)
                        .orElseThrow().requiredRoleTokens(),
                "the setting is written through the one security_admin action, so aiview and the operator roles cannot write it");
    }

    @Test
    void theUnparsedShareRefusesNonIntegersAndAnythingOutsideItsRangeWithoutEchoingTheInput() {
        for (Object bad : new Object[] {2.5, "300", true, List.of(300), Map.of("a", 300), 99, 5001, 0, -1}) {
            var refused = service.updateSettings("actor", body("unparsed_share_bp", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals(400, refused.status());
            assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
            assertEquals("unparsed_share_bp: must be a whole number from 100 to 5000", refused.message());
        }
        // the whole body is validated before anything is stored
        assertNotNull(service.updateSettings("actor", body("unparsed_share_bp", 300, "budget_fleet_day", 0)).refusal());
        assertEquals(500, service.settings().get("unparsed_share_bp"));
        assertEquals(null, repo.settings.updatedBy(), "no audited write happened");
    }

    @Test
    @SuppressWarnings("unchecked")
    void bothUnparsedReasonWordsReadAsTheSameSentenceWithTheLimitInForce() {
        repo.coverage.put("old", new CoverageRow("FW-TANGO-04", "cp_messages", "job-old", DAY, "UNPARSED_HIGH", "UNPARSED_OVER_5_PERCENT", 30));
        repo.coverage.put("new", new CoverageRow("FW-TANGO-04", "cp_messages", "job-new", DAY, "UNPARSED_HIGH", "UNPARSED_OVER_LIMIT", 30));
        repo.coverage.put("chunk", new CoverageRow("FW-TANGO-04", "cp_messages", "job-chunk", DAY, "UNPARSED_HIGH", "CHUNK_UNREADABLE", 30));
        var windows = (List<Map<String, Object>>) service.coverage("FW-TANGO-04").body().get("windows");
        Map<String, String> sentenceByReason = new java.util.HashMap<>();
        for (var w : windows) sentenceByReason.put((String) w.get("reason"), (String) w.get("reason_sentence"));
        assertEquals("more than 5 % of the window's lines could not be read", sentenceByReason.get("UNPARSED_OVER_5_PERCENT"));
        assertEquals("more than 5 % of the window's lines could not be read", sentenceByReason.get("UNPARSED_OVER_LIMIT"));
        assertEquals("a stored chunk of this window has the index status UNREADABLE", sentenceByReason.get("CHUNK_UNREADABLE"),
                "an unreadable chunk has its own sentence and is not an unparsed share");
        assertEquals(500, service.coverage("FW-TANGO-04").body().get("unparsed_share_limit_bp"));
        // the number is the live setting, 4.5 % printed as such
        assertTrue(service.updateSettings("actor", body("unparsed_share_bp", 450)).isOk());
        windows = (List<Map<String, Object>>) service.coverage("FW-TANGO-04").body().get("windows");
        for (var w : windows) {
            if (LogCoverage.isUnparsedOverLimit((String) w.get("reason"))) {
                assertEquals("more than 4.5 % of the window's lines could not be read", w.get("reason_sentence"), (String) w.get("reason"));
            }
        }
        assertEquals("more than 30 % of the window's lines could not be read", LogFindingReadService.unparsedSentence(3000));
    }

    @Test
    void theLiveFleetSpreadFallsBackToOneDayWhenTheReadFails() {
        repo.settings = new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings(true, null, null, null, false,
                false, new Tuning(3, 1, 5, 20, 5, 500));
        LogDetectionTuningSource source = new LogDetectionTuningSource(repo, clock);
        assertEquals(5, source.current().tuning().fleetFindingSpreadDays());
        assertEquals(LogDetectionTuningSource.SOURCE_OPERATOR, source.current().fleetSource());
        repo.failNextSettingsReads = 1;
        clock.advance(Duration.ofSeconds(61));
        var live = new LogDetectionTuningSource(repo, clock).current();
        assertEquals(1, live.tuning().fleetFindingSpreadDays());
        assertEquals(LogDetectionTuningSource.SOURCE_DEFAULT, live.fleetSource());
    }

    @Test
    void aSwitchWriteDoesNotMoveTheTuningNumbers() {
        service.updateSettings("actor", body("fleet_finding_min_devices", 7, "budget_median_device_week", 2));
        service.updateSettings("actor", body("enabled", true, "shadow_days", 3));
        service.updateSettings("actor", body("p2_enabled", false));
        service.updateSettings("actor", body("notify_critical", true));
        assertEquals(new Tuning(7, 2, 5, 20, 1, 500), repo.settings.tuning());
    }

    @Test
    void shadowDaysAloneWithATuningKeyAndAnUnknownKeyAreRefused() {
        assertEquals(400, service.updateSettings("actor", body("shadow_days", 3, "budget_fleet_day", 30)).refusal().status());
        var unknown = service.updateSettings("actor", body("budget_fleet_day", 30, "budget_weekly", 3)).refusal();
        assertEquals("budget_weekly: not a log detection setting", unknown.message());
        assertEquals(400, service.updateSettings("actor", Map.of()).refusal().status());
        assertEquals(403, service.updateSettings(null, body("budget_fleet_day", 30)).refusal().status());
    }
}
