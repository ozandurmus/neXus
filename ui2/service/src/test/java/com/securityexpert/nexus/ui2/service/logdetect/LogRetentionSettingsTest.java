package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Retention;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning;

/**
 * The retention ages of the log detection engine on the settings route (V356): the defaults and the ranges in the read, every
 * range edge and one outside it, the types, the pair rule, nothing written on a refusal, the audited write and the no-op write.
 * The role gate of the route is covered by {@code LogFindingSecurityRouteTest}. Synthetic values; the clock is fixed.
 */
class LogRetentionSettingsTest {
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T12:00:00Z"), ZoneOffset.UTC);

    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final LogFindingReadService service = new LogFindingReadService(repo, CLOCK);

    private static Map<String, Object> body(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @Test
    void theReadCarriesTheDefaultsAndTheirRanges() {
        Map<String, Object> s = service.settings();
        assertEquals(30, s.get("retention_event_count_days"));
        assertEquals(180, s.get("retention_keep_days"));
        Map<String, Object> limits = map(s.get("retention_limits"));
        assertEquals(Map.of("default", 30, "min", 14, "max", 90), limits.get("retention_event_count_days"));
        assertEquals(Map.of("default", 180, "min", 90, "max", 730), limits.get("retention_keep_days"));
    }

    @Test
    void everyRangeEdgeIsAcceptedAndOneOutsideEachEdgeIsRefusedWithTheRangeNotTheInput() {
        Object[][] edges = {{"retention_event_count_days", 14, 90}, {"retention_keep_days", 90, 730}};
        for (Object[] e : edges) {
            String key = (String) e[0];
            int min = (Integer) e[1];
            int max = (Integer) e[2];
            assertTrue(service.updateSettings("actor", body(key, min)).isOk(), key + " at " + min);
            assertTrue(service.updateSettings("actor", body(key, max)).isOk(), key + " at " + max);
            for (int bad : new int[] {min - 1, max + 1, 0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
                var refused = service.updateSettings("actor", body(key, bad)).refusal();
                assertNotNull(refused, key + " " + bad);
                assertEquals(400, refused.status());
                assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
                assertEquals(key + ": must be a whole number of days from " + min + " to " + max, refused.message());
            }
        }
        // 13, 91, 89 and 731 by name, the four edges of the brief
        assertEquals(400, service.updateSettings("actor", body("retention_event_count_days", 13)).refusal().status());
        assertEquals(400, service.updateSettings("actor", body("retention_event_count_days", 91)).refusal().status());
        assertEquals(400, service.updateSettings("actor", body("retention_keep_days", 89)).refusal().status());
        assertEquals(400, service.updateSettings("actor", body("retention_keep_days", 731)).refusal().status());
    }

    @Test
    void aWrongTypeIsRefusedWithoutEchoingTheValue() {
        String secretShaped = "tok" + "en-" + Long.toHexString(123456789L);
        for (Object bad : new Object[] {"45", true, 45.5, "abc", secretShaped, List.of(45), Map.of("a", 1), Double.NaN}) {
            var refused = service.updateSettings("actor", body("retention_event_count_days", bad)).refusal();
            assertNotNull(refused, String.valueOf(bad));
            assertEquals("retention_event_count_days: must be a whole number of days from 14 to 90", refused.message());
            assertFalse(refused.message().contains(secretShaped));
        }
        assertEquals(Retention.DEFAULTS, repo.settings.retention());
    }

    @Test
    void aWholeNumberSentAsADecimalOrALongIsAccepted() {
        assertTrue(service.updateSettings("actor", body("retention_event_count_days", 45.0)).isOk());
        assertEquals(45, service.settings().get("retention_event_count_days"));
        assertTrue(service.updateSettings("actor", body("retention_keep_days", 365L)).isOk());
        assertEquals(365, service.settings().get("retention_keep_days"));
    }

    @Test
    void theRangesAlreadyKeepTheRollUpAgeAtOrBelowTheKeepAge() {
        // the pair rule (roll-up <= keep) is kept as a second line of defence after the ranges; with 14..90 and 90..730 the
        // widest roll-up age equals the narrowest keep age, so no in-range merge can break the order
        assertTrue(service.updateSettings("actor", body("retention_event_count_days", 90, "retention_keep_days", 90)).isOk());
        assertEquals(new Retention(90, 90), repo.settings.retention());
        assertTrue(service.updateSettings("actor", body("retention_keep_days", 730)).isOk());
        assertTrue(service.updateSettings("actor", body("retention_event_count_days", 14)).isOk());
        assertTrue(Retention.MAX_EVENT_COUNT_DAYS <= Retention.MIN_KEEP_DAYS);
    }

    @Test
    void aRefusedKeyWritesNothingEvenWhenAnotherKeyIsValid() {
        var refused = service.updateSettings("actor", body("retention_event_count_days", 45, "retention_keep_days", 89)).refusal();
        assertNotNull(refused);
        assertEquals(Retention.DEFAULTS, repo.settings.retention());
        assertEquals(null, repo.settings.updatedBy(), "no audited write happened");
        var mixed = service.updateSettings("actor", body("retention_keep_days", 365, "budget_fleet_day", 0)).refusal();
        assertNotNull(mixed);
        assertEquals(Retention.DEFAULTS, repo.settings.retention());
        assertEquals(null, repo.settings.updatedBy());
    }

    @Test
    void aValidWriteIsAuditedByTheActorKeepsTheSwitchesAndTheTuningAndSeparatesFromThem() {
        service.updateSettings("actor-1", body("enabled", true, "notify_critical", true, "fleet_finding_min_devices", 7));
        var ok = service.updateSettings("actor-2", body("retention_event_count_days", 45, "retention_keep_days", 365));
        assertTrue(ok.isOk());
        assertEquals("actor-2", repo.settings.updatedBy());
        assertEquals(new Retention(45, 365), repo.settings.retention());
        assertEquals(45, ok.body().get("retention_event_count_days"));
        assertEquals(365, ok.body().get("retention_keep_days"));
        assertEquals(true, ok.body().get("enabled"));
        assertEquals(true, ok.body().get("notify_critical"));
        assertEquals(new Tuning(7, 1, 5, 20, 1, 500), repo.settings.tuning());
        // a switch or tuning write does not move the ages
        service.updateSettings("actor-3", body("p2_enabled", false));
        service.updateSettings("actor-3", body("budget_fleet_day", 25));
        assertEquals(new Retention(45, 365), repo.settings.retention());
    }

    @Test
    void oneKeyAloneMergesOverTheStoredRow() {
        assertTrue(service.updateSettings("actor", body("retention_keep_days", 400)).isOk());
        assertEquals(new Retention(30, 400), repo.settings.retention());
        assertTrue(service.updateSettings("actor", body("retention_event_count_days", 60)).isOk());
        assertEquals(new Retention(60, 400), repo.settings.retention());
    }

    @Test
    void aValueEqualToTheStoredOneIsNotWritten() {
        assertTrue(service.updateSettings("actor-1", body("retention_keep_days", 365)).isOk());
        var before = repo.settings;
        assertTrue(service.updateSettings("actor-2", body("retention_keep_days", 365)).isOk());
        assertEquals(before, repo.settings, "no write, so no audit row and no new updated_by");
        assertEquals("actor-1", repo.settings.updatedBy());
    }

    @Test
    void anUnknownKeyIsStillRefusedAndARetentionKeyAloneIsAValidBody() {
        var unknown = service.updateSettings("actor", body("retention_keep_days", 365, "retention_weeks", 3)).refusal();
        assertEquals("retention_weeks: not a log detection setting", unknown.message());
        assertEquals(Retention.DEFAULTS, repo.settings.retention());
        assertTrue(service.updateSettings("actor", body("retention_event_count_days", 21)).isOk());
        assertEquals(400, service.updateSettings("actor", Map.of()).refusal().status());
        assertEquals(403, service.updateSettings(null, body("retention_keep_days", 365)).refusal().status());
        assertEquals(400, service.updateSettings("actor", body("shadow_days", 3, "retention_keep_days", 365)).refusal().status());
    }
}
