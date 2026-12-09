package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The ledger upload limits setting: defaults, the 60 s cache on an injected clock, the read fallback, validation and the warning. Synthetic values only. */
class RouLedgerSettingsServiceTest {
    final MutableTestClock clock = new MutableTestClock(Instant.parse("2026-12-05T10:00:00Z"));
    final FakeRouLedgerSettingsRepository repository = new FakeRouLedgerSettingsRepository(clock);
    final RouLedgerSettingsService service = new RouLedgerSettingsService(repository, clock);

    static Map<String, Object> body(Object rows, Object bytes) {
        var body = new LinkedHashMap<String, Object>();
        if (rows != null) body.put("max_rows", rows);
        if (bytes != null) body.put("max_bytes", bytes);
        return body;
    }

    @Test void noRowGivesTheDefaultsAndTheDefaultSource() {
        var limits = service.limits();
        assertEquals(10_000_000L, limits.maxRows()); assertEquals(1_000_000_000L, limits.maxBytes()); assertEquals(250_000_000L, limits.maxCompressedBytes());
        assertEquals(LedgerUploadLimits.Source.DEFAULT, limits.source());
    }

    @Test void aFailingReadGivesTheDefaultsAndNeverThrows() {
        repository.failReads = true;
        var limits = service.limits();
        assertEquals(LedgerUploadLimits.defaults(), limits);
        assertThrows(IllegalStateException.class, service::read, "the settings route reports a read failure, it does not hide it");
    }

    @Test void aStoredValueIsUsedAndTheCompressedLimitIsAQuarterOfTheBytes() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(2_000_000L, 50_000_000L, 90, 400, clock.instant(), "a");
        var limits = service.limits();
        assertEquals(2_000_000L, limits.maxRows()); assertEquals(50_000_000L, limits.maxBytes()); assertEquals(12_500_000L, limits.maxCompressedBytes());
        assertEquals(LedgerUploadLimits.Source.SETTING, limits.source());
    }

    @Test void storedValuesEqualToTheDefaultsReadAsTheDefaultSource() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 90, 400, clock.instant(), "a");
        assertEquals(LedgerUploadLimits.Source.DEFAULT, service.limits().source());
    }

    @Test void aRowOutsideTheBoundsIsNotTrustedAndGivesTheDefaults() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(30_000_000L, 1_000_000_000L, 90, 400, clock.instant(), "a");
        assertEquals(LedgerUploadLimits.defaults(), service.limits());
    }

    @Test void theReadIsCachedForSixtySecondsAndThenReadAgain() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(2_000_000L, 50_000_000L, 90, 400, clock.instant(), "a");
        service.limits(); service.limits();
        assertEquals(1, repository.reads);
        clock.advance(Duration.ofSeconds(59)); service.limits();
        assertEquals(1, repository.reads);
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(3_000_000L, 50_000_000L, 90, 400, clock.instant(), "a");
        assertEquals(2_000_000L, service.limits().maxRows(), "still the cached value");
        clock.advance(Duration.ofSeconds(2));
        assertEquals(3_000_000L, service.limits().maxRows());
        assertEquals(2, repository.reads);
    }

    @Test void aSetStoresBothValuesDropsTheCacheAndAnAbsentKeyKeepsTheStoredValue() {
        var first = service.set("actor-synth", body(2_000_000L, 50_000_000L));
        assertEquals(true, first.get("changed")); assertEquals(2_000_000L, first.get("max_rows")); assertEquals(50_000_000L, first.get("max_bytes"));
        assertEquals(12_500_000L, first.get("max_compressed_bytes")); assertEquals("SETTING", first.get("source"));
        assertEquals(2_000_000L, service.limits().maxRows(), "the next upload sees the new value at once");
        var rowsOnly = service.set("actor-synth", body(3_000_000L, null));
        assertEquals(3_000_000L, rowsOnly.get("max_rows")); assertEquals(50_000_000L, rowsOnly.get("max_bytes"));
        var bytesOnly = service.set("actor-synth", body(null, 80_000_000L));
        assertEquals(3_000_000L, bytesOnly.get("max_rows")); assertEquals(80_000_000L, bytesOnly.get("max_bytes"));
        assertEquals(3, repository.writes.size());
        assertEquals("actor-synth:3000000:80000000:90:400", repository.writes.get(2));
    }

    @Test void theSameValuesAreANoOpThatWritesNothing() {
        service.set("actor-synth", body(2_000_000L, 50_000_000L));
        var again = service.set("actor-synth", body(2_000_000L, 50_000_000L));
        assertEquals(false, again.get("changed"));
        assertEquals(1, repository.writes.size());
    }

    @Test void theDefaultsAreStoredLikeAnyOtherValue() {
        service.set("actor-synth", body(2_000_000L, 50_000_000L));
        var back = service.set("actor-synth", body(10_000_000L, 1_000_000_000L));
        assertEquals("DEFAULT", back.get("source")); assertEquals(true, back.get("changed"));
    }

    @Test void valuesOutsideTheMeasuredBoundsOrNotWholeNumbersAreRefusedWithTheBound() {
        Object[][] bad = {
            {99_999L, null, "max_rows must be a whole number from 100000 to 20000000"},
            {20_000_001L, null, "from 100000 to 20000000"},
            {null, 9_999_999L, "max_bytes must be a whole number from 10000000 to 1000000000"},
            {null, 1_000_000_001L, "from 10000000 to 1000000000"},
            {"abc", null, "max_rows must be a whole number"},
            {1.5d, null, "max_rows must be a whole number"},
            {true, null, "max_rows must be a whole number"},
            {null, "1000000", "max_bytes must be a whole number"}};
        for (Object[] row : bad) {
            var refused = assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("actor-synth", body(row[0], row[1])), String.valueOf(row[2]));
            assertTrue(refused.getMessage().contains((String) row[2]), refused.getMessage());
        }
        assertTrue(repository.writes.isEmpty(), "a refused value writes nothing");
        assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("a", Map.of()));
        assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("a", null));
        assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("a", Map.of("max_rows", 200_000L, "other", 1L)));
    }

    @Test void theBoundsAreInclusive() {
        service.set("a", body(100_000L, 10_000_000L));
        assertEquals(100_000L, service.limits().maxRows());
        service.set("a", body(20_000_000L, 1_000_000_000L));
        assertEquals(20_000_000L, service.limits().maxRows());
    }

    @Test void theTimeWarningIsOnlyAboveTheDefaultRowLimitAndIsComputedFromTheBudget() {
        assertNull(service.set("a", body(10_000_000L, null)).get("warning"));
        assertNull(service.set("a", body(5_000_000L, null)).get("warning"));
        var warned = service.set("a", body(15_000_000L, null));
        String warning = (String) warned.get("warning");
        assertTrue(warning.contains("about 11 million rows"), warning);
        assertTrue(warning.contains("108 seconds per million rows"), warning);
        assertTrue(warning.contains("20-minute"), warning);
        assertEquals(1_200L / 108L, LedgerUploadLimits.wallTimeRowsMillions());
        assertEquals(15_000_000L, warned.get("max_rows"), "a warning never refuses");
        assertFalse(service.set("a", body(10_000_000L, null)).containsKey("warning"));
    }

    @Test void theReadAnswerHasTheDefaultsAndTheBounds() {
        var read = service.read();
        assertEquals(Map.of("max_rows", 10_000_000L, "max_bytes", 1_000_000_000L, "max_compressed_bytes", 250_000_000L,
            "value_set_retention_days", 90, "removal_retention_days", 400,
            "unattributable_tolerance_bp", 0, "value_set_max_entries", 200, "min_value_set_days", 30), read.get("defaults"));
        assertEquals(Map.ofEntries(Map.entry("min_rows", 100_000L), Map.entry("max_rows", 20_000_000L), Map.entry("min_bytes", 10_000_000L),
            Map.entry("max_bytes", 1_000_000_000L), Map.entry("min_value_set_retention_days", 1), Map.entry("max_value_set_retention_days", 90),
            Map.entry("min_removal_retention_days", 100), Map.entry("max_removal_retention_days", 800),
            Map.entry("min_unattributable_tolerance_bp", 0), Map.entry("max_unattributable_tolerance_bp", 10_000),
            Map.entry("min_value_set_max_entries", 10), Map.entry("max_value_set_max_entries", 1000),
            Map.entry("min_min_value_set_days", 7), Map.entry("max_min_value_set_days", 90)), read.get("bounds"));
        assertEquals("DEFAULT", read.get("source"));
        assertEquals(90, read.get("value_set_retention_days")); assertEquals(400, read.get("removal_retention_days"));
        assertEquals("DEFAULT", read.get("retention_source"));
    }

    // ---- retention windows (value sets, removed rules and members)

    static Map<String, Object> days(Object valueSetDays, Object removalDays) {
        var body = new LinkedHashMap<String, Object>();
        if (valueSetDays != null) body.put("value_set_retention_days", valueSetDays);
        if (removalDays != null) body.put("removal_retention_days", removalDays);
        return body;
    }

    @Test void noRowGivesNinetyAndFourHundredDays() {
        var windows = service.retention();
        assertEquals(90, windows.valueSetDays()); assertEquals(400, windows.removalDays());
        assertEquals(LedgerUploadLimits.Source.DEFAULT, windows.source());
        assertEquals(LedgerRetentionWindows.defaults(), windows);
    }

    @Test void aFailingReadGivesTheDefaultWindowsAndNeverThrows() {
        repository.failReads = true;
        assertEquals(LedgerRetentionWindows.defaults(), service.retention());
    }

    @Test void storedWindowsAreUsedAndTheSourceSaysSetting() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 30, 150, clock.instant(), "a");
        var windows = service.retention();
        assertEquals(30, windows.valueSetDays()); assertEquals(150, windows.removalDays()); assertEquals(LedgerUploadLimits.Source.SETTING, windows.source());
        assertEquals(LedgerUploadLimits.Source.DEFAULT, service.limits().source(), "the limits' own source is separate");
    }

    @Test void aRowOutsideTheWindowBoundsIsNotTrusted() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 120, 400, clock.instant(), "a");
        assertEquals(LedgerRetentionWindows.defaults(), service.retention());
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 90, 50, clock.instant(), "a");
        clock.advance(Duration.ofSeconds(61));
        assertEquals(LedgerRetentionWindows.defaults(), service.retention());
    }

    @Test void limitsAndWindowsShareOneCachedRead() {
        service.limits(); service.retention(); service.limits();
        assertEquals(1, repository.reads);
        service.set("a", days(30, null));
        assertEquals(30, service.retention().valueSetDays(), "a write drops the cache");
    }

    @Test void aSetStoresEitherWindowAloneAndAnAbsentKeyKeepsTheOtherValueAndTheLimits() {
        service.set("actor-synth", body(2_000_000L, 50_000_000L));
        var first = service.set("actor-synth", days(30, null));
        assertEquals(30, first.get("value_set_retention_days")); assertEquals(400, first.get("removal_retention_days"));
        assertEquals(2_000_000L, first.get("max_rows")); assertEquals(true, first.get("changed")); assertEquals("SETTING", first.get("retention_source"));
        var second = service.set("actor-synth", days(null, 150));
        assertEquals(30, second.get("value_set_retention_days")); assertEquals(150, second.get("removal_retention_days"));
        assertEquals("actor-synth:2000000:50000000:30:150", repository.writes.get(2));
        var both = service.set("actor-synth", new LinkedHashMap<>(Map.of("max_rows", 3_000_000L, "value_set_retention_days", 60)));
        assertEquals(3_000_000L, both.get("max_rows")); assertEquals(60, both.get("value_set_retention_days")); assertEquals(150, both.get("removal_retention_days"));
    }

    @Test void theSameWindowIsANoOpThatWritesNothing() {
        service.set("a", days(30, 150));
        var again = service.set("a", days(30, 150));
        assertEquals(false, again.get("changed"));
        assertFalse(again.containsKey("warning")); assertFalse(again.containsKey("retention_warning"));
        assertEquals(1, repository.writes.size());
        assertEquals(true, service.set("a", days(90, 400)).get("changed"), "the defaults are a change from the stored 30/150");
    }

    @Test void windowsOutsideTheirBoundsOrNotWholeNumbersAreRefusedWithTheBoundAndTheReason() {
        Object[][] bad = {
            {0, null, "value_set_retention_days must be a whole number of days from 1 to 90"},
            {91, null, "from 1 to 90: observed value sets are tuple-derived traffic metadata"},
            {null, 99, "removal_retention_days must be a whole number of days from 100 to 800"},
            {null, 801, "from 100 to 800"},
            {null, 99, "the 90-day evidence of a removed rule would not survive"},
            {"30", null, "value_set_retention_days must be a whole number"},
            {30.5d, null, "value_set_retention_days must be a whole number"},
            {true, null, "value_set_retention_days must be a whole number"},
            {null, "400", "removal_retention_days must be a whole number"}};
        for (Object[] row : bad) {
            var refused = assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("a", days(row[0], row[1])), String.valueOf(row[2]));
            assertTrue(refused.getMessage().contains((String) row[2]), refused.getMessage());
        }
        var nullValue = new LinkedHashMap<String, Object>(); nullValue.put("value_set_retention_days", null);
        assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("a", nullValue));
        assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("a", new LinkedHashMap<>(Map.of("value_set_retention_days", 30, "unknown_key", 1))));
        assertTrue(repository.writes.isEmpty(), "a refused value writes nothing");
    }

    @Test void theWindowBoundsAreInclusive() {
        service.set("a", days(1, 100));
        assertEquals(1, service.retention().valueSetDays()); assertEquals(100, service.retention().removalDays());
        service.set("a", days(90, 800));
        assertEquals(90, service.retention().valueSetDays()); assertEquals(800, service.retention().removalDays());
    }

    @Test void theIrreversibilityWarningIsOnlyForAValueLowerThanTheStoredOneAndNeverRefuses() {
        assertFalse(service.set("a", days(90, 400)).containsKey("warning"), "the default over no row is not a lowering");
        var lowered = service.set("a", days(30, null));
        String warning = (String) lowered.get("warning");
        assertTrue(warning.contains("next hourly pass removes observed value sets older than 30 days") && warning.contains("this cannot be undone"), warning);
        assertEquals(warning, lowered.get("retention_warning"));
        assertEquals(30, lowered.get("value_set_retention_days"), "a warning never refuses");
        var raised = service.set("a", days(60, null));
        assertFalse(raised.containsKey("warning"), "a longer window warns of nothing");
        var removal = service.set("a", days(null, 120));
        assertTrue(((String) removal.get("warning")).contains("removed more than 120 days ago (now 400 days); this cannot be undone"), (String) removal.get("warning"));
        var both = service.set("a", days(10, 100));
        String text = (String) both.get("warning");
        assertTrue(text.contains("older than 10 days") && text.contains("more than 100 days ago"), text);
        assertFalse(service.read().containsKey("retention_warning"), "the warning belongs to the write answer only");
    }

    @Test void aRowWarningAndARetentionWarningAreJoinedInOneWarningSentence() {
        service.set("a", days(60, null));
        var both = service.set("a", new LinkedHashMap<>(Map.of("max_rows", 15_000_000L, "value_set_retention_days", 30)));
        String warning = (String) both.get("warning");
        assertTrue(warning.contains("about 11 million rows") && warning.contains("this cannot be undone"), warning);
        assertFalse(((String) both.get("retention_warning")).contains("million rows"));
    }
}
