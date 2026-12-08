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
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(2_000_000L, 50_000_000L, clock.instant(), "a");
        var limits = service.limits();
        assertEquals(2_000_000L, limits.maxRows()); assertEquals(50_000_000L, limits.maxBytes()); assertEquals(12_500_000L, limits.maxCompressedBytes());
        assertEquals(LedgerUploadLimits.Source.SETTING, limits.source());
    }

    @Test void storedValuesEqualToTheDefaultsReadAsTheDefaultSource() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, clock.instant(), "a");
        assertEquals(LedgerUploadLimits.Source.DEFAULT, service.limits().source());
    }

    @Test void aRowOutsideTheBoundsIsNotTrustedAndGivesTheDefaults() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(30_000_000L, 1_000_000_000L, clock.instant(), "a");
        assertEquals(LedgerUploadLimits.defaults(), service.limits());
    }

    @Test void theReadIsCachedForSixtySecondsAndThenReadAgain() {
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(2_000_000L, 50_000_000L, clock.instant(), "a");
        service.limits(); service.limits();
        assertEquals(1, repository.reads);
        clock.advance(Duration.ofSeconds(59)); service.limits();
        assertEquals(1, repository.reads);
        repository.stored = new com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository.Settings(3_000_000L, 50_000_000L, clock.instant(), "a");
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
        assertEquals("actor-synth:3000000:80000000", repository.writes.get(2));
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
        assertEquals(Map.of("max_rows", 10_000_000L, "max_bytes", 1_000_000_000L, "max_compressed_bytes", 250_000_000L), read.get("defaults"));
        assertEquals(Map.of("min_rows", 100_000L, "max_rows", 20_000_000L, "min_bytes", 10_000_000L, "max_bytes", 1_000_000_000L), read.get("bounds"));
        assertEquals("DEFAULT", read.get("source"));
    }
}
