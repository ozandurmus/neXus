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

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository;

/**
 * The evidence thresholds of the ledger settings (D9 tolerance, L9 cap and minimum days): defaults, set / reset, the changed flag, the
 * bounds and the pair rule refused with a named code, a PUT of other keys keeping them, the audited column list. Synthetic values only.
 */
class RouLedgerEvidenceSettingsServiceTest {
    final MutableTestClock clock = new MutableTestClock(Instant.parse("2026-12-05T10:00:00Z"));
    final FakeRouLedgerSettingsRepository repository = new FakeRouLedgerSettingsRepository(clock);
    final RouLedgerSettingsService service = new RouLedgerSettingsService(repository, clock);

    static Map<String, Object> body(Object... pairs) {
        var body = new LinkedHashMap<String, Object>();
        for (int i = 0; i < pairs.length; i += 2) body.put((String) pairs[i], pairs[i + 1]);
        return body;
    }

    @Test void noRowAndAFailingReadGiveTheDefaultsAndNeverThrow() {
        var none = service.evidence();
        assertEquals(0, none.toleranceBp()); assertEquals(200, none.valueSetMaxEntries()); assertEquals(30, none.minValueSetDays());
        assertEquals(LedgerUploadLimits.Source.DEFAULT, none.source());
        repository.failReads = true;
        var other = new RouLedgerSettingsService(repository, clock);
        assertEquals(LedgerEvidenceThresholds.defaults(), other.evidence());
        assertThrows(IllegalStateException.class, other::read, "the route reports a read failure, it does not hide it");
    }

    @Test void theReadCarriesTheValuesTheDefaultsTheBoundsAndTheSource() {
        var out = service.read();
        assertEquals(0, out.get("unattributable_tolerance_bp")); assertEquals(200, out.get("value_set_max_entries")); assertEquals(30, out.get("min_value_set_days"));
        assertEquals("DEFAULT", out.get("evidence_source"));
        @SuppressWarnings("unchecked") var defaults = (Map<String, Object>) out.get("defaults");
        assertEquals(0, defaults.get("unattributable_tolerance_bp")); assertEquals(200, defaults.get("value_set_max_entries")); assertEquals(30, defaults.get("min_value_set_days"));
        @SuppressWarnings("unchecked") var bounds = (Map<String, Object>) out.get("bounds");
        assertEquals(10_000, bounds.get("max_unattributable_tolerance_bp"));
        assertEquals(10, bounds.get("min_value_set_max_entries")); assertEquals(1000, bounds.get("max_value_set_max_entries"));
        assertEquals(7, bounds.get("min_min_value_set_days")); assertEquals(90, bounds.get("max_min_value_set_days"));
    }

    @Test void aSetStoresTheThresholdsDropsTheCacheAndTheNextEvaluationSeesThemAtOnce() {
        assertEquals(30, service.evidence().minValueSetDays());
        var out = service.set("actor-synth", body("unattributable_tolerance_bp", 250, "value_set_max_entries", 500, "min_value_set_days", 14));
        assertEquals(true, out.get("changed"));
        assertEquals(250, out.get("unattributable_tolerance_bp")); assertEquals("SETTING", out.get("evidence_source"));
        var now = service.evidence();
        assertEquals(250, now.toleranceBp()); assertEquals(500, now.valueSetMaxEntries()); assertEquals(14, now.minValueSetDays());
        assertEquals("2.5", now.tolerancePercent());
        assertEquals(java.util.List.of("250:500:14"), repository.evidenceWrites);
        assertEquals("actor-synth:10000000:1000000000:90:400", repository.writes.get(0), "the limits and windows keep their defaults");
    }

    @Test void theSameValuesAreANoOpAndAResetToTheDefaultsReadsAsTheDefaultSource() {
        service.set("actor-synth", body("unattributable_tolerance_bp", 100));
        assertEquals(false, service.set("actor-synth", body("unattributable_tolerance_bp", 100)).get("changed"));
        assertEquals(1, repository.writes.size());
        var reset = service.set("actor-synth", body("unattributable_tolerance_bp", 0, "value_set_max_entries", 200, "min_value_set_days", 30));
        assertEquals(true, reset.get("changed"));
        assertEquals("DEFAULT", reset.get("evidence_source"));
        assertEquals(LedgerEvidenceThresholds.defaults(), service.evidence());
    }

    @Test void aPutOfOnlyLimitsOrRetentionKeepsTheThresholds() {
        service.set("actor-synth", body("unattributable_tolerance_bp", 250, "value_set_max_entries", 500, "min_value_set_days", 14));
        var limits = service.set("actor-synth", body("max_rows", 3_000_000L));
        assertEquals(250, limits.get("unattributable_tolerance_bp")); assertEquals(500, limits.get("value_set_max_entries")); assertEquals(14, limits.get("min_value_set_days"));
        var retention = service.set("actor-synth", body("value_set_retention_days", 60));
        assertEquals(14, retention.get("min_value_set_days"));
        assertEquals("250:500:14", repository.evidenceWrites.get(repository.evidenceWrites.size() - 1));
        assertEquals(3_000_000L, service.limits().maxRows());
    }

    @Test void aValueOutsideTheBoundsOrNotAWholeNumberIsRefusedWithANamedCodeAndWritesNothing() {
        record Case(String key, Object value, String code) {}
        for (Case c : new Case[] {
                new Case("unattributable_tolerance_bp", -1, "INVALID_UNATTRIBUTABLE_TOLERANCE_BP"),
                new Case("unattributable_tolerance_bp", 10_001, "INVALID_UNATTRIBUTABLE_TOLERANCE_BP"),
                new Case("unattributable_tolerance_bp", 2.5, "INVALID_UNATTRIBUTABLE_TOLERANCE_BP"),
                new Case("unattributable_tolerance_bp", "250", "INVALID_UNATTRIBUTABLE_TOLERANCE_BP"),
                new Case("value_set_max_entries", 9, "INVALID_VALUE_SET_MAX_ENTRIES"),
                new Case("value_set_max_entries", 1001, "INVALID_VALUE_SET_MAX_ENTRIES"),
                new Case("min_value_set_days", 6, "INVALID_MIN_VALUE_SET_DAYS"),
                new Case("min_value_set_days", 91, "INVALID_MIN_VALUE_SET_DAYS"),
                new Case("min_value_set_days", null, "INVALID_MIN_VALUE_SET_DAYS")}) {
            var refused = assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("actor-synth", body(c.key(), c.value())), c.key() + "=" + c.value());
            assertEquals(c.code(), refused.code());
            assertTrue(refused.getMessage().contains(c.key()), "the words name the field");
        }
        assertTrue(repository.writes.isEmpty(), "a refused value writes nothing");
        assertEquals(0, service.set("actor-synth", body("unattributable_tolerance_bp", 0)).get("unattributable_tolerance_bp"));
        service.set("actor-synth", body("unattributable_tolerance_bp", 10_000, "value_set_max_entries", 10, "min_value_set_days", 7));
        service.set("actor-synth", body("unattributable_tolerance_bp", 0, "value_set_max_entries", 1000, "min_value_set_days", 90));
    }

    @Test void aMinimumAboveTheRetentionWindowIsAContradictingPairAndRefused() {
        var refused = assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("actor-synth", body("value_set_retention_days", 20, "min_value_set_days", 30)));
        assertEquals("MIN_VALUE_SET_DAYS_ABOVE_RETENTION", refused.code());
        service.set("actor-synth", body("value_set_retention_days", 20));
        var alone = assertThrows(RouLedgerSettingsService.Refused.class, () -> service.set("actor-synth", body("min_value_set_days", 21)));
        assertEquals("MIN_VALUE_SET_DAYS_ABOVE_RETENTION", alone.code(), "a minimum above the stored window is refused");
        assertEquals(1, repository.writes.size(), "only the valid retention write happened");
        assertEquals(20, service.set("actor-synth", body("min_value_set_days", 20)).get("min_value_set_days"));
    }

    @Test void shorteningTheWindowBelowAStoredMinimumIsAcceptedWithAPlainWarning() {
        var out = service.set("actor-synth", body("value_set_retention_days", 14));
        assertEquals(14, out.get("value_set_retention_days"));
        String warning = (String) out.get("evidence_warning");
        assertTrue(warning.contains("needs 30 days") && warning.contains("kept 14 days"), warning);
        assertTrue(((String) out.get("warning")).contains(warning));
        assertTrue(service.read().containsKey("evidence_warning"), "the read keeps saying it while the pair contradicts");
    }

    @Test void raisingTheToleranceAndLoweringTheCapWarnAndNeverRefuse() {
        var out = service.set("actor-synth", body("unattributable_tolerance_bp", 500, "value_set_max_entries", 50));
        String warning = (String) out.get("evidence_warning");
        assertTrue(warning.contains("5 %") && warning.contains("not rewritten"), warning);
        assertTrue(warning.contains("more than 50 ranges"), warning);
        var lowerAgain = service.set("actor-synth", body("unattributable_tolerance_bp", 100));
        assertNull(lowerAgain.get("evidence_warning"), "lowering the tolerance is stricter and needs no warning");
    }

    @Test void aHandEditedRowOutsideTheBoundsIsNotTrustedAndGivesTheDefaults() {
        repository.stored = new RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 90, 400, 20_000, 200, 30, clock.instant(), "a");
        assertEquals(LedgerEvidenceThresholds.defaults(), service.evidence());
    }

    @Test void theReadIsCachedForSixtySecondsThenReadAgain() {
        repository.stored = new RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 90, 400, 100, 200, 30, clock.instant(), "a");
        service.evidence(); service.evidence();
        assertEquals(1, repository.reads);
        repository.stored = new RouLedgerSettingsRepository.Settings(10_000_000L, 1_000_000_000L, 90, 400, 300, 200, 30, clock.instant(), "a");
        clock.advance(Duration.ofSeconds(59));
        assertEquals(100, service.evidence().toleranceBp());
        clock.advance(Duration.ofSeconds(2));
        assertEquals(300, service.evidence().toleranceBp());
    }

    @Test void theToleranceCompareIsWholeNumberArithmeticAndNeverAboveForNoRow() {
        assertTrue(LedgerEvidenceThresholds.above(1, 400, 0));
        assertFalse(LedgerEvidenceThresholds.above(0, 400, 0), "no unattributable row is never above");
        assertFalse(LedgerEvidenceThresholds.above(1, 400, 25), "exactly 0.25 % is not above 0.25 %");
        assertTrue(LedgerEvidenceThresholds.above(2, 400, 25));
        assertFalse(LedgerEvidenceThresholds.above(400, 400, 10_000), "100 % tolerates every row");
        assertEquals("0", LedgerEvidenceThresholds.percent(0)); assertEquals("2.5", LedgerEvidenceThresholds.percent(250));
        assertEquals("0.05", LedgerEvidenceThresholds.percent(5)); assertEquals("100", LedgerEvidenceThresholds.percent(10_000));
    }
}
