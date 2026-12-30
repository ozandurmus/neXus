package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Sample;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;

/** Ledger step L11: the two counter day words. Synthetic data only. */
class RouCounterCoverageTest {
    private static final Instant START = Instant.parse("2026-11-30T00:00:00Z");
    private static final Instant END = Instant.parse("2026-12-01T00:00:00Z");

    private static Sample at(String time, long hits, String marker) {
        return new Sample("t", Instant.parse(time), hits, null, null, marker, 1);
    }

    private static final List<Sample> QUIET = List.of(at("2026-11-29T20:00:00Z", 5, "FIRST_SAMPLE"), at("2026-11-30T12:00:00Z", 5, "CONTINUES"),
        at("2026-12-01T02:00:00Z", 5, "CONTINUES"));

    private static boolean quiet(String vendor, List<Sample> series) {
        return RouCounterCoverage.quietAcrossDay(vendor, List.of(series), START, END, Duration.ofHours(72));
    }

    @Test
    void onlyAnUnbrokenUnchangedSeriesAroundTheWholeDayIsQuiet() {
        assertTrue(quiet("PAN", QUIET));
        assertFalse(quiet("CP", QUIET)); // aggregation unmeasured: a Check Point zero covers nothing
        assertFalse(quiet("PAN", QUIET.subList(0, 2))); // the day end is not bracketed
        assertFalse(quiet("PAN", QUIET.subList(1, 3))); // nor the start
        assertFalse(quiet("PAN", List.of(QUIET.get(0), at("2026-12-01T02:00:00Z", 6, "CONTINUES"))));
        assertFalse(quiet("PAN", List.of(QUIET.get(0), at("2026-12-01T02:00:00Z", 5, "REAPPEARED"))));
        assertFalse(quiet("PAN", List.of(at("2026-11-20T00:00:00Z", 5, "FIRST_SAMPLE"), at("2026-12-01T02:00:00Z", 5, "CONTINUES"))));
        assertFalse(RouCounterCoverage.quietAcrossDay("PAN", List.of(QUIET, List.of()), START, END, Duration.ofHours(72)));
        assertFalse(RouCounterCoverage.quietAcrossDay("PAN", List.of(), START, END, Duration.ofHours(72)));
    }

    @Test
    void wordPrecedence() {
        for (CoverageWord log : CoverageWord.values()) {
            assertEquals(log, RouCounterCoverage.word(log, true, true, true)); // rows: the counter is context only
            assertEquals(log, RouCounterCoverage.word(log, false, false, false));
        }
        assertEquals(CoverageWord.COUNTER_COVERED, RouCounterCoverage.word(CoverageWord.NOT_LOGGED, false, false, true));
        assertEquals(CoverageWord.COVERED, RouCounterCoverage.word(CoverageWord.COVERED, false, false, true));
        assertEquals(CoverageWord.RULE_CHANGED, RouCounterCoverage.word(CoverageWord.RULE_CHANGED, false, false, true));
        assertEquals(CoverageWord.LOG_COUNTER_MISMATCH, RouCounterCoverage.word(CoverageWord.COVERED, false, true, false));
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, RouCounterCoverage.word(CoverageWord.PARTIAL_GATEWAYS, false, true, false));
    }
}
