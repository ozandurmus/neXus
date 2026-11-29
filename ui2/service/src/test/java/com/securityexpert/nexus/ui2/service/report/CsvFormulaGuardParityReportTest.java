package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.export.CsvGuardCases;

/** Report CSV cell writer (also used by the zone matrix evidence report) against the shared independent rule. */
class CsvFormulaGuardParityReportTest {

    private static final long[] SEEDS = {20261129L, 7L};

    @Test
    void reportCsvCellAgreesWithTheIndependentRuleForEverySeededCell() {
        for (long seed : SEEDS) {
            CsvGuardCases.assertCoverage(CsvGuardCases.verify("CsvReportRenderer.cell", seed, CsvReportRenderer::cell, true));
        }
    }

    @Test
    void aPlainNegativeNumberIsPrefixedByTheReportWriterToday() {
        assertEquals("'-12", CsvGuardCases.negativeNumberDecoded(CsvReportRenderer::cell));
    }
}
