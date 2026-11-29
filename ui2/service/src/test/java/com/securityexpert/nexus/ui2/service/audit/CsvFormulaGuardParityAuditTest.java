package com.securityexpert.nexus.ui2.service.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobEvent;
import com.securityexpert.nexus.ui2.service.export.CsvGuardCases;

/** Operations job export cell writer against the shared independent formula-guard rule (see {@link CsvGuardCases}). */
class CsvFormulaGuardParityAuditTest {

    private static final long[] SEEDS = {20261129L, 7L};

    @Test
    void jobLogCsvCellAgreesWithTheIndependentRuleForEverySeededCell() {
        for (long seed : SEEDS) {
            CsvGuardCases.assertCoverage(CsvGuardCases.verify("JobLogQueryService.csvCell", seed, JobLogQueryService::csvCell, false));
        }
    }

    @Test
    void aPlainNegativeNumberIsPrefixedByTheJobLogWriterToday() {
        assertEquals("'-12", CsvGuardCases.negativeNumberDecoded(JobLogQueryService::csvCell));
    }

    @Test
    void jobExportPrefixesAPlantedFormulaInEveryFreeTextColumn() {
        String planted = "=HYPERLINK(\"http://192.0.2.1/x\")";
        for (String lead : List.of("", " ", "\n", "\u0001", "\t")) {
            String cell = lead + planted;
            String csv = JobLogQueryService.toCsv(List.of(new JobEvent("job-1", "cp_gateway_backup", "dev-1", cell, "FAILED", "FAILURE",
                    cell, Instant.parse("2026-09-22T11:43:23Z"), Instant.parse("2026-09-22T11:44:46Z"), 83_000L)));
            List<String> row = CsvGuardCases.readRecords(csv).get(1);
            String where = "lead " + CsvGuardCases.show(lead) + " file " + CsvGuardCases.show(csv);
            assertEquals("'" + cell, row.get(2), "device name column, " + where);
            assertEquals("'" + cell, row.get(9), "terminal reason column, " + where);
            assertTrue(csv.contains("\"'" + lead + "=HYPERLINK(\"\"http://192.0.2.1/x\"\")\""), where);
        }
    }
}
