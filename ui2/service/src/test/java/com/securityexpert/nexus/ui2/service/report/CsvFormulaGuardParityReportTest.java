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

    /**
     * The XLSX writer takes its text through the same guard as the CSV writer (POL-01, PO 2026-12-07): the guard alone
     * agrees with the independent rule for every seeded cell, and an XLSX text cell is exactly the guarded text.
     */
    @Test
    void xlsxTextCellsAgreeWithTheSameIndependentRule() throws Exception {
        for (long seed : SEEDS) {
            CsvGuardCases.assertCoverage(CsvGuardCases.verify("CsvReportRenderer.guard (XLSX text cell)", seed,
                    value -> "\"" + CsvReportRenderer.guard(value).replace("\"", "\"\"") + "\"", true));
        }
        var table = new ReportDocument.Table("t", "Cells", ReportBuilder.columns("a", "Value"),
                java.util.List.of(java.util.List.of(ReportDocument.Cell.text("=1+1")), java.util.List.of(ReportDocument.Cell.text("+1")),
                        java.util.List.of(ReportDocument.Cell.text("-12")), java.util.List.of(ReportDocument.Cell.text("@SUM(A1)")),
                        java.util.List.of(ReportDocument.Cell.text("\tx")), java.util.List.of(ReportDocument.Cell.text(" =1")),
                        java.util.List.of(ReportDocument.Cell.text("FW-TANGO-04"))), "none");
        var doc = new ReportDocument("RPT-03", "Guard", "Operations", "q", java.time.Instant.parse("2026-11-05T09:00:00Z"), "RAW",
                java.util.Map.of(), java.util.List.of(), java.util.List.of(),
                java.util.List.of(new ReportDocument.Section("s", "S", java.util.List.of(), java.util.List.of(),
                        java.util.List.of(table), java.util.List.of())));
        try (var wb = new org.apache.poi.xssf.usermodel.XSSFWorkbook(new java.io.ByteArrayInputStream(new XlsxReportRenderer().render(doc)))) {
            var sheet = wb.getSheetAt(1);
            java.util.List<String> got = new java.util.ArrayList<>();
            for (int r = 2; r <= 8; r++) got.add(sheet.getRow(r).getCell(0).getStringCellValue());
            assertEquals(java.util.List.of("'=1+1", "'+1", "'-12", "'@SUM(A1)", "'\tx", "' =1", "FW-TANGO-04"), got);
        }
    }

    @Test
    void aPlainNegativeNumberIsPrefixedByTheReportWriterToday() {
        assertEquals("'-12", CsvGuardCases.negativeNumberDecoded(CsvReportRenderer::cell));
    }
}
