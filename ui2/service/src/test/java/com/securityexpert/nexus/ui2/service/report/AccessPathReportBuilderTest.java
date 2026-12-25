package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.poi.ss.usermodel.BorderStyle;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;

/** ACC-01: the file export of one stored access path run. Synthetic names and documentation addresses only. */
class AccessPathReportBuilderTest {

    private static final String RUN = "11111111-2222-3333-4444-555555555555";

    private static final class Source implements AccessPathReportBuilder.Source {
        final List<Boolean> masked = new ArrayList<>();

        @Override
        public boolean runExists(String runId) {
            return RUN.equals(runId);
        }

        @Override
        public Map<String, Object> export(String runId, boolean maskedView) {
            masked.add(maskedView);
            Map<String, Object> run = new LinkedHashMap<>(Map.of("state", "DONE", "pairsTotal", 2, "pairsDone", 2,
                    "pairsFailed", 0, "verdicts", Map.of("BLOCKED", 1, "OPEN_ROUTE", 1), "excludedUserRules", 3,
                    "ciscoListsIgnored", 1, "firstReadAt", "2026-11-05T08:00:00Z", "readAt", "2026-11-05T08:05:00Z"));
            Map<String, Object> block = rule(1, "FW-TANGO-04", "BLOCKING", "12", "=1+1", "Drop", "BLOCKS_REMAINING");
            block.put("serviceMembers", Map.of("total", 3, "members", List.of(Map.of("group", "synthetic-group",
                    "member", "synthetic-service", "value", "tcp 443", "path", List.of("synthetic-group", "synthetic-inner")))));
            Map<String, Object> blocked = pair("192.0.2.10", "BLOCKED", List.of("NO_COMMON_SERVICE"),
                    List.of(block, rule(2, "FW-TANGO-05", "NOTE", "7", "synthetic-permit", "Accept", "PERMITS")));
            blocked.put("blockingFirewalls", List.of("FW-TANGO-04"));
            blocked.put("blockingRules", List.of(Map.of("firewall", "FW-TANGO-04", "ruleNumber", "12", "name", "=1+1")));
            blocked.put("permittingRules", List.of(Map.of("firewall", "FW-TANGO-05", "ruleNumber", "7", "name", "synthetic-permit")));
            Map<String, Object> open = pair("192.0.2.11", "OPEN_ROUTE", List.of(),
                    List.of(rule(1, "FW-TANGO-05", "NOTE", "7", "synthetic-permit", "Accept", "PERMITS")));
            open.put("commonServices", List.of("tcp 443"));
            open.put("commonServicesComplete", false);
            return Map.of("run", run, "query", Map.of("name", "synthetic check"), "pairs", List.of(blocked, open));
        }

        private static Map<String, Object> pair(String source, String verdict, List<String> reasons,
                List<Map<String, Object>> rules) {
            Map<String, Object> pair = new LinkedHashMap<>();
            pair.put("sourceIp", source);
            pair.put("destinationIp", "198.51.100.20");
            pair.put("service", "tcp:443");
            pair.put("verdict", verdict);
            pair.put("routeReasons", reasons);
            pair.put("firewallCount", 2);
            pair.put("readAt", "2026-11-05T08:05:00Z");
            pair.put("routes", List.of(Map.of("firewalls",
                    List.of(Map.of("name", "FW-TANGO-04"), Map.of("name", "FW-TANGO-05")))));
            pair.put("rules", rules);
            return pair;
        }

        private static Map<String, Object> rule(int order, String firewall, String role, String number, String name,
                String action, String note) {
            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("order", order);
            rule.put("firewall", firewall);
            rule.put("role", role);
            rule.put("ruleNumber", number);
            rule.put("name", name);
            rule.put("uid", "synthetic-uid-" + number);
            rule.put("tufinRuleId", "47" + number);
            rule.put("action", action);
            rule.put("note", note);
            rule.put("sources", List.of(Map.of("name", "synthetic-object")));
            rule.put("sourceNegated", true);
            rule.put("destinations", List.of("Any"));
            rule.put("services", List.of("synthetic-service"));
            return rule;
        }
    }

    private final Source source = new Source();

    private ReportDocument build(String runId, ReportBuilder.Caller caller) {
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.accessPath = source;
        ReportParameters parameters = ReportParameters.parse(ReportTemplate.ACC_01, null, null, null, ReportFixtures.NOW)
                .withAccessRun(ReportTemplate.ACC_01, runId);
        return ReportBuilder.forTemplate(ReportTemplate.ACC_01).build(new ReportBuilder.Context(ReportTemplate.ACC_01,
                parameters, ReportFixtures.NOW, "synthetic-actor", caller), data);
    }

    private static final ReportBuilder.Caller RAW = new ReportBuilder.Caller(ProjectionMode.RAW, false, true, false, true);

    @Test
    void oneRowPerPairOneRowPerRuleWithThePairOnEveryRowAndTheGroupMembers() {
        ReportDocument doc = build(RUN, RAW);
        List<List<String>> summary = ReportFixtures.rows(doc, AccessPathReportBuilder.SUMMARY);
        assertEquals(2, summary.size());
        assertEquals("BLOCKED", summary.get(0).get(3));
        assertEquals("No service passes every firewall", summary.get(0).get(4));
        assertEquals("FW-TANGO-04", summary.get(0).get(7));
        assertEquals("FW-TANGO-05 rule 7 synthetic-permit", summary.get(0).get(9));
        assertEquals("OPEN", summary.get(1).get(3));
        assertEquals("tcp 443; some definitions not read", summary.get(1).get(5));
        List<List<String>> rules = ReportFixtures.rows(doc, AccessPathReportBuilder.RULES);
        assertEquals(3, rules.size());
        for (List<String> row : rules) {
            assertTrue(row.get(0).startsWith("192.0.2."), "the source is on every rule row");
            assertEquals("198.51.100.20", row.get(1));
        }
        assertEquals("BLOCKING", rules.get(0).get(7));
        assertEquals("NOTE", rules.get(1).get(7));
        assertTrue(rules.get(0).contains("NOT synthetic-object"));
        assertTrue(rules.get(0).contains("synthetic-uid-12"));
        assertTrue(rules.get(0).contains("4712"));
        List<List<String>> members = ReportFixtures.rows(doc, AccessPathReportBuilder.MEMBERS);
        assertEquals(2, members.size());
        assertEquals("synthetic-group > synthetic-inner", members.get(0).get(7));
        assertEquals("+2 more members", members.get(1).get(5));
        assertTrue(doc.notices().get(0).startsWith("Source: Tufin SecureTrack, read 2026-11-05T08:00:00Z"));
        assertTrue(doc.notices().get(1).contains("Failed pairs: 0 of 2. Excluded user rules: 3."));
        assertEquals(List.of(false), source.masked);
    }

    @Test
    void aMaskedViewReadsTheMaskedRowsAndThePassKeepsThemAsTheyAre() {
        for (ReportBuilder.Caller caller : List.of(new ReportBuilder.Caller(ProjectionMode.MASKED, false, true, false, true),
                new ReportBuilder.Caller(ProjectionMode.RAW, true, true, false, false))) {
            source.masked.clear();
            ReportDocument doc = build(RUN, caller);
            assertEquals(List.of(true), source.masked);
            ReportDocument projected = ReportFixtures.masker().project(doc, ProjectionMode.MASKED);
            assertEquals(ReportFixtures.rows(doc, AccessPathReportBuilder.RULES),
                    ReportFixtures.rows(projected, AccessPathReportBuilder.RULES));
        }
    }

    @Test
    void theWorkbookHasThreeSheetsFiltersALineBetweenPairsAndNoFormula() throws Exception {
        ReportDocument doc = ReportFixtures.masker().project(build(RUN, RAW), ProjectionMode.RAW);
        byte[] bytes = new XlsxReportRenderer().render(doc);
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(bytes))) {
            assertEquals(3, wb.getNumberOfSheets());
            assertEquals("Summary", wb.getSheetName(0));
            assertEquals("Access rules", wb.getSheetName(1));
            assertEquals("Group members", wb.getSheetName(2));
            XSSFSheet rules = wb.getSheetAt(1);
            assertEquals("Source", rules.getRow(0).getCell(0).getStringCellValue());
            assertNotNull(rules.getCTWorksheet().getAutoFilter());
            assertEquals(3, rules.getLastRowNum());
            assertEquals(BorderStyle.MEDIUM, rules.getRow(3).getCell(0).getCellStyle().getBorderTop());
            assertEquals(BorderStyle.NONE, rules.getRow(2).getCell(0).getCellStyle().getBorderTop());
            assertEquals("'=1+1", rules.getRow(1).getCell(9).getStringCellValue());
        }
        String csv = new String(new CsvReportRenderer().render(doc), StandardCharsets.UTF_8);
        assertTrue(csv.contains("\"'=1+1\""), "the formula guard");
        assertFalse(csv.contains("\"=1+1\""));
        assertTrue(csv.contains("synthetic-inner"));
        String pdf = ReportMaskingBytesTest.scan(ReportFormat.PDF, new PdfReportRenderer().render(doc));
        assertTrue(pdf.contains("BLOCKING"), "the mark is a word, not only a colour");
        assertTrue(pdf.contains("member rows"), "the printed page counts the members");
    }

    @Test
    void anUnknownRunIsRefusedAndAnAbsentSourceIsNeverAnEmptyReport() {
        ReportService.Refusal refusal = assertThrows(ReportService.Refusal.class,
                () -> build("99999999-2222-3333-4444-555555555555", RAW));
        assertEquals("ACCESS_RUN_NOT_FOUND", refusal.code());
        assertThrows(IllegalStateException.class, () -> new ReportFixtures.Data().accessPath());
    }

    @Test
    void theRunIdIsRequiredOpaqueAndRefusedOnEveryOtherTemplate() {
        ReportParameters parsed = ReportParameters.parse(ReportTemplate.ACC_01, null, null, null, ReportFixtures.NOW);
        assertEquals("ACCESS_RUN_ID_REQUIRED", assertThrows(ReportParameters.Invalid.class,
                () -> parsed.withAccessRun(ReportTemplate.ACC_01, null)).code());
        assertEquals("INVALID_ACCESS_RUN_ID", assertThrows(ReportParameters.Invalid.class,
                () -> parsed.withAccessRun(ReportTemplate.ACC_01, "../etc")).code());
        assertEquals(RUN, parsed.withAccessRun(ReportTemplate.ACC_01, RUN).asMap().get("access_run_id"));
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class,
                () -> ReportParameters.parse(ReportTemplate.ACC_01, "2026-11-01", null, null, ReportFixtures.NOW)).code());
        for (ReportTemplate other : ReportTemplate.values()) {
            // EXP-01 takes the same kind of id, of a rule query run.
            if (other == ReportTemplate.ACC_01 || other == ReportTemplate.EXP_01) continue;
            assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class,
                    () -> parsed.withAccessRun(other, RUN)).code(), other.id());
        }
    }

    @Test
    void v429AdmitsEveryCatalogueTemplateIdExpandSafeAndOnlyAddsOneColumn() throws Exception {
        String sql;
        try (InputStream in = getClass().getResourceAsStream("/db/migration/V429__access_path_report_export_and_saved_queries.sql")) {
            assertNotNull(in, "V429 is on the classpath");
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        for (ReportTemplate t : ReportTemplate.values()) {
            if (t == ReportTemplate.EXP_01 || t == ReportTemplate.SRC_01) continue; // added by V432, V441
            assertTrue(sql.contains("'" + t.id() + "'"), "report_run.template_id admits " + t.id());
        }
        assertTrue(sql.contains("ADD CONSTRAINT chk_report_run_template_id"));
        assertTrue(sql.contains(") NOT VALID;"), "added NOT VALID (expand-safe)");
        assertTrue(sql.contains("VALIDATE CONSTRAINT chk_report_run_template_id"));
        assertTrue(sql.contains("ADD COLUMN IF NOT EXISTS saved BOOLEAN NOT NULL DEFAULT true"));
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("CREATE TABLE"), "no new table");
    }
}
