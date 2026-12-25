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

import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;

/** EXP-01: the file export of one stored Tufin rule query run. Synthetic names and documentation addresses only. */
class ExposureReportBuilderTest {

    private static final String RUN = "11111111-2222-3333-4444-555555555555";

    private static final class Source implements ExposureReportBuilder.Source {
        final List<Boolean> masked = new ArrayList<>();

        @Override
        public boolean runExists(String runId) {
            return RUN.equals(runId);
        }

        boolean boundByInterfaceList;
        String portsNote;

        @Override
        public Map<String, Object> export(String runId, boolean maskedView) {
            masked.add(maskedView);
            Map<String, Object> read = new LinkedHashMap<>();
            read.put("firewall", "FW-TANGO-04");
            read.put("vendor", "Checkpoint");
            read.put("state", "DONE");
            read.put("readAt", "2026-11-05T08:05:00Z");
            read.put("askedAs", List.of(Map.of("name", "synthetic-policy", "via", "POLICY_TARGET_NAME")));
            read.put("counts", Map.of("rulesRead", 40, "hits", Map.of("ANY_SOURCE", 1, "SPECIFIC_EXTERNAL_SOURCE", 1), "nonWeb",
                    Map.of("ANY_SOURCE", 1), "excludedUserRules", 2, "leftOut", Map.of("DESTINATION_NOT_OWN", 7),
                    "notEvaluated", 1, "hitsNotKept", 0, "notEvaluatedNotKept", 0));
            Map<String, Object> first = rule("ANY_SOURCE", "3", "=1+1");
            if (portsNote != null) first.put("portsNote", portsNote);
            read.put("hits", List.of(first, rule("SPECIFIC_EXTERNAL_SOURCE", "4", "synthetic-second")));
            Map<String, Object> undecided = rule("NOT_EVALUATED", "9", "synthetic-undecided");
            undecided.put("notEvaluatedReasons", List.of("DESTINATION:OBJECT_NOT_FOUND"));
            read.put("notEvaluated", List.of(undecided));
            Map<String, Object> unread = new LinkedHashMap<>(Map.of("firewall", "FW-TANGO-05", "vendor", "Cisco", "state",
                    "NOT_READ", "notReadReason", "NO_ACCESS_LIST_BINDINGS", "hits", List.of(), "notEvaluated", List.of()));
            Map<String, Object> run = new LinkedHashMap<>(Map.of("type", "OPEN_FROM_INTERNET", "state", "DONE", "firstReadAt",
                    "2026-11-05T08:00:00Z", "readAt", "2026-11-05T08:05:00Z", "input", Map.of("targets",
                            List.of("FW-TANGO-04", "FW-TANGO-05"), "ports", List.of("22"), "publicNetworks",
                            List.of("198.51.100.0/24"), "leaveOutInterfaceNetworks", false, "leaveOutUserRules", true)));
            read.put("ownNetworksMissing", "NOT_IN_INVENTORY");
            if (boundByInterfaceList) read.put("accessListBindingsFrom", "TUFIN_INTERFACE_LIST");
            return Map.of("run", run, "firewalls", List.of(read, unread), "unknownTargets", List.of("FW-NOWHERE-09"),
                    "warnings", List.of(), "targetsNotTaken", 0, "ownNetworkGaps", List.of(Map.of("firewall", "FW-TANGO-04",
                            "publicNetworksOnly", true, "reason", "NOT_IN_INVENTORY")));
        }

        private static Map<String, Object> rule(String group, String number, String name) {
            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("group", group);
            rule.put("firewall", "FW-TANGO-04");
            rule.put("vendor", "Checkpoint");
            rule.put("ruleNumber", number);
            rule.put("ruleName", name);
            rule.put("ruleUid", "synthetic-uid-" + number);
            rule.put("tufinRuleId", "47" + number);
            rule.put("sources", List.of("Any"));
            rule.put("destinations", List.of("synthetic-object"));
            rule.put("destinationNegated", true);
            rule.put("sourceZoneType", "ANY");
            rule.put("openPorts", List.of("tcp/22"));
            rule.put("opensNonWeb", true);
            rule.put("ownNetworks", List.of("198.51.100.0/24"));
            rule.put("destinationMembers", Map.of("total", 3, "members", List.of(Map.of("group", "synthetic-group", "member",
                    "synthetic-host", "value", "198.51.100.10", "path", List.of("synthetic-group", "synthetic-inner")))));
            rule.put("coveringDrop", Map.of("ruleNumber", "1", "name", "synthetic-drop"));
            rule.put("comment", "@synthetic comment");
            return rule;
        }
    }

    private final Source source = new Source();

    private ReportDocument build(String runId, ReportBuilder.Caller caller) {
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.ruleQueries = source;
        ReportParameters parameters = ReportParameters.parse(ReportTemplate.EXP_01, null, null, null, ReportFixtures.NOW)
                .withAccessRun(ReportTemplate.EXP_01, runId);
        return ReportBuilder.forTemplate(ReportTemplate.EXP_01).build(new ReportBuilder.Context(ReportTemplate.EXP_01,
                parameters, ReportFixtures.NOW, "synthetic-actor", caller), data);
    }

    private static final ReportBuilder.Caller RAW = new ReportBuilder.Caller(ProjectionMode.RAW, false, true, false, true);

    @Test
    void aRowPerFirewallNamesTheUnreadOneAndTheRulesAreSheetsByGroup() {
        ReportDocument doc = build(RUN, RAW);

        List<List<String>> summary = ReportFixtures.rows(doc, ExposureReportBuilder.SUMMARY);
        assertEquals(List.of("FW-TANGO-04", "Checkpoint", "READ", "none", "40", "1", "1", "1", "2", "7", "1",
                "2026-11-05T08:05:00Z", "synthetic-policy (POLICY_TARGET_NAME)",
                "given public networks only; rules towards other addresses behind this firewall were not judged"), summary.get(0));
        assertEquals(List.of("FW-TANGO-05", "Cisco", "NOT READ", "NO_ACCESS_LIST_BINDINGS", "not read", "not read", "not read",
                "not read", "not read", "not read", "not read", "none", "none", "not read"), summary.get(1));
        assertTrue(doc.notices().contains("FW-TANGO-04: judged with the given public networks only (NOT_IN_INVENTORY); rules "
                + "towards other addresses behind this firewall were not judged."), doc.notices().toString());
        assertTrue(doc.notices().contains("Names not found in Tufin: FW-NOWHERE-09"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("The totals are without 1 firewalls")));
        List<String> anySource = ReportFixtures.rows(doc, "exposure_group_ANY_SOURCE").get(0);
        for (String expected : List.of("=1+1", "473", "all", "NOT synthetic-object", "YES", "rule 1 synthetic-drop",
                "synthetic-host = 198.51.100.10, +2 more")) {
            assertTrue(anySource.contains(expected), expected);
        }
        assertEquals(1, ReportFixtures.rows(doc, "exposure_group_SPECIFIC_EXTERNAL_SOURCE").size());
        List<String> undecided = ReportFixtures.rows(doc, ExposureReportBuilder.NOT_EVALUATED).get(0);
        assertEquals("DESTINATION:OBJECT_NOT_FOUND", undecided.get(undecided.size() - 1));
        assertEquals(List.of(false), source.masked);
    }

    @Test
    void aRuleWithApplicationDefaultPortsFromPanoramaSaysSoInItsSheet() {
        List<String> without = ReportFixtures.rows(build(RUN, RAW), "exposure_group_ANY_SOURCE").get(0);
        source.portsNote = "synthetic ports note";

        ReportDocument doc = build(RUN, RAW);

        List<String> noted = ReportFixtures.rows(doc, "exposure_group_ANY_SOURCE").get(0);
        assertEquals(without.size() + 1, noted.size());
        assertEquals("synthetic ports note", noted.get(noted.size() - 1));
    }

    @Test
    void aLineWhoseListsWereBoundByTheInterfaceListSaysSo() {
        source.boundByInterfaceList = true;

        List<List<String>> summary = ReportFixtures.rows(build(RUN, RAW), ExposureReportBuilder.SUMMARY);

        assertEquals("Tufin interface list", summary.get(0).get(summary.get(0).size() - 1));
        assertEquals("not read", summary.get(1).get(summary.get(1).size() - 1));
    }

    @Test
    void aMaskedViewReadsTheMaskedRowsAndThePassKeepsThemAsTheyAre() {
        ReportDocument doc = build(RUN, new ReportBuilder.Caller(ProjectionMode.RAW, true, true, false, false));
        assertEquals(List.of(true), source.masked);
        ReportDocument projected = ReportFixtures.masker().project(doc, ProjectionMode.MASKED);
        assertEquals(ReportFixtures.rows(doc, "exposure_group_ANY_SOURCE"),
                ReportFixtures.rows(projected, "exposure_group_ANY_SOURCE"));
    }

    @Test
    void theWorkbookSheetsAreNamedAndNoCellReadsAsAFormula() throws Exception {
        ReportDocument doc = ReportFixtures.masker().project(build(RUN, RAW), ProjectionMode.RAW);
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(new XlsxReportRenderer().render(doc)))) {
            List<String> sheets = new ArrayList<>();
            wb.forEach(sheet -> sheets.add(sheet.getSheetName()));
            assertEquals(List.of("Summary", "Any source", "Specific external source", "Group members", "Not evaluated", "Asked"),
                    sheets);
            wb.getSheet("Any source").getRow(1).forEach(cell -> {
                String value = cell.getStringCellValue();
                assertFalse(value.startsWith("=") || value.startsWith("@") || value.startsWith("+"), value);
            });
        }
        String csv = new String(new CsvReportRenderer().render(doc), StandardCharsets.UTF_8);
        assertTrue(csv.contains("\"'=1+1\""), "the formula guard");
        assertTrue(csv.contains("\"'@synthetic comment\""));
        assertTrue(csv.contains("synthetic-inner"));
        String pdf = ReportMaskingBytesTest.scan(ReportFormat.PDF, new PdfReportRenderer().render(doc));
        assertTrue(pdf.contains("member rows"), "the printed page counts the members");
    }

    @Test
    void anUnknownRunIsRefusedAndV432AdmitsEveryTemplateId() throws Exception {
        assertEquals("QUERY_RUN_NOT_FOUND", assertThrows(ReportService.Refusal.class,
                () -> build("99999999-2222-3333-4444-555555555555", RAW)).code());
        assertThrows(IllegalStateException.class, () -> new ReportFixtures.Data().ruleQueries());
        String sql;
        try (InputStream in = getClass().getResourceAsStream("/db/migration/V432__tufin_saved_rule_queries_exposure_export.sql")) {
            assertNotNull(in, "V432 is on the classpath");
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        for (ReportTemplate t : ReportTemplate.values()) {
            if (t == ReportTemplate.SRC_01) continue; // added by V441
            assertTrue(sql.contains("'" + t.id() + "'"), "report_run.template_id admits " + t.id());
        }
    }
}
