package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.report.CsvReportRenderer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.*;
import java.util.function.Function;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.streaming.SXSSFSheet;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;

/**
 * The monthly risky rules as an Excel file: sheet "Policies" is the policy table, sheet "Rules" the rules with what changed and why. The
 * rules are asked for one policy at a time and streamed, so the memory does not grow with the number of policies. Every text cell is a
 * string cell with the CSV's formula guard. The maps are the answers of the two reads, already masked for AIView.
 */
final class PolicyRiskyMonthXlsx {
    private PolicyRiskyMonthXlsx() {}

    /** The most rule rows of sheet "Rules"; a last line states it when it is reached, with how many rules are left out. */
    static final int RULE_ROW_LIMIT = 100_000;
    private static final int CELL_CHARS = 32_000;

    static final List<String> POLICY_COLUMNS = List.of("Policy", "Management", "Vendor", "Month", "Read at", "Previous read at", "Risky rules",
        "Previous month", "Added", "Removed", "Changed by evaluability", "Any source", "Any destination", "Any service",
        "Any source, destination and service", "Broad access", "Not evaluable rules", "Not compared because");
    static final List<String> RULE_COLUMNS = List.of("Policy", "Change", "Why", "Changed at", "Rule number", "Rule UID", "Rule name", "Section",
        "Source", "Destination", "Service", "Risk marks", "Previous risk marks");

    private static final Map<String, String> WORDS = Map.ofEntries(
        Map.entry("NOT_READ", "Not read in this month"), Map.entry("NO_PREVIOUS", "No month before to compare with"),
        Map.entry("DEFINITION_CHANGED", "The definition of risk changed"), Map.entry("ADDED", "Added"), Map.entry("REMOVED", "Removed"),
        Map.entry("STAYED", "Stayed"), Map.entry("NEW_RULE", "New rule"), Map.entry("ENABLED", "Rule enabled"),
        Map.entry("WIDENED", "Rule widened"), Map.entry("DELETED", "Rule deleted"), Map.entry("DISABLED", "Rule disabled"),
        Map.entry("NARROWED", "Rule narrowed"), Map.entry("OBJECT_CHANGED", "An object of the rule changed"),
        Map.entry("NOW_EVALUABLE", "Could not be evaluated the month before"), Map.entry("NOT_EVALUABLE", "Cannot be evaluated this month"),
        Map.entry("UNKNOWN", "Not known"));

    /**
     * @param overview the policy table of exactly the policies to write
     * @param rules    the rules answer of one policy id
     * @param all      every policy: only what was added or removed; else every rule of the chosen policies
     */
    static byte[] workbook(Map<?, ?> overview, Function<String, Map<?, ?>> rules, boolean all, int rowLimit) {
        SXSSFWorkbook workbook = new SXSSFWorkbook(100);
        try (workbook; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            CellStyle bold = workbook.createCellStyle();
            Font font = workbook.createFont();
            font.setBold(true);
            bold.setFont(font);
            List<?> policies = (List<?>) overview.get("policies");
            SXSSFSheet table = sheet(workbook, "Policies", POLICY_COLUMNS, bold);
            int line = 1;
            for (Object item : policies) {
                Map<?, ?> p = (Map<?, ?>) item;
                Map<?, ?> current = p.get("current") instanceof Map<?, ?> m ? m : Map.of();
                Map<?, ?> previous = p.get("previous") instanceof Map<?, ?> m ? m : Map.of();
                Map<?, ?> counts = current.get("counts") instanceof Map<?, ?> m ? m : Map.of();
                row(table, line++, Arrays.asList(p.get("name"), p.get("containerName"), p.get("vendor"), overview.get("month"),
                    current.get("collectedAt"), previous.get("collectedAt"), current.get("risky"), previous.get("risky"), p.get("added"),
                    p.get("removed"), p.get("evaluableChanged"), counts.get("ANY_SOURCE"), counts.get("ANY_DESTINATION"),
                    counts.get("ANY_SERVICE"), counts.get("ANY_ALL"), counts.get("BROAD_ACCESS"), current.get("notEvaluable"),
                    word(p.get("reason"))));
            }
            table.setAutoFilter(new CellRangeAddress(0, line - 1, 0, POLICY_COLUMNS.size() - 1));

            SXSSFSheet sheet = sheet(workbook, "Rules", RULE_COLUMNS, bold);
            int written = 0;
            long left = 0;
            for (Object item : policies) {
                Map<?, ?> p = (Map<?, ?>) item;
                if (all && zero(p.get("added")) && zero(p.get("removed")) && zero(p.get("evaluableChanged"))) continue;
                Map<?, ?> answer = rules.apply(String.valueOf(p.get("policyId")));
                for (Object ruleItem : (List<?>) answer.get("rules")) {
                    Map<?, ?> r = (Map<?, ?>) ruleItem;
                    if (all && "STAYED".equals(r.get("change"))) continue;
                    if (written == rowLimit) { left++; continue; }
                    Map<?, ?> more = r.get("more") instanceof Map<?, ?> m ? m : Map.of();
                    row(sheet, ++written, Arrays.asList(p.get("name"), word(r.get("change")), word(r.get("why")), r.get("changedAt"),
                        r.get("number"), r.get("uid"), r.get("name"), r.get("section"), cell(r.get("source"), more.get("source")),
                        cell(r.get("destination"), more.get("destination")), cell(r.get("service"), more.get("service")),
                        marks(r.get("marks")), marks(r.get("previousMarks"))));
                }
            }
            sheet.setAutoFilter(new CellRangeAddress(0, written, 0, RULE_COLUMNS.size() - 1));
            if (left > 0) sheet.createRow(written + 1).createCell(0).setCellValue("Row limit of " + rowLimit + " rules reached: " + left
                + " more rules are not in this file. Choose fewer policies.");
            workbook.write(out);
            return out.toByteArray();
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        } finally {
            workbook.dispose(); // the streaming writer's temporary files hold real values
        }
    }

    private static boolean zero(Object value) { return !(value instanceof Number n) || n.intValue() == 0; }

    private static String word(Object value) { return value == null ? null : WORDS.getOrDefault(String.valueOf(value), "Not known"); }

    private static String marks(Object value) {
        return value instanceof List<?> list ? list.stream().map(m -> PolicyRiskyRules.LIST_WORDS.getOrDefault(String.valueOf(m), "Not known"))
            .collect(java.util.stream.Collectors.joining("; ")) : "";
    }

    private static String cell(Object names, Object more) {
        String text = PolicyRiskyRules.joined(names);
        return more instanceof Number n && n.intValue() > 0 ? text + "; and " + n + " more" : text;
    }

    private static SXSSFSheet sheet(SXSSFWorkbook workbook, String name, List<String> header, CellStyle bold) {
        SXSSFSheet sheet = workbook.createSheet(name);
        var row = sheet.createRow(0);
        for (int c = 0; c < header.size(); c++) {
            var cell = row.createCell(c);
            cell.setCellValue(header.get(c));
            cell.setCellStyle(bold);
            sheet.setColumnWidth(c, 24 * 256);
        }
        sheet.createFreezePane(0, 1);
        return sheet;
    }

    private static void row(SXSSFSheet sheet, int number, List<?> values) {
        var row = sheet.createRow(number);
        for (int c = 0; c < values.size(); c++) {
            Object value = values.get(c);
            if (value == null) continue;
            if (value instanceof Number n) { row.createCell(c).setCellValue(n.doubleValue()); continue; }
            String text = CsvReportRenderer.guard(String.valueOf(value));
            if (text.isEmpty()) continue;
            row.createCell(c).setCellValue(text.length() > CELL_CHARS ? text.substring(0, CELL_CHARS) + " (cut)" : text);
        }
    }
}
