package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanupService.Cell;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanupService.Detail;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.*;
import java.util.function.Function;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.xssf.streaming.SXSSFSheet;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;

/**
 * The "Rule cleanup" report as an Excel file, written with the policy export's cell writer: "Policies" (with the total) and
 * "Rules", filled one policy at a time so that only a window of rows is held in memory.
 */
final class PolicyRuleCleanupXlsx {
    private PolicyRuleCleanupXlsx() {}

    static final int ROW_LIMIT = 50_000;
    static final List<String> POLICY_COLUMNS = List.of("Policy", "Vendor", "Container", "Rules at the start", "Disabled", "Deleted",
            "Share percent", "Disabled share percent", "Deleted share percent", "Enabled again", "Last read", "Note");
    static final List<String> RULE_COLUMNS = List.of("Policy", "Kind", "Rule number", "Rule name", "Rule UID", "Rule ID", "Section",
            "Time (UTC)", "Time is", "Previous read", "Changed by", "Comment", "Source", "Destination", "Service",
            "Disabled before it was deleted", "Disabled since", "Created in this period");

    /**
     * @param summary the (possibly masked) body of the summary call
     * @param rulesOfPolicy the rules of one policy id, already in order and (for AIView) masked
     */
    static byte[] workbook(Map<?, ?> summary, List<String> policyIds, int ruleCount,
            Function<String, List<Map<String, Object>>> rulesOfPolicy) {
        return workbook(summary, policyIds, ruleCount, rulesOfPolicy, ROW_LIMIT);
    }

    static byte[] workbook(Map<?, ?> summary, List<String> policyIds, int ruleCount,
            Function<String, List<Map<String, Object>>> rulesOfPolicy, int limit) {
        SXSSFWorkbook workbook = new SXSSFWorkbook(100);
        try (workbook; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            CellStyle bold = workbook.createCellStyle();
            Font font = workbook.createFont();
            font.setBold(true);
            bold.setFont(font);

            SXSSFSheet policies = PolicyRulesXlsx.sheet(workbook, "Policies", POLICY_COLUMNS, bold);
            int line = 1;
            for (Object item : (List<?>) summary.get("policies")) {
                Map<?, ?> p = (Map<?, ?>) item;
                PolicyRulesXlsx.row(policies, line++, POLICY_COLUMNS, List.of(text(p.get("name")), text(p.get("vendor")),
                        text(p.get("containerName")), known(p.get("rulesAtStart")), text(p.get("disabled")), text(p.get("deleted")),
                        known(p.get("share")), known(p.get("disabledShare")), known(p.get("deletedShare")), text(p.get("enabledAgain")),
                        text(p.get("lastReadAt")), note(p)));
            }
            Map<?, ?> t = (Map<?, ?>) summary.get("totals");
            PolicyRulesXlsx.row(policies, line++, POLICY_COLUMNS, List.of("Total", "", "", known(t.get("rulesAtStart")), text(t.get("disabled")),
                    text(t.get("deleted")), known(t.get("share")), known(t.get("disabledShare")), known(t.get("deletedShare")),
                    text(t.get("enabledAgain")), "", "Shares use only the policies with a known total. Different rules: " + text(t.get("differentRules"))));
            PolicyRulesXlsx.row(policies, line + 1, POLICY_COLUMNS, List.of("Period (UTC): " + summary.get("from") + " to " + summary.get("to")
                    + ". A change after the last read of a policy is not known yet."));

            SXSSFSheet rules = PolicyRulesXlsx.sheet(workbook, "Rules", RULE_COLUMNS, bold);
            int written = 0;
            for (String id : policyIds) {
                if (written >= limit) break;
                for (Map<String, Object> r : rulesOfPolicy.apply(id)) {
                    if (written >= limit) break;
                    PolicyRulesXlsx.row(rules, ++written, RULE_COLUMNS, List.of(text(r.get("policyName")), text(r.get("kind")),
                            text(r.get("number")), text(r.get("name")), text(r.get("uid")), text(r.get("ruleId")), text(r.get("section")),
                            text(r.get("at")), "READ".equals(r.get("atSource")) ? "found by the read" : "the change", text(r.get("previousReadAt")),
                            text(r.get("by")), text(r.get("comment")), names(r.get("source")), names(r.get("destination")), names(r.get("service")),
                            "DELETED".equals(r.get("kind")) ? Boolean.TRUE.equals(r.get("disabledBefore")) ? "yes" : "no" : "",
                            text(r.get("disabledSince")), Boolean.TRUE.equals(r.get("createdInPeriod")) ? "yes" : ""));
                }
            }
            if (ruleCount > written) rules.createRow(written + 1).createCell(0)
                    .setCellValue("Row limit reached: " + written + " of " + ruleCount + " rules are in this file. Choose fewer policies or a shorter period.");
            workbook.write(out);
            return out.toByteArray();
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        } finally {
            workbook.dispose();
        }
    }

    /** The full list of a cell, for the file (the screen gets a cut one). */
    static Map<String, Object> full(Cell cell) {
        return Map.of("names", cell.names(), "more", 0, "negated", cell.negated());
    }

    /** The screen's row with the full lists. */
    static Map<String, Object> row(Detail detail) {
        var row = PolicyRuleCleanupService.row(detail);
        row.put("source", full(detail.source()));
        row.put("destination", full(detail.destination()));
        row.put("service", full(detail.service()));
        return row;
    }

    private static String names(Object cell) {
        if (!(cell instanceof Map<?, ?> map) || !(map.get("names") instanceof List<?> names)) return "";
        String joined = String.join("; ", names.stream().map(String::valueOf).toList());
        return Boolean.TRUE.equals(map.get("negated")) && !joined.isEmpty() ? "not: " + joined : joined;
    }
    private static String note(Map<?, ?> policy) {
        Object reason = policy.get("reason");
        if (reason == null) return "";
        return switch (reason.toString()) {
            case "HISTORY_STARTS_LATER" -> "History starts " + text(policy.get("historyFrom")) + ": total and share not known";
            case "INCOMPLETE_READ" -> "The last read was not complete: total and share not known";
            case "NOT_READ_SINCE" -> "Not read since " + text(policy.get("lastReadAt")) + ": later changes are not known";
            default -> "Total not known";
        };
    }
    private static String known(Object value) { return value == null ? "not known" : value.toString(); }
    private static String text(Object value) { return value == null ? "" : value.toString(); }
}
