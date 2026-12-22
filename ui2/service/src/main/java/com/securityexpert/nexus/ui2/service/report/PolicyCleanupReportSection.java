package com.securityexpert.nexus.ui2.service.report;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * The "Cleanup run" section of a POL-01 proposal report (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections
 * 3 and 16 steps 7 and 8): where the report stands in its run, the link to the previous report, the counter evidence the selection was
 * made on, the previous stage's gate result per rule, what happens next and the fixed statement that nothing was changed by
 * Overwatch. A value that was not recorded is printed as UNKNOWN.
 */
final class PolicyCleanupReportSection {
    private static final String UNKNOWN = "UNKNOWN";

    private PolicyCleanupReportSection() {
    }

    static Section section(Map<String, Object> run, Map<String, Object> proposal) {
        Map<String, Map<?, ?>> items = new HashMap<>();
        for (Map<?, ?> item : maps(proposal.get("items"))) items.put(String.valueOf(item.get("itemId")), item);
        int stage = (int) number(run.get("stage"));
        List<List<Cell>> header = new ArrayList<>();
        header.add(kv("Run", text(run.get("runId"))));
        header.add(kv("Report in the run", text(run.get("label"))));
        String flow = String.valueOf(run.get("flow"));
        header.add(kv("Flow", Cell.text(switch (flow) {
            case "UNUSED" -> "Unused rules (disable, wait, delete)";
            case "TIMED" -> "Timed rules (expired: disable, wait, delete)";
            case "SHADOWED" -> "Shadowed rules (delete, disable then delete, or move above)";
            case "CONSOLIDATION" -> "Rule consolidation (write the merged rule, disable the members, delete them)";
            default -> "Long-disabled rules (delete)";
        })));
        header.add(kv("Stage", Cell.text(stage + " of " + number(run.get("stageCount")))));
        header.add(kv("Run state", text(run.get("runState"))));
        if (!"SHADOWED".equals(flow) && !"CONSOLIDATION".equals(flow)) {
            header.add(kv("TIMED".equals(flow) ? "Expiring horizon (days)" : "Threshold (days)", text(run.get("thresholdDays"))));
        }
        header.add(kv("Waiting period between stages (days)", text(run.get("waitDays"))));
        header.add(kv("Evidence of the selection collected at (UTC)", text(run.get("evidenceCollectedAt"))));
        if (run.get("previousReport") instanceof Map<?, ?> previous) {
            header.add(kv("Previous report", text(previous.get("reportRunId"))));
            header.add(kv("Previous report generated at (UTC)", text(previous.get("generatedAt"))));
            header.add(kv(Boolean.TRUE.equals(previous.get("expired"))
                    ? "Previous report expired; recorded digest (SHA-256)" : "Previous report digest (SHA-256)",
                    text(previous.get("sha256"))));
        } else {
            header.add(kv("Previous report", Cell.text("None recorded")));
        }
        count(header, run, "notSelected", "Eligible rules not selected");
        count(header, run, "held", "Rules held by the gate");
        count(header, run, "excluded", "Rules left out by the operator");
        count(header, run, "overridden", "Gate holds overridden with a reason");
        count(header, run, "expiringListed", "Rules expiring within the horizon when selected");
        count(header, run, "scheduleUnknownListed", "Rules with an unknown schedule when selected");
        if (run.get("movePreview") instanceof Map<?, ?> preview) {
            header.add(kv("Stacked preview of the partly shadowed moves", Cell.text(text(preview.get("packageVerdict")).text()
                    + "; " + number(preview.get("moves")) + " moves, " + number(preview.get("notProven")) + " not proven when stacked")));
        }
        header.add(kv("What happens next", Cell.text(Boolean.TRUE.equals(run.get("hasNextStage"))
                ? "After the next complete collection shows this stage applied, and at least " + number(run.get("waitDays"))
                        + " days later, the next stage passes its gate."
                : "The next complete collection verifies this stage.")));

        List<Table> tables = new ArrayList<>();
        tables.add(new Table("cleanup_run", "Cleanup run", ReportBuilder.columns("field", "Field", "value", "Value"), header, ""));
        tables.add(evidenceTable(flow, run, items));
        boolean consolidation = "CONSOLIDATION".equals(flow);
        if (consolidation) {
            tables.add(groupTable(run));
            tables.add(memberTable(run));
        }
        if (stage > 1) {
            Map<?, ?> observations = run.get("previousObservations") instanceof Map<?, ?> m ? m : Map.of();
            List<List<Cell>> gate = new ArrayList<>();
            for (Map<?, ?> row : maps(run.get("gate"))) {
                gate.add(List.of(text(row.get("number")), text(observations.get(row.get("previousItemId"))), text(row.get("result")),
                        row.get("reason") == null ? Cell.text("-") : text(row.get("reason")),
                        Cell.text(Boolean.TRUE.equals(row.get("overridden")) ? "Included by override"
                                : Boolean.TRUE.equals(row.get("included")) ? "Included" : "Not included")));
            }
            tables.add(new Table("cleanup_run_gate", "Previous stage outcome and gate", ReportBuilder.columns("number", "Rule #",
                    "observation", "Observation", "gate", "Gate", "reason", "Gate reason", "plan", "In this plan"), gate,
                    "No gate result is recorded."));
        }
        List<String> notes = new ArrayList<>();
        if (consolidation) {
            notes.add(UNION_PROOF);
            notes.add(VENDOR_LIMITS);
            notes.add(stage == 1 ? "Rollback: disable or delete the new rule; the members are still enabled."
                    : stage == 2 ? "Rollback: re-enable the members and disable the new rule."
                            : "Rollback: restore the members from the member definitions of this report and the earlier ones.");
        }
        if (run.get("statement") instanceof String statement) notes.add(statement);
        return new Section("cleanup_run", "Cleanup run", List.of(), List.of(), tables, notes);
    }

    private static Table evidenceTable(String flow, Map<String, Object> run, Map<String, Map<?, ?>> items) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<?, ?> row : maps(run.get("counters"))) {
            Map<?, ?> item = items.getOrDefault(String.valueOf(row.get("itemId")), Map.of());
            List<Cell> cells = new ArrayList<>(List.of(text(item.get("number")), text(item.get("ruleName"))));
            switch (flow) {
                case "TIMED" -> cells.addAll(List.of(text(row.get("scheduleSubKind")), text(row.get("scheduleEnd")),
                        text(row.get("usedByRules"))));
                case "SHADOWED" -> cells.addAll(List.of(text(row.get("category")), Cell.text(covering(row)),
                        row.get("moveTargetNumber") == null ? Cell.text("-") : text(row.get("moveTargetNumber"))));
                default -> {
                }
            }
            cells.addAll(List.of(text(row.get("hits")), text(row.get("lastHit")), text(row.get("hitSource")),
                    text(row.get("hitsCollectedAt"))));
            if ("UNUSED".equals(flow) || "LONG_DISABLED".equals(flow)) {
                cells.addAll(List.of(text(row.get("logWord")), text(row.get("observedDays")), text(row.get("disabledSinceState")),
                        text(row.get("observedDisabledDays"))));
            }
            rows.add(cells);
        }
        List<String> columns = new ArrayList<>(List.of("number", "Rule #", "rule", "Rule"));
        if ("TIMED".equals(flow)) {
            columns.addAll(List.of("schedule", "Schedule", "ends", "Schedule ends (UTC)", "usedBy", "Schedule used by (rules)"));
        } else if ("SHADOWED".equals(flow)) {
            columns.addAll(List.of("finding", "Finding", "covering", "Covering rules", "target", "Move above rule #"));
        }
        columns.addAll(List.of("hits", "Hits", "lastHit", "Last hit", "source", "Counter source", "collected", "Counter collected"));
        if ("UNUSED".equals(flow) || "LONG_DISABLED".equals(flow)) {
            columns.addAll(List.of("logs", "Traffic logs", "observed", "Observed days", "disabledState", "Disabled since",
                    "disabledDays", "Disabled days"));
        }
        return new Table("cleanup_run_counters", "Evidence of the selection", ReportBuilder.columns(columns.toArray(String[]::new)),
                rows, "No counter evidence is recorded for this stage.");
    }

    private static final String UNION_PROOF = "Each new rule matches exactly the union of its members and nothing more: the members "
            + "differ in one cell only, which holds the union of their references, and every other cell and setting is theirs. "
            + "Placement ADJACENT: no enabled rule lies between the members. Placement CROSSING_PROVEN: every enabled rule a "
            + "member moves past has the same effect or cannot match the same traffic.";
    private static final String VENDOR_LIMITS = "Vendor field limit not established (UNKNOWN); the full value is shown and "
            + "never truncated.";

    private static Table groupTable(Map<String, Object> run) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<?, ?> g : maps(run.get("groups"))) {
            rows.add(List.of(text(g.get("group")), text(g.get("groupSize")), text(g.get("differingCell")),
                    text(g.get("placement")), text(g.get("mergedRuleName")), listed(g.get("mergedSource")),
                    listed(g.get("mergedUsers")), listed(g.get("mergedDestination")), listed(g.get("mergedService")),
                    listed(g.get("mergedApplication")), text(g.get("action")), optional(g.get("mergedComment")),
                    optional(g.get("mergedDescription")), listed(g.get("mergedTags")), text(g.get("newRuleObservation"))));
        }
        return new Table("cleanup_run_groups", "New rules (each directly above its top-most member)", ReportBuilder.columns(
                "group", "Group", "size", "Members", "cell", "Differing cell", "placement", "Placement", "name", "New rule name",
                "source", "Source", "users", "Users", "destination", "Destination", "service", "Service", "application",
                "Application", "action", "Action", "comment", "Comment", "description", "Description", "tags", "Tags", "observed",
                "New rule observation"), rows, "No group is recorded.");
    }

    private static Table memberTable(Map<String, Object> run) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<?, ?> g : maps(run.get("groups"))) {
            for (Map<?, ?> m : maps(g.get("members"))) {
                rows.add(List.of(text(g.get("group")), text(m.get("number")), text(m.get("ruleName")), listed(m.get("source")),
                        listed(m.get("users")), listed(m.get("destination")), listed(m.get("service")),
                        listed(m.get("application")), text(m.get("action")), optional(m.get("comment"))));
            }
        }
        return new Table("cleanup_run_members", "Member definitions", ReportBuilder.columns("group", "Group", "number", "Rule #",
                "rule", "Rule", "source", "Source", "users", "Users", "destination", "Destination", "service", "Service",
                "application", "Application", "action", "Action", "comment", "Comment"), rows,
                "The member definitions are not readable in the latest stored collection.");
    }

    private static Cell listed(Object value) {
        return value instanceof List<?> list && !list.isEmpty()
                ? Cell.text(list.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining(", "))) : Cell.text("-");
    }

    private static Cell optional(Object value) {
        return Cell.text(value == null || "".equals(value) ? "-" : String.valueOf(value));
    }

    /** "#3, #5 +2 more": rule numbers only, never names. */
    private static String covering(Map<?, ?> row) {
        if (!(row.get("covering") instanceof List<?> list) || list.isEmpty()) return UNKNOWN;
        String listed = list.stream().map(n -> number(n) > 0 ? "#" + number(n) : "#" + UNKNOWN)
                .collect(java.util.stream.Collectors.joining(", "));
        long more = number(row.get("moreCovering"));
        return more > 0 ? listed + " +" + more + " more" : listed;
    }

    private static void count(List<List<Cell>> header, Map<String, Object> run, String key, String label) {
        if (run.get(key) != null) header.add(kv(label, text(run.get(key))));
    }

    private static List<Cell> kv(String key, Cell value) {
        return List.of(Cell.text(key), value);
    }

    private static Cell text(Object value) {
        return Cell.text(value == null || "".equals(value) ? UNKNOWN : String.valueOf(value));
    }

    private static long number(Object value) {
        return value instanceof Number n ? n.longValue() : 0;
    }

    private static List<Map<?, ?>> maps(Object value) {
        List<Map<?, ?>> out = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object row : list) if (row instanceof Map<?, ?> map) out.add(map);
        }
        return out;
    }
}
