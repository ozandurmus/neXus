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
 * 3 and 16 step 7): where the report stands in its run, the link to the previous report, the counter evidence the selection was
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
        header.add(kv("Flow", Cell.text("UNUSED".equals(run.get("flow")) ? "Unused rules (disable, wait, delete)"
                : "Long-disabled rules (delete)")));
        header.add(kv("Stage", Cell.text(stage + " of " + number(run.get("stageCount")))));
        header.add(kv("Run state", text(run.get("runState"))));
        header.add(kv("Threshold (days)", text(run.get("thresholdDays"))));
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
        header.add(kv("What happens next", Cell.text(Boolean.TRUE.equals(run.get("hasNextStage"))
                ? "After the next complete collection shows this stage applied, and at least " + number(run.get("waitDays"))
                        + " days later, the next stage passes its gate."
                : "The next complete collection verifies this stage.")));

        List<Table> tables = new ArrayList<>();
        tables.add(new Table("cleanup_run", "Cleanup run", ReportBuilder.columns("field", "Field", "value", "Value"), header, ""));
        List<List<Cell>> counters = new ArrayList<>();
        for (Map<?, ?> row : maps(run.get("counters"))) {
            Map<?, ?> item = items.getOrDefault(String.valueOf(row.get("itemId")), Map.of());
            counters.add(List.of(text(item.get("number")), text(item.get("ruleName")), text(row.get("hits")),
                    text(row.get("lastHit")), text(row.get("hitSource")), text(row.get("hitsCollectedAt")),
                    text(row.get("logWord")), text(row.get("observedDays")),
                    text(row.get("disabledSinceState")), text(row.get("observedDisabledDays"))));
        }
        tables.add(new Table("cleanup_run_counters", "Evidence of the selection", ReportBuilder.columns("number", "Rule #",
                "rule", "Rule", "hits", "Hits", "lastHit", "Last hit", "source", "Counter source", "collected", "Counter collected",
                "logs", "Traffic logs", "observed", "Observed days", "disabledState", "Disabled since", "disabledDays",
                "Disabled days"), counters, "No counter evidence is recorded for this stage."));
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
        if (run.get("statement") instanceof String statement) notes.add(statement);
        return new Section("cleanup_run", "Cleanup run", List.of(), List.of(), tables, notes);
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
