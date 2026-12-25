package com.securityexpert.nexus.ui2.service.report;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.service.policy.PolicyZeroHits;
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
        if (String.valueOf(run.get("flow")).endsWith("_OBJECTS")
                || "LOG_FINDINGS".equals(run.get("flow")) && PolicyObjectProposalReport.handles(proposal)) {
            return objectSection(run);
        }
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
            case "LOG_FINDINGS" -> "Unused members from logs (remove, then delete the unreferenced objects)";
            case "NARROWING" -> "Catch-all narrowing (write the narrower rule, disable the broad rule, delete it)";
            default -> "Long-disabled rules (delete)";
        })));
        header.add(kv("Stage", Cell.text(stage + " of " + number(run.get("stageCount")))));
        header.add(kv("Run state", text(run.get("runState"))));
        if ("LOG_FINDINGS".equals(flow)) {
            header.add(kv("Covered log window", Cell.text(text(run.get("windowFrom")).text() + " to "
                    + text(run.get("windowTo")).text())));
        }
        if (!"SHADOWED".equals(flow) && !"CONSOLIDATION".equals(flow) && !"LOG_FINDINGS".equals(flow) && !"NARROWING".equals(flow)) {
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
        if ("LOG_FINDINGS".equals(flow)) tables.add(removalTable(run));
        if ("NARROWING".equals(flow)) tables.add(narrowTable(run));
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
        if ("LOG_FINDINGS".equals(flow) || "NARROWING".equals(flow)) notes.add(NOT_PROOF);
        if ("NARROWING".equals(flow)) {
            notes.add(stage == 1 ? "Rollback: disable or delete the narrower rule; the broad rule is still enabled."
                    : stage == 2 ? "Rollback: re-enable the broad rule."
                            : "Rollback: restore the broad rule from the definition of the earlier reports.");
        }
        if (run.get("statement") instanceof String statement) notes.add(statement);
        return new Section("cleanup_run", "Cleanup run", List.of(), List.of(), tables, notes);
    }

    /** The contract wording of every log-backed finding (ledger amendment section 12). */
    private static final String NOT_PROOF = "Not seen in the covered period. This is not proof that the object is unused.";

    private static Table removalTable(Map<String, Object> run) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<?, ?> row : maps(run.get("memberRemovals"))) {
            rows.add(List.of(text(row.get("number")), text(row.get("ruleName")), text(row.get("cell")), text(row.get("memberName")),
                    text(row.get("notSeenCoveredDays"))));
        }
        return new Table("cleanup_run_members_removed", "Members to remove from rule cells", ReportBuilder.columns("number",
                "Rule #", "rule", "Rule", "cell", "Cell", "member", "Member", "days", "Covered days not seen"), rows,
                "No member removal is recorded.");
    }

    private static Table narrowTable(Map<String, Object> run) {
        List<List<Cell>> rows = new ArrayList<>();
        // Rows with a position are the rules planned from an uploaded log: addresses and ports, not objects.
        boolean uploaded = false;
        for (Map<?, ?> row : maps(run.get("narrowRules"))) {
            uploaded |= row.get("position") != null;
            rows.add(List.of(text(row.get("number")), text(row.get("ruleName")), listed(row.get("source")),
                    listed(row.get("destination")), listed(row.get("service")),
                    optional(row.get("position") != null ? row.get("position") : row.get("plannedEntries")),
                    text(row.get("action")), optional(row.get("comment")), text(row.get("newRuleObservation"))));
        }
        return new Table("cleanup_run_narrow", "New narrower rules (each directly above its broad rule)", ReportBuilder.columns(
                "number", "Broad rule #", "rule", "Broad rule", "source", uploaded ? "Source" : "Source objects", "destination",
                uploaded ? "Destination" : "Destination objects", "service", uploaded ? "Service" : "Service objects", "entries",
                uploaded ? "Planned rule" : "Listed addresses and ports to add", "action", "Action", "comment",
                "Comment to carry", "observed", "New rule observation"), rows, "No narrower rule is recorded.");
    }

    /** The run section of the two object flows: counts per stage, the references to replace, the gate and the limits. */
    private static Section objectSection(Map<String, Object> run) {
        boolean duplicates = "DUPLICATE_OBJECTS".equals(run.get("flow"));
        boolean logs = "LOG_FINDINGS".equals(run.get("flow"));
        int stage = (int) number(run.get("stage"));
        List<List<Cell>> header = new ArrayList<>();
        header.add(kv("Run", text(run.get("runId"))));
        header.add(kv("Report in the run", text(run.get("label"))));
        header.add(kv("Flow", Cell.text(duplicates ? "Duplicate objects (replace the references, then delete)"
                : logs ? "Unused members from logs (delete the unreferenced objects)"
                        : "Unused objects (delete; released members follow in the next stage)")));
        header.add(kv("Stage", Cell.text(duplicates || logs ? stage + " of 2" : String.valueOf(stage))));
        header.add(kv("Run state", text(run.get("runState"))));
        header.add(kv("Object scope", Cell.text(text(run.get("scopeKind")).text() + " " + text(run.get("scopeName")).text())));
        header.add(kv("Evidence of the selection collected at (UTC)", text(run.get("evidenceCollectedAt"))));
        header.add(kv("Objects in the scope when the run started", text(run.get("objectCountBefore"))));
        header.add(kv("Objects in the scope in the latest collection", text(run.get("objectCount"))));
        if (run.get("previousReport") instanceof Map<?, ?> previous) {
            header.add(kv("Previous report", text(previous.get("reportRunId"))));
            header.add(kv("Previous report generated at (UTC)", text(previous.get("generatedAt"))));
            header.add(kv(Boolean.TRUE.equals(previous.get("expired"))
                    ? "Previous report expired; recorded digest (SHA-256)" : "Previous report digest (SHA-256)",
                    text(previous.get("sha256"))));
        } else {
            header.add(kv("Previous report", Cell.text("None recorded")));
        }
        count(header, run, "notSelected", duplicates ? "Sets or objects not selected" : "Offered objects not selected");
        count(header, run, "held", "Objects held by the gate");
        count(header, run, "excluded", "Objects left out by the operator");
        count(header, run, "overridden", "Gate holds overridden with a reason");
        header.add(kv("What happens next", Cell.text(Boolean.TRUE.equals(run.get("hasNextStage"))
                ? duplicates ? "After a newer complete collection shows no reference to a duplicate, it can be deleted."
                        : "After a newer complete collection shows the removals, members they released are offered in a next stage."
                : "The next complete collection verifies this stage.")));

        List<List<Cell>> removed = new ArrayList<>();
        for (Map<?, ?> row : maps(run.get("removedByStage"))) {
            removed.add(List.of(text(row.get("stage")), text(row.get("selected")), text(row.get("removed")), text(row.get("kept"))));
        }
        List<List<Cell>> objects = new ArrayList<>();
        List<List<Cell>> references = new ArrayList<>();
        for (Map<?, ?> row : maps(run.get("objects"))) {
            objects.add(List.of(text(row.get("number")), text(row.get("objectName")), text(row.get("objectType")),
                    text(row.get("grade")), text(row.get("option")), text(row.get("observation")),
                    row.get("canonicalName") == null ? Cell.text("-") : text(row.get("canonicalName")),
                    text(row.get("ruleCount")), text(row.get("groupCount"))));
            for (Map<?, ?> ref : maps(row.get("references"))) {
                boolean group = ref.get("groupName") != null;
                references.add(List.of(text(row.get("objectName")), Cell.text(group ? "Group member" : "Rule cell"),
                        group ? text(ref.get("groupName")) : text(ref.get("policyName")),
                        group ? Cell.text("-") : text(ref.get("number")), group ? Cell.text("-") : text(ref.get("ruleName")),
                        group ? Cell.text("-") : text(ref.get("cell"))));
            }
        }
        List<Table> tables = new ArrayList<>();
        tables.add(new Table("cleanup_run", "Cleanup run", ReportBuilder.columns("field", "Field", "value", "Value"), header, ""));
        tables.add(new Table("cleanup_run_removed", "Removed per stage", ReportBuilder.columns("stage", "Stage", "selected",
                "Objects in the stage", "removed", "Removal observed", "kept", "Kept with a reason"), removed, "No stage yet."));
        tables.add(new Table("cleanup_run_objects", "Objects of this stage", ReportBuilder.columns("number", "#", "object",
                "Object", "type", "Type", "grade", "Evidence grade", "option", "Option", "observation", "Observation",
                "canonical", "Canonical object", "rules", "Rules naming it", "groups", "Groups holding it"), objects,
                "No object is recorded."));
        if (duplicates) {
            tables.add(new Table("cleanup_run_references", "Collected references to replace", ReportBuilder.columns("object",
                    "Duplicate object", "kind", "Kind", "where", "Policy or group", "number", "Rule #", "rule", "Rule", "cell",
                    "Cell"), references, "No collected reference is recorded for this stage."));
        }
        if (duplicates && stage > 1) {
            List<List<Cell>> gate = new ArrayList<>();
            for (Map<?, ?> row : maps(run.get("gate"))) {
                gate.add(List.of(text(row.get("number")), text(row.get("result")),
                        row.get("reason") == null ? Cell.text("-") : text(row.get("reason")),
                        Cell.text(Boolean.TRUE.equals(row.get("overridden")) ? "Included by override"
                                : Boolean.TRUE.equals(row.get("included")) ? "Included" : "Not included")));
            }
            tables.add(new Table("cleanup_run_gate", "Gate after the replacement", ReportBuilder.columns("number", "#", "gate",
                    "Gate", "reason", "Gate reason", "plan", "In this plan"), gate, "No gate result is recorded."));
        }
        List<String> notes = new ArrayList<>();
        if (run.get("uncounted") instanceof List<?> uncounted) uncounted.forEach(u -> notes.add("Not counted: " + u));
        if (run.get("manualCheck") instanceof String manual) notes.add(manual);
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
            // A zero-hit rule's "Last hit" says since when the counters of the selection's policy count.
            Cell lastHit = PolicyZeroHits.applies(row.get("hits"), row.get("lastHit"))
                    ? Cell.text(PolicyZeroHits.sentence(run.get(PolicyZeroHits.FIELD))) : text(row.get("lastHit"));
            cells.addAll(List.of(text(row.get("hits")), lastHit, text(row.get("hitSource")),
                    text(row.get("hitsCollectedAt"))));
            if ("UNUSED".equals(flow)) cells.add(Cell.text(offeredBecause(row)));
            if ("UNUSED".equals(flow) || "LONG_DISABLED".equals(flow)) {
                // A rule offered on a vendor date needs no Overwatch observation: the cell says so instead of reading as a gap.
                Cell observed = row.get("observedDays") == null && String.valueOf(row.get("unusedBasis")).startsWith("VENDOR_")
                        ? Cell.text("not needed") : text(row.get("observedDays"));
                cells.addAll(List.of(text(row.get("logWord")), observed, text(row.get("disabledSinceState")),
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
        if ("UNUSED".equals(flow)) columns.addAll(List.of("why", "Why offered"));
        if ("UNUSED".equals(flow) || "LONG_DISABLED".equals(flow)) {
            columns.addAll(List.of("logs", "Traffic logs", "observed", "Observed days", "disabledState", "Disabled since",
                    "disabledDays", "Disabled days"));
        }
        return new Table("cleanup_run_counters", "Evidence of the selection", ReportBuilder.columns(columns.toArray(String[]::new)),
                rows, "No counter evidence is recorded for this stage.");
    }

    /**
     * Why an Unused rule was offered (PO 2026-12-23), from the stored closed word and dates; a rule with no hit says so and says
     * what that does not prove. UNKNOWN for a selection stored before the word existed.
     */
    private static String offeredBecause(Map<?, ?> row) {
        String basis = String.valueOf(row.get("unusedBasis"));
        String why = switch (basis) {
            case "VENDOR_LAST_HIT" -> "Last hit on the management server is older than the window";
            case "VENDOR_RULE_CREATED" -> "Rule created " + row.get("createdAt") + ", older than the window";
            case "VENDOR_RULE_MODIFIED" -> "Rule last changed " + row.get("modifiedAt") + ", older than the window";
            case "OVERWATCH_OBSERVED" -> "Watched by Overwatch for " + row.get("observedDays") + " days";
            default -> "UNKNOWN";
        };
        if (row.get("lastHit") != null) return why;
        return "No hit recorded by the management server (not proven: no counter reset, hit data kept for the whole window). " + why;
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
