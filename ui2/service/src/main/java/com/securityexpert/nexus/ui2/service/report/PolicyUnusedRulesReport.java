package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyCpUnusedCaveat;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsights;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnusedRules;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnusedRules.Candidacy;
import com.securityexpert.nexus.ui2.service.policy.PolicyUnusedRules.Group;
import com.securityexpert.nexus.ui2.service.policy.RuleReferenceDates;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * POL-01 over several policies (PO 2026-12-25): a summary, one table of unused rules per policy and one table of the rules
 * added or changed in the last 30 days, from the latest stored snapshot of each policy. A policy without an installed target
 * (or of a vendor Policy Insights does not analyse) is left out and named. Names are projected by the Policy screens' own
 * projection before they enter a cell. No comparison with any other tool.
 */
final class PolicyUnusedRulesReport {
    private static final String SUMMARY = "unused_rules_summary", POLICY = "unused_rules_policy_", RECENT = "unused_rules_recent";

    private PolicyUnusedRulesReport() {
    }

    /** True for the document of this report: the XLSX writer lays it out with the policies on the summary sheet. */
    static boolean isUnusedRules(ReportDocument d) {
        return d.sections().stream().anyMatch(s -> SUMMARY.equals(s.id()));
    }

    private record Names(String policy, String domain, List<String> rules, List<String> sections) {
    }

    static ReportDocument build(ReportBuilder.Context ctx, PolicyProposalReportBuilder.Source source) {
        boolean masked = ctx.caller().maskedView();
        Instant now = ctx.now();
        List<List<Cell>> policies = new ArrayList<>(), leftOut = new ArrayList<>(), recent = new ArrayList<>();
        List<Section> perPolicy = new ArrayList<>();
        List<String> notices = new ArrayList<>(List.of(PolicyProposalReportBuilder.HONESTY_INTENT));
        Instant newest = null, oldest = null;
        int asked = ctx.parameters().policyIdList().size(), included = 0, stale = 0, incomplete = 0, unreadable = 0;
        boolean checkPoint = false;
        // One snapshot at a time: fifty large policies are never held together.
        for (String id : ctx.parameters().policyIdList()) {
            PolicySnapshot snapshot = source.snapshot(id).orElseThrow(PolicyProposalReportBuilder::policyNotFound);
            var meta = snapshot.metadata();
            String reason = !PolicyInsights.VENDORS.contains(meta.vendor()) ? "Vendor not analysed by Policy Insights"
                    : meta.targets().isEmpty() ? "No installed target" : null;
            if (reason != null) {
                Names names = names(source, snapshot, List.of(), masked);
                leftOut.add(List.of(cell(names.policy()), cell(names.domain()), cell(reason)));
                continue;
            }
            var assessment = PolicyUnusedRules.assess(snapshot, () -> source.ruleHistory(snapshot));
            included++;
            checkPoint |= PolicyCpUnusedCaveat.applies(meta.vendor());
            if (!snapshot.failures().isEmpty()) incomplete++;
            if (assessment.historyUnreadable()) unreadable++;
            Instant collected = instant(meta.collectedAt());
            if (collected != null) {
                if (newest == null || collected.isAfter(newest)) newest = collected;
                if (oldest == null || collected.isBefore(oldest)) oldest = collected;
                if (Freshness.stale(collected, now)) stale++;
            }
            List<PolicyUnusedRules.Row> rows = new ArrayList<>(assessment.listed());
            rows.addAll(assessment.recent());
            Names names = names(source, snapshot, rows, masked);
            String number = String.format("%02d", included);
            policies.add(List.of(cell(number), cell(names.policy()), cell(names.domain()), cell(meta.vendor()), Cell.time(collected),
                    cell(snapshot.failures().isEmpty() ? "complete" : "INCOMPLETE"),
                    Cell.number(assessment.enabledRules()), Cell.number(assessment.count(Group.NEVER)),
                    Cell.number(assessment.count(Group.DAYS_180)), Cell.number(assessment.count(Group.DAYS_90)),
                    Cell.number(assessment.count(Group.NO_COUNTER)), Cell.number(assessment.marked()),
                    Cell.number(assessment.count(Candidacy.CANDIDATE)), Cell.number(assessment.disabledNotListed()),
                    cell(assessment.historyUnreadable() ? "UNREADABLE" : "read")));

            int listed = assessment.listed().size();
            List<List<Cell>> ruleRows = new ArrayList<>(listed);
            for (int i = 0; i < listed; i++) ruleRows.add(ruleRow(assessment.listed().get(i), names, i));
            perPolicy.add(new Section(POLICY + number, "Unused rules: " + number + " " + names.policy()
                    + (names.domain().isEmpty() ? "" : " (" + names.domain() + ")"), List.of(), List.of(),
                    List.of(new Table(POLICY + number, number + " " + names.policy(), ReportBuilder.columns(
                            "group", "Group", "number", "Rule number", "name", "Rule name", "section", "Section", "enabled", "Enabled",
                            "hits", "Hits", "last_hit", "Last hit", "created", "Created", "changed", "Last change",
                            "reference", "Reference date", "mark", "Mark", "candidate", "Removal candidate"), ruleRows,
                            "No rule is in an unused group and every rule has a counter.")), List.of()));
            for (int i = 0; i < assessment.recent().size(); i++) {
                PolicyUnusedRules.Row row = assessment.recent().get(i);
                int at = listed + i;
                recent.add(List.of(cell(names.policy()), cell(names.domain()), Cell.number(row.number()), cell(names.rules().get(at)),
                        cell(row.dates().kind().equals(RuleReferenceDates.ADDED) ? "added" : "changed"),
                        date(row.dates().at(), row.dates().orEarlier()), hits(row), lastHit(row), cell(group(row))));
            }
        }

        List<Section> sections = new ArrayList<>();
        Table policyTable = new Table("unused_policies", "Policies", ReportBuilder.columns("nr", "Sheet", "policy", "Policy",
                "domain", "Domain", "vendor", "Vendor", "collected", "Snapshot collected at (UTC)", "completeness", "Snapshot",
                "rules", "Enabled security rules", "never", "Never hit", "d180", "No hit for 180 days and more",
                "d90", "No hit for 90 to 180 days", "no_counter", "No usable counter", "marked", "Unused but added or changed in 90 days",
                "candidates", "Removal candidates", "disabled", "Disabled rules not judged", "history", "Change history"),
                policies, "No policy could be judged.");
        Table leftTable = new Table("unused_left_out", "Policies left out", ReportBuilder.columns("policy", "Policy",
                "domain", "Domain", "reason", "Reason"), leftOut, "No policy was left out.");
        List<String> notes = new ArrayList<>();
        notes.add("Never hit: zero hits and no last-hit date on the counter. The other groups count the days from the last hit to the "
                + "collection of the counter. Counts are enabled security rules; rules without a usable counter include disabled ones "
                + "and are never called unused.");
        notes.add("Reference date: the later of creation and last real change. A modification minute shared by half or more of the "
                + "rules of one firewall is a stamp of the whole rulebase, not a change; the policy change history counts then. A "
                + "creation minute shared by a tenth or more reads \"or earlier\".");
        notes.add("A rule added or changed within 90 days before the counter was collected is marked and is not a removal candidate "
                + "yet. A counter reset is not proven absent.");
        if (checkPoint) notes.addAll(PolicyCpUnusedCaveat.SENTENCES);
        sections.add(new Section(SUMMARY, "Summary", List.of(), List.of(
                new ReportDocument.Kpi("Policies asked", Integer.toString(asked), "INFO"),
                new ReportDocument.Kpi("Policies judged", Integer.toString(included), "INFO"),
                new ReportDocument.Kpi("Policies left out", Integer.toString(asked - included), leftOut.isEmpty() ? "INFO" : "WARN")),
                List.of(policyTable, leftTable), notes));
        sections.addAll(perPolicy);
        sections.add(new Section(RECENT, "Rules added or changed in the last 30 days", List.of(), List.of(),
                List.of(new Table(RECENT, "Added or changed in 30 days", ReportBuilder.columns("policy", "Policy", "domain", "Domain",
                        "number", "Rule number", "name", "Rule name", "kind", "Added or changed", "date", "Date (UTC)", "hits", "Hits",
                        "last_hit", "Last hit", "group", "Unused group"), recent,
                        "No security rule of the judged policies has a date within 30 days before its counter.")),
                List.of("Days are counted back from the collection of each policy's counters.")));
        if (incomplete > 0) {
            notices.add("INCOMPLETE: " + incomplete + " of " + included + " judged policies were collected incompletely; a rule "
                    + "missing from them is not known to be absent.");
        }
        if (unreadable > 0) {
            notices.add("UNKNOWN: the change history of " + unreadable + " policies could not be read; their stamped rules are not "
                    + "removal candidates.");
        }
        PlaneAsOf plane = new PlaneAsOf(PolicyProposalReportBuilder.PLANE_SNAPSHOT, newest, oldest, included, included, stale,
                "policy snapshots");
        return ReportBuilder.document(ctx, List.of(plane), notices, sections);
    }

    private static List<Cell> ruleRow(PolicyUnusedRules.Row row, Names names, int at) {
        RuleReferenceDates.Dates d = row.dates();
        String changed = d.changed() != null ? d.changed().toString() : d.historyUnreadable() ? "UNKNOWN" : "no change on record";
        return List.of(cell(group(row)), Cell.number(row.number()), cell(names.rules().get(at)), cell(names.sections().get(at)),
                cell(row.enabled() == null ? "UNKNOWN" : row.enabled() ? "yes" : "no"), hits(row), lastHit(row),
                date(d.created(), d.created() != null && d.createdOrEarlier()), cell(changed),
                date(d.at(), d.orEarlier()), cell(mark(row.mark())), cell(candidacy(row.candidacy())));
    }

    private static Cell hits(PolicyUnusedRules.Row row) {
        return row.hits() == null ? cell("UNKNOWN") : Cell.number(row.hits());
    }

    private static Cell lastHit(PolicyUnusedRules.Row row) {
        if (row.lastHit() != null) return Cell.time(row.lastHit());
        return cell(row.group() == Group.NEVER ? "no hit recorded" : "UNKNOWN");
    }

    private static Cell date(Instant at, boolean orEarlier) {
        if (at == null) return cell("UNKNOWN");
        return orEarlier ? cell(at + " or earlier") : Cell.time(at);
    }

    private static String group(PolicyUnusedRules.Row row) {
        return switch (row.group()) {
            case NEVER -> "Never hit";
            case DAYS_180 -> "No hit for 180 days and more";
            case DAYS_90 -> "No hit for 90 to 180 days";
            case NO_COUNTER -> "No usable counter: " + row.noCounterReason();
            case USED -> "Hit within 90 days";
        };
    }

    private static String mark(String mark) {
        if (mark == null) return "none";
        String[] parts = mark.split("_");
        return (RuleReferenceDates.ADDED.equals(parts[0]) ? "added" : "changed") + " within " + parts[1] + " days";
    }

    private static String candidacy(Candidacy candidacy) {
        return switch (candidacy) {
            case CANDIDATE -> "yes";
            case RECENT -> "not yet: added or changed within 90 days";
            case HISTORY_UNREADABLE -> "not yet: change history unreadable";
            case AGE_UNKNOWN -> "not proven: no date shows the age of the rule";
            case NO_COUNTER -> "no: not judged without a counter";
            case DISABLED -> "no: disabled rule";
        };
    }

    /** The names of one policy and of {@code rows}' rules in the caller's view, in the rows' order. */
    private static Names names(PolicyProposalReportBuilder.Source source, PolicySnapshot snapshot, List<PolicyUnusedRules.Row> rows,
            boolean masked) {
        var meta = snapshot.metadata();
        Map<String, Object> pkg = new LinkedHashMap<>();
        pkg.put("name", text(meta.name()));
        pkg.put("sourceId", text(meta.sourceId()));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("package", pkg);
        body.put("containerName", text(meta.containerName()));
        body.put("rules", rows.stream().map(row -> {
            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("number", row.number());
            rule.put("name", text(row.name()));
            rule.put("sectionName", text(row.sectionName()));
            return rule;
        }).toList());
        if (masked) body = source.masked(body);
        List<?> rules = (List<?>) body.get("rules");
        return new Names(text(((Map<?, ?>) body.get("package")).get("name")), text(body.get("containerName")),
                rules.stream().map(r -> text(((Map<?, ?>) r).get("name"))).toList(),
                rules.stream().map(r -> text(((Map<?, ?>) r).get("sectionName"))).toList());
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    /** A value already in the caller's view (names) or without identity: never projected a second time. */
    private static Cell cell(String text) {
        return Cell.projected(text);
    }

    private static Instant instant(String value) {
        if (value == null) return null;
        try {
            return Instant.parse(value);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    // ---- XLSX -------------------------------------------------------------------------------------------------------

    /** Sheet "Summary" (header, policies, policies left out, notes), then one sheet per policy and one of the recent rules. */
    static void writeWorkbook(XSSFWorkbook wb, CellStyle bold, ReportDocument d) {
        XSSFSheet summary = wb.createSheet("Summary");
        int[] r = {0};
        XlsxReportRenderer.put(summary, r, bold, d.templateId() + " unused rules");
        XlsxReportRenderer.put(summary, r, null, "Projection", ReportRenderer.projectionLabel(d));
        XlsxReportRenderer.put(summary, r, null, "Generated", d.generatedAt().toString());
        for (PlaneAsOf p : d.dataAsOf()) {
            XlsxReportRenderer.put(summary, r, null, "Data as of",
                    "newest " + ReportRenderer.show(ReportJson.iso(p.newest())), "oldest " + ReportRenderer.show(ReportJson.iso(p.oldest())));
        }
        for (String notice : d.notices()) XlsxReportRenderer.put(summary, r, null, "Notice", notice);
        Set<String> names = new HashSet<>(Set.of("summary"));
        for (Section s : d.sections()) {
            if (SUMMARY.equals(s.id())) {
                for (ReportDocument.Kpi k : s.kpis()) XlsxReportRenderer.put(summary, r, null, k.label(), k.value());
                for (Table t : s.tables()) {
                    r[0]++;
                    XlsxReportRenderer.put(summary, r, bold, t.title());
                    rows(summary, r, bold, t);
                }
                r[0]++;
                for (String note : s.notes()) XlsxReportRenderer.put(summary, r, null, "Note", note);
                continue;
            }
            for (Table t : s.tables()) {
                XSSFSheet sheet = wb.createSheet(XlsxReportRenderer.sheetName(t.title(), names));
                int[] tr = {0};
                XlsxReportRenderer.put(sheet, tr, bold, s.title());
                rows(sheet, tr, bold, t);
                XlsxReportRenderer.widths(sheet, t);
                if (!t.rows().isEmpty()) {
                    sheet.setAutoFilter(new CellRangeAddress(1, t.rows().size() + 1, 0, t.columns().size() - 1));
                }
                sheet.createFreezePane(0, 2);
            }
        }
        summary.setColumnWidth(0, 36 * 256);
        for (int c = 1; c < 15; c++) summary.setColumnWidth(c, 24 * 256);
    }

    private static void rows(XSSFSheet sheet, int[] r, CellStyle bold, Table t) {
        XlsxReportRenderer.put(sheet, r, bold, t.columns().stream().map(ReportDocument.Column::label).toArray(String[]::new));
        if (t.rows().isEmpty()) XlsxReportRenderer.put(sheet, r, null, ReportRenderer.show(t.emptyText()));
        for (List<Cell> row : t.rows()) {
            XlsxReportRenderer.put(sheet, r, null, row.stream().map(c -> ReportRenderer.show(c.text())).toArray(String[]::new));
        }
    }
}
