package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.apache.poi.ss.usermodel.BorderStyle;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * ACC-01 (PO 2026-12-23): one stored access path run as a file -- a row per source-destination pair, a row per rule with
 * the pair on every row, and the members of the rules' objects. It reads what the screen reads: for a masked view the same
 * pseudonymized rows, which the document pass keeps as they are. A result is what Tufin said at its read time.
 */
public final class AccessPathReportBuilder implements ReportBuilder {

    /** The stored access path run, read the way the screen routes read it. */
    public interface Source {
        boolean runExists(String runId);

        /** {@code {run, query, pairs}} with the screen's field names; {@code masked}: the aiview projection. */
        Map<String, Object> export(String runId, boolean masked);
    }

    static final String TEMPLATE_ID = "ACC-01";
    static final String SUMMARY = "access_summary";
    static final String RULES = "access_rules";
    static final String MEMBERS = "access_members";
    static final String RUN_NOT_FOUND = "ACCESS_RUN_NOT_FOUND";
    /** One cell stays far below the XLSX limit of 32 767 characters. */
    private static final int CELL_CAP = 4000;
    private static final Map<String, String> RESULT = Map.of("BLOCKED", "BLOCKED", "OPEN_ROUTE", "OPEN", "NO_ROUTE",
            "NO ROUTE", "UNKNOWN", "UNKNOWN");
    private static final Map<String, String> REASON = Map.of(
            "NO_COMMON_SERVICE", "No service passes every firewall",
            "SERVICE_NOT_RESOLVED", "A service definition is missing",
            "NO_RULES", "A firewall came without rules",
            "ACTION_NOT_EVALUATED", "A rule action is not evaluated",
            "RULE_NOT_READ", "A rule could not be read",
            "OBJECT_NOT_READ", "A rule object could not be read");
    private static final Map<String, String> NOTE = Map.of(
            "PERMITS", "permits", "PERMITS_ALL", "permits everything", "BLOCKS_REMAINING", "blocks the remaining traffic",
            "BLOCKS_SERVICES", "blocks these services", "ACTION_NOT_EVALUATED", "action not evaluated");
    /** The columns a printed page carries of the rules table. */
    private static final Set<String> PAGE_RULE_COLUMNS = Set.of("source", "destination", "result", "firewall", "mark",
            "rule_number", "rule_name", "action", "rule_sources", "rule_destinations", "rule_services");

    static ReportService.Refusal notFound() {
        return new ReportService.Refusal(404, RUN_NOT_FOUND, "No stored access path run has this id");
    }

    @Override
    public ReportTemplate template() {
        return ReportTemplate.ACC_01;
    }

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        String runId = ctx.parameters().accessRunId();
        Source source = data.accessPath();
        if (runId == null || !source.runExists(runId)) throw notFound();
        Map<String, Object> export = source.export(runId, ctx.caller().maskedView());
        Map<String, Object> run = map(export.get("run"));
        Map<String, Object> query = map(export.get("query"));
        List<Map<String, Object>> pairs = maps(export.get("pairs"));

        int total = number(run.get("pairsTotal"));
        int done = number(run.get("pairsDone"));
        int failed = number(run.get("pairsFailed"));
        Instant first = instant(run.get("firstReadAt"));
        Instant last = instant(run.get("readAt"));
        int stale = (int) pairs.stream().map(p -> instant(p.get("readAt"))).filter(Objects::nonNull)
                .filter(at -> at.isBefore(ctx.now().minus(Freshness.STALE_AFTER))).count();
        PlaneAsOf plane = new PlaneAsOf("Tufin path answers", last, first, Math.max(0, done - failed), total, stale, "pairs");

        List<String> notices = new ArrayList<>();
        notices.add("Source: Tufin SecureTrack, read " + (last == null ? "UNKNOWN" : first + " to " + last)
                + ". A result is what Tufin said then; it is not a device observation. UNKNOWN is never shown as blocked.");
        notices.add("Failed pairs: " + failed + " of " + total + ". Excluded user rules: " + number(run.get("excludedUserRules"))
                + ". Cisco rule lists of other interfaces left out: " + number(run.get("ciscoListsIgnored")) + ".");
        if (!"DONE".equals(run.get("state"))) {
            notices.add("This run is " + run.get("state") + "; a pair that was not asked is shown as NOT ASKED.");
        }

        Map<String, Object> verdicts = map(run.get("verdicts"));
        List<Kpi> kpis = List.of(new Kpi("Pairs", Integer.toString(total), "INFO"),
                new Kpi("Blocked", Integer.toString(number(verdicts.get("BLOCKED"))), "INFO"),
                new Kpi("Open", Integer.toString(number(verdicts.get("OPEN_ROUTE"))), "INFO"),
                new Kpi("No route", Integer.toString(number(verdicts.get("NO_ROUTE"))), "INFO"),
                new Kpi("Unknown", Integer.toString(number(verdicts.get("UNKNOWN"))), "INFO"));

        Table summary = new Table(SUMMARY, "Summary", ReportBuilder.columns("source", "Source", "destination", "Destination",
                "service", "Service", "result", "Result", "reason", "Reason", "common", "Common services", "firewalls",
                "Firewalls", "blocking_firewall", "Blocking firewall", "blocking_rule", "Blocking rule", "note",
                "Note: the other firewalls permit", "read_at", "Read"), summaryRows(pairs), "No pair is stored for this run.");
        Table rules = new Table(RULES, "Access rules", ReportBuilder.columns("source", "Source", "destination", "Destination",
                "service", "Service", "result", "Result", "route", "Route", "order", "Order", "firewall", "Firewall", "mark",
                "Blocking or note", "rule_number", "Rule", "rule_name", "Rule name", "rule_uid", "Rule uid", "tufin_id",
                "Tufin id", "action", "Action", "rule_sources", "Rule sources", "rule_destinations", "Rule destinations",
                "rule_services", "Rule services", "applications", "Applications", "list", "Rule list", "effect", "Effect"),
                ruleRows(pairs), "No rule was returned for this run.");
        Table members = new Table(MEMBERS, "Group members", ReportBuilder.columns("firewall", "Firewall", "rule_number",
                "Rule", "rule_uid", "Rule uid", "side", "Side", "group", "Group", "member", "Member", "value", "Value",
                "path", "Group path"), memberRows(pairs), "No rule object was read for this run.");

        String name = String.valueOf(query.getOrDefault("name", ""));
        Section section = new Section("access", "Access check: " + name, List.of(plane), kpis,
                List.of(summary, rules, members), List.of());
        return ReportBuilder.document(ctx, List.of(plane), notices, List.of(section));
    }

    // ------------------------------------------------------------------ rows

    private static String result(Map<String, Object> pair) {
        Object verdict = pair.get("verdict");
        return verdict == null ? "NOT ASKED" : RESULT.getOrDefault(String.valueOf(verdict), "UNKNOWN");
    }

    private static String reasons(Map<String, Object> pair) {
        Set<String> out = new LinkedHashSet<>();
        if (pair.get("failureCode") != null) out.add("Failed: " + pair.get("failureCode"));
        for (Object reason : list(pair.get("routeReasons"))) out.add(REASON.getOrDefault(String.valueOf(reason), "UNKNOWN"));
        for (Map<String, Object> unknown : maps(pair.get("unknownReasons"))) {
            out.add(unknown.get("firewall") + ": " + REASON.getOrDefault(String.valueOf(unknown.get("reason")), "UNKNOWN"));
        }
        return String.join("; ", out);
    }

    private static String ruleWords(Map<String, Object> rule) {
        String number = text(rule.get("ruleNumber"));
        String name = text(rule.get("name"));
        return rule.get("firewall") + " rule " + (number.isEmpty() ? "?" : number) + (name.isEmpty() ? "" : " " + name);
    }

    private static List<List<Cell>> summaryRows(List<Map<String, Object>> pairs) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<String, Object> pair : pairs) {
            List<Object> blocking = list(pair.get("blockingFirewalls"));
            List<String> blockingRules = maps(pair.get("blockingRules")).stream().map(AccessPathReportBuilder::ruleWords).toList();
            List<String> permits = maps(pair.get("permittingRules")).stream()
                    .filter(r -> !blocking.contains(r.get("firewall"))).map(AccessPathReportBuilder::ruleWords).toList();
            boolean noCommon = list(pair.get("routeReasons")).contains("NO_COMMON_SERVICE");
            String common = join(list(pair.get("commonServices")));
            if ("OPEN_ROUTE".equals(pair.get("verdict")) && Boolean.FALSE.equals(pair.get("commonServicesComplete"))) {
                common = (common.isEmpty() ? "" : common + "; ") + "some definitions not read";
            }
            rows.add(List.of(projected(pair.get("sourceIp")), projected(pair.get("destinationIp")),
                    projected(pair.get("service")), Cell.status(result(pair)), projected(reasons(pair)), projected(common),
                    Cell.number(number(pair.get("firewallCount"))),
                    projected(blocking.isEmpty() && noCommon ? "No single firewall: no common service" : join(blocking)),
                    projected(String.join("; ", blockingRules)), projected(String.join("; ", permits)),
                    projected(pair.get("readAt"))));
        }
        return rows;
    }

    private static List<List<Cell>> ruleRows(List<Map<String, Object>> pairs) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<String, Object> pair : pairs) {
            List<Map<String, Object>> routes = maps(pair.get("routes"));
            for (Map<String, Object> rule : maps(pair.get("rules"))) {
                List<String> on = new ArrayList<>();
                for (int i = 0; i < routes.size(); i++) {
                    if (maps(routes.get(i).get("firewalls")).stream().anyMatch(f -> Objects.equals(f.get("name"), rule.get("firewall")))) {
                        on.add(Integer.toString(i + 1));
                    }
                }
                rows.add(List.of(projected(pair.get("sourceIp")), projected(pair.get("destinationIp")),
                        projected(pair.get("service")), Cell.status(result(pair)), projected(String.join(", ", on)),
                        Cell.number(number(rule.get("order"))), projected(rule.get("firewall")),
                        Cell.status("BLOCKING".equals(rule.get("role")) ? "BLOCKING" : "NOTE"), projected(rule.get("ruleNumber")),
                        projected(rule.get("name")), projected(rule.get("uid")), projected(rule.get("tufinRuleId")),
                        projected(rule.get("action")), projected(values(rule.get("sources"), rule.get("sourceNegated"))),
                        projected(values(rule.get("destinations"), rule.get("destinationNegated"))),
                        projected(values(rule.get("services"), rule.get("serviceNegated"))),
                        projected(values(rule.get("applications"), null)), projected(rule.get("listName")),
                        projected(NOTE.getOrDefault(text(rule.get("note")), text(rule.get("note")))
                                + (rule.get("detailUnreadable") == null ? "" : " (rule detail not fully read)"))));
            }
        }
        return rows;
    }

    /** Each member of each rule once, however many pairs name the rule. */
    private static List<List<Cell>> memberRows(List<Map<String, Object>> pairs) {
        Set<List<String>> seen = new LinkedHashSet<>();
        for (Map<String, Object> pair : pairs) {
            for (Map<String, Object> rule : maps(pair.get("rules"))) {
                for (String side : List.of("source", "destination", "service")) {
                    Map<String, Object> members = map(rule.get(side + "Members"));
                    List<Map<String, Object>> listed = maps(members.get("members"));
                    for (Map<String, Object> member : listed) {
                        seen.add(memberRow(rule, side, text(member.get("group")), text(member.get("member")),
                                member.get("value") == null ? "not read" : text(member.get("value")),
                                list(member.get("path")).stream().map(String::valueOf).reduce((a, b) -> a + " > " + b).orElse("")));
                    }
                    int more = number(members.get("total")) - listed.size();
                    if (more > 0) seen.add(memberRow(rule, side, "", "+" + more + " more members", "not kept", ""));
                }
            }
        }
        return seen.stream().map(row -> row.stream().map(Cell::projected).toList()).toList();
    }

    private static List<String> memberRow(Map<String, Object> rule, String side, String group, String member, String value,
            String path) {
        return List.of(text(rule.get("firewall")), text(rule.get("ruleNumber")), text(rule.get("uid")), side, group, member,
                value, path);
    }

    private static String values(Object values, Object negated) {
        String joined = join(list(values).stream()
                .map(v -> v instanceof Map<?, ?> m ? text(m.get("name")) : text(v)).map(Object.class::cast).toList());
        return Boolean.TRUE.equals(negated) ? "NOT " + joined : joined;
    }

    private static String join(List<Object> values) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            String next = String.valueOf(values.get(i));
            if (out.length() + next.length() > CELL_CAP) return out + ", +" + (values.size() - i) + " more";
            if (i > 0) out.append(", ");
            out.append(next);
        }
        return out.toString();
    }

    private static Cell projected(Object value) {
        String text = text(value);
        return Cell.projected(text.length() > CELL_CAP ? text.substring(0, CELL_CAP) + " (cut)" : text.isEmpty() ? "-" : text);
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static int number(Object value) {
        return value instanceof Number n ? n.intValue() : 0;
    }

    private static Instant instant(Object value) {
        try {
            return value == null ? null : Instant.parse(String.valueOf(value));
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return value instanceof Map<?, ?> m ? (Map<String, Object>) m : new LinkedHashMap<>();
    }

    private static List<Object> list(Object value) {
        return value instanceof List<?> l ? new ArrayList<>(l) : new ArrayList<>();
    }

    private static List<Map<String, Object>> maps(Object value) {
        return list(value).stream().filter(Map.class::isInstance).map(AccessPathReportBuilder::map).toList();
    }

    // ------------------------------------------------------------------ the two file forms

    /** A table as a printed page carries it: the rules with their main columns, the members only counted. */
    static Table pageForm(Table table) {
        if (MEMBERS.equals(table.id())) {
            return new Table(table.id(), table.title(), table.columns(), List.of(), table.rows().isEmpty() ? table.emptyText()
                    : table.rows().size() + " member rows: see the XLSX or CSV file.");
        }
        if (!RULES.equals(table.id())) return table;
        List<Integer> kept = new ArrayList<>();
        for (int i = 0; i < table.columns().size(); i++) {
            if (PAGE_RULE_COLUMNS.contains(table.columns().get(i).key())) kept.add(i);
        }
        return new Table(table.id(), table.title(), kept.stream().map(table.columns()::get).toList(),
                table.rows().stream().map(row -> kept.stream().map(row::get).toList()).toList(), table.emptyText());
    }

    /**
     * The workbook: "Summary" (header lines, then one row per pair), "Access rules" (one row per rule, the pair on every row
     * so a filter works, a line between pairs) and "Group members". EXP-01 is written the same way, one sheet per table. Every
     * text goes through the CSV formula guard.
     */
    static void writeWorkbook(XSSFWorkbook wb, CellStyle bold, ReportDocument d) {
        CellStyle line = wb.createCellStyle();
        line.setBorderTop(BorderStyle.MEDIUM);
        for (Section section : d.sections()) {
            for (Table table : section.tables()) {
                XSSFSheet sheet = wb.createSheet(table.title());
                int[] r = {0};
                if (SUMMARY.equals(table.id()) || ExposureReportBuilder.SUMMARY.equals(table.id())) {
                    XlsxReportRenderer.put(sheet, r, bold, section.title());
                    XlsxReportRenderer.put(sheet, r, null, "Projection", ReportRenderer.projectionLabel(d));
                    XlsxReportRenderer.put(sheet, r, null, "Generated", d.generatedAt().toString());
                    for (String notice : d.notices()) XlsxReportRenderer.put(sheet, r, null, "Notice", notice);
                    XlsxReportRenderer.put(sheet, r, null, section.kpis().stream()
                            .flatMap(k -> java.util.stream.Stream.of(k.label(), k.value())).toArray(String[]::new));
                    r[0]++;
                }
                int header = r[0];
                XlsxReportRenderer.put(sheet, r, bold, table.columns().stream().map(ReportDocument.Column::label).toArray(String[]::new));
                if (table.rows().isEmpty()) XlsxReportRenderer.put(sheet, r, null, ReportRenderer.show(table.emptyText()));
                String previous = null;
                for (List<Cell> row : table.rows()) {
                    String pair = RULES.equals(table.id()) ? row.get(0).text() + " " + row.get(1).text() + " " + row.get(2).text() : null;
                    XlsxReportRenderer.put(sheet, r, previous != null && !previous.equals(pair) ? line : null,
                            row.stream().map(c -> ReportRenderer.show(c.text())).toArray(String[]::new));
                    previous = pair;
                }
                XlsxReportRenderer.widths(sheet, table);
                if (!table.rows().isEmpty()) {
                    sheet.setAutoFilter(new CellRangeAddress(header, header + table.rows().size(), 0, table.columns().size() - 1));
                }
                sheet.createFreezePane(0, header + 1);
            }
        }
    }
}
