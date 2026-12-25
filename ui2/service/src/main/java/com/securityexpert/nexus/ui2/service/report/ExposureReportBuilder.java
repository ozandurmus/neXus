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
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Column;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * EXP-01 (PO 2026-12-23): one stored Tufin rule query as a file -- a row per firewall, the listed rules group by group, the
 * members of their objects and the rules that could not be evaluated. It reads what the screen reads: for a masked view the
 * same pseudonymized rows, which the document pass keeps as they are. A result is what Tufin said at its read time, and a
 * firewall that was not read is listed with its reason, never as having no open rule.
 */
public final class ExposureReportBuilder implements ReportBuilder {

    /** The stored rule query run, read the way the screen routes read it. */
    public interface Source {
        boolean runExists(String runId);

        /**
         * The screen's run body with every firewall's {@code hits} and {@code notEvaluated} rows; {@code masked}: the aiview
         * projection.
         */
        Map<String, Object> export(String runId, boolean masked);
    }

    static final String TEMPLATE_ID = "EXP-01";
    static final String SUMMARY = "exposure_summary";
    static final String MEMBERS = "exposure_members";
    static final String NOT_EVALUATED = "exposure_not_evaluated";
    static final String ADDRESSES = "exposure_addresses";
    static final String ASKED = "exposure_asked";
    private static final String GROUP_PREFIX = "exposure_group_";
    private static final int CELL_CAP = 4000;
    private static final int NAMED_IN_NOTICE = 100;

    private static final Map<String, String> TITLES = Map.of("OPEN_FROM_INTERNET", "Open from the internet",
            "OPEN_TO_INTERNET", "Open to the internet", "ANY_ANY", "Any to any", "BY_ADDRESS", "Rules for these addresses");
    /** The groups of each query type, in the order of the sheets. */
    private static final Map<String, List<String>> GROUPS = Map.of(
            "OPEN_FROM_INTERNET", List.of("ANY_SOURCE", "SPECIFIC_EXTERNAL_SOURCE"),
            "OPEN_TO_INTERNET", List.of("ANY_DESTINATION", "SPECIFIC_EXTERNAL_DESTINATION"),
            "ANY_ANY", List.of("ANY_ANY"), "BY_ADDRESS", List.of("MATCH"));
    private static final Map<String, String> GROUP_TITLES = Map.of("ANY_SOURCE", "Any source", "SPECIFIC_EXTERNAL_SOURCE",
            "Specific external source", "ANY_DESTINATION", "Any destination", "SPECIFIC_EXTERNAL_DESTINATION",
            "Specific external destination", "ANY_ANY", "Any to any", "MATCH", "Matching rules");
    private static final Map<String, String> ZONE_TYPES = Map.of("ANY", "all", "EXTERNAL", "external", "INTERNAL", "internal",
            "MIXED", "mixed", "UNKNOWN", "unknown", "NONE", "no zone");
    private static final Set<String> PAGE_COLUMNS = Set.of("firewall", "rule_number", "rule_name", "source", "destination",
            "ports", "non_web", "cover", "reason", "read_at");

    static ReportService.Refusal notFound() {
        return new ReportService.Refusal(404, "QUERY_RUN_NOT_FOUND", "No stored rule query run has this id");
    }

    @Override
    public ReportTemplate template() {
        return ReportTemplate.EXP_01;
    }

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        String runId = ctx.parameters().accessRunId();
        Source source = data.ruleQueries();
        if (runId == null || !source.runExists(runId)) throw notFound();
        Map<String, Object> export = source.export(runId, ctx.caller().maskedView());
        Map<String, Object> run = map(export.get("run"));
        Map<String, Object> input = map(run.get("input"));
        String type = text(run.get("type"));
        if (!TITLES.containsKey(type)) throw notFound();
        List<Map<String, Object>> firewalls = maps(export.get("firewalls"));
        List<Map<String, Object>> read = firewalls.stream().filter(f -> "DONE".equals(f.get("state"))).toList();
        List<Map<String, Object>> unread = firewalls.stream().filter(f -> !"DONE".equals(f.get("state"))).toList();
        List<Object> unknown = list(export.get("unknownTargets"));

        Instant first = instant(run.get("firstReadAt"));
        Instant last = instant(run.get("readAt"));
        int stale = (int) read.stream().map(f -> instant(f.get("readAt"))).filter(Objects::nonNull)
                .filter(at -> at.isBefore(ctx.now().minus(Freshness.STALE_AFTER))).count();
        PlaneAsOf plane = new PlaneAsOf("Tufin rule answers", last, first, read.size(), firewalls.size(), stale, "firewalls");

        List<String> notices = new ArrayList<>();
        notices.add("Source: Tufin SecureTrack, read " + (last == null ? "UNKNOWN" : first + " to " + last)
                + ". A result is what Tufin said then; it is not a device observation.");
        if (!unknown.isEmpty()) notices.add("Names not found in Tufin: " + named(unknown));
        String behind = behind(type);
        for (Map<String, Object> gap : maps(export.get("ownNetworkGaps"))) {
            if (Boolean.TRUE.equals(gap.get("publicNetworksOnly"))) {
                notices.add(text(gap.get("firewall")) + ": judged with the given public networks only (" + text(gap.get("reason"))
                        + "); " + behind + " were not judged.");
                continue;
            }
            notices.add(text(gap.get("firewall")) + ": " + (number(gap.get("bound")) == 0
                    ? "no firewall is bound to it in Overwatch, so no own network is known."
                    : "own networks not known for " + number(gap.get("unknown")) + " of " + number(gap.get("bound"))
                            + " firewalls.")
                    + (Boolean.TRUE.equals(gap.get("boundToAll")) ? " A policy is installed on All, whose firewalls are not bound."
                            : ""));
        }
        for (Map<String, Object> gap : maps(export.get("policyGaps"))) {
            notices.add("Policy " + text(gap.get("name")) + ": " + number(gap.get("notInTufin")) + " of "
                    + number(gap.get("bound")) + " bound firewalls are not in the Tufin device list."
                    + (Boolean.TRUE.equals(gap.get("boundToAll")) ? " It is installed on All, whose firewalls are not bound." : ""));
        }
        if (!unread.isEmpty()) {
            notices.add("The totals are without " + unread.size() + " firewalls that were NOT READ: " + named(unread.stream()
                    .map(f -> (Object) (f.get("firewall") + " (" + reason(f) + ")")).toList()));
        }
        if (!"DONE".equals(run.get("state"))) notices.add("This run is " + run.get("state") + "; the result is not complete.");
        if (number(export.get("targetsNotTaken")) > 0) {
            notices.add(number(export.get("targetsNotTaken")) + " chosen firewalls were beyond the limit of one run.");
        }
        list(export.get("warnings")).forEach(w -> notices.add("Warning: " + w));
        int notKept = read.stream().mapToInt(f -> number(counts(f).get("hitsNotKept"))
                + number(counts(f).get("notEvaluatedNotKept"))).sum();
        if (notKept > 0) notices.add("+" + notKept + " more rules are counted but not kept in this file.");
        notices.add("Last hit is not shown: this query reads none.");

        List<String> groups = GROUPS.get(type);
        List<Kpi> kpis = new ArrayList<>(List.of(new Kpi("Firewalls read", Integer.toString(read.size()), "INFO"),
                new Kpi("Firewalls not read", Integer.toString(unread.size()), unread.isEmpty() ? "INFO" : "UNKNOWN")));
        for (String group : groups) kpis.add(new Kpi(GROUP_TITLES.get(group), Integer.toString(total(read, "hits", group)), "INFO"));
        kpis.add(new Kpi(GROUP_TITLES.get(groups.get(0)) + " with a non-web port",
                read.stream().anyMatch(f -> counts(f).get("nonWeb") == null) ? "UNKNOWN"
                        : Integer.toString(total(read, "nonWeb", groups.get(0))), "INFO"));
        kpis.add(new Kpi("Excluded user rules", Integer.toString(read.stream()
                .mapToInt(f -> number(counts(f).get("excludedUserRules"))).sum()), "INFO"));
        kpis.add(new Kpi("Not evaluated", Integer.toString(read.stream()
                .mapToInt(f -> number(counts(f).get("notEvaluated"))).sum()), "INFO"));

        long publicOnly = read.stream().filter(f -> f.get("ownNetworksMissing") != null).count();
        String notJudged = publicOnly == 0 ? ""
                : " On " + publicOnly + " firewalls " + behind + " were not judged.";
        List<Table> tables = new ArrayList<>();
        tables.add(summary(type, groups, firewalls));
        for (String group : groups) {
            tables.add(rules(GROUP_PREFIX + group, GROUP_TITLES.get(group), type, read, "hits", group,
                    "No rule of this group was found on the firewalls that were read." + notJudged));
        }
        tables.add(members(read));
        tables.add(rules(NOT_EVALUATED, "Not evaluated", type, read, "notEvaluated", null,
                "Every judged rule of the firewalls that were read could be evaluated." + notJudged));
        if ("BY_ADDRESS".equals(type)) tables.add(addresses(export));
        tables.add(asked(input, type));

        Section section = new Section("exposure", TITLES.get(type), List.of(plane), kpis, tables, List.of());
        return ReportBuilder.document(ctx, List.of(plane), notices, List.of(section));
    }

    // ------------------------------------------------------------------ tables

    private static Table summary(String type, List<String> groups, List<Map<String, Object>> firewalls) {
        List<String> columns = new ArrayList<>(List.of("firewall", "Firewall", "vendor", "Vendor", "state", "State", "reason",
                "Not read because", "rules", "Rules"));
        for (String group : groups) {
            columns.add("hits_" + group);
            columns.add(GROUP_TITLES.get(group));
        }
        columns.addAll(List.of("non_web", GROUP_TITLES.get(groups.get(0)) + " with a non-web port", "users",
                "Excluded user rules"));
        boolean inbound = "OPEN_FROM_INTERNET".equals(type);
        if (inbound) columns.addAll(List.of("outside", "Destination outside the listed networks"));
        columns.addAll(List.of("not_evaluated", "Not evaluated", "read_at", "Snapshot time", "asked_as", "Asked as"));
        boolean ownColumn = inbound || "OPEN_TO_INTERNET".equals(type);
        if (ownColumn) columns.addAll(List.of("own_networks", "Own networks"));
        // Only where a line's access lists were bound by the device's interface list, and not by the rule list.
        boolean bindingColumn = firewalls.stream().anyMatch(ExposureReportBuilder::boundByInterfaceList);
        if (bindingColumn) columns.addAll(List.of("bindings", "Access list bindings from"));
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<String, Object> firewall : firewalls) {
            boolean done = "DONE".equals(firewall.get("state"));
            Map<String, Object> counts = counts(firewall);
            List<Cell> row = new ArrayList<>(List.of(projected(firewall.get("firewall")), projected(firewall.get("vendor")),
                    Cell.status(done ? "READ" : "NOT READ"), projected(done ? "" : reason(firewall)),
                    count(done, counts.get("rulesRead"))));
            for (String group : groups) row.add(count(done, map(counts.get("hits")).getOrDefault(group, 0)));
            // A run stored before the count existed does not say how many; that is not zero.
            row.add(done && counts.get("nonWeb") == null ? Cell.text("unknown")
                    : count(done, map(counts.get("nonWeb")).get(groups.get(0))));
            row.add(count(done, counts.get("excludedUserRules")));
            if (inbound) row.add(count(done, map(counts.get("leftOut")).getOrDefault("DESTINATION_NOT_OWN", 0)));
            row.add(count(done, counts.get("notEvaluated")));
            row.add(projected(firewall.get("readAt")));
            row.add(projected(maps(firewall.get("askedAs")).stream()
                    .map(a -> text(a.get("name")) + " (" + text(a.get("via")) + ")").collect(Collectors.joining(", "))));
            if (ownColumn) row.add(projected(ownNetworks(type, done, firewall)));
            if (bindingColumn) {
                row.add(projected(!done ? "not read"
                        : boundByInterfaceList(firewall) ? "Tufin interface list" : "Tufin rule list"));
            }
            rows.add(row);
        }
        return new Table(SUMMARY, "Summary", ReportBuilder.columns(columns.toArray(String[]::new)), rows,
                "No firewall was found for the chosen names.");
    }

    private static boolean boundByInterfaceList(Map<String, Object> firewall) {
        return "TUFIN_INTERFACE_LIST".equals(firewall.get("accessListBindingsFrom"));
    }

    /** How the own networks of one line were known, where that is not simply its own inventory. */
    private static String ownNetworks(String type, boolean done, Map<String, Object> firewall) {
        if (!done) return "not read";
        if (firewall.get("ownNetworksMissing") != null) {
            return "given public networks only; " + behind(type) + " were not judged";
        }
        if (Boolean.TRUE.equals(firewall.get("networksByVirtualSystemName"))) return "by virtual system name";
        return list(firewall.get("interfaceNetworks")).isEmpty() ? "given public networks only" : "interface networks";
    }

    private static String behind(String type) {
        return "rules " + ("OPEN_TO_INTERNET".equals(type) ? "from" : "towards") + " other addresses behind this firewall";
    }

    private static Table rules(String id, String title, String type, List<Map<String, Object>> read, String key, String group,
            String empty) {
        boolean byAddress = "BY_ADDRESS".equals(type);
        List<String> columns = new ArrayList<>(List.of("firewall", "Firewall", "vendor", "Vendor", "policy", "Policy",
                "rule_number", "Rule", "rule_uid", "Rule uid", "tufin_id", "Tufin rule id", "rule_name", "Rule name", "source",
                "Source", "source_zone", "Source zone", "source_zone_type", "Source zone type", "destination", "Destination",
                "destination_zone", "Destination zone", "destination_zone_type", "Destination zone type", "own",
                byAddress ? "Matching asked addresses" : "Matching own network", "ports", "Open ports", "non_web",
                "Opens a non-web port", "service", "Service", "application", "Application", "source_members",
                "Source members", "destination_members", "Destination members", "service_members", "Service members", "cover",
                "Covering drop rule", "comment", "Comment", "read_at", "Snapshot time"));
        if (group == null) columns.addAll(List.of("reason", "Not evaluated because"));
        // Only where a listed rule has something to say about where its application default ports came from.
        boolean portsColumn = read.stream().flatMap(f -> maps(f.get(key)).stream())
                .anyMatch(r -> r.get("portsNote") != null && (group == null || group.equals(r.get("group"))));
        if (portsColumn) columns.addAll(List.of("ports_from", "Application default ports"));
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<String, Object> firewall : read) {
            for (Map<String, Object> rule : maps(firewall.get(key))) {
                if (group != null && !group.equals(rule.get("group"))) continue;
                List<Object> own = list(rule.get("ownNetworks"));
                if (byAddress) {
                    own = new ArrayList<>(list(rule.get("askedSources")));
                    own.addAll(list(rule.get("askedDestinations")));
                }
                List<Cell> row = new ArrayList<>(List.of(projected(rule.get("firewall")), projected(rule.get("vendor")),
                        projected(rule.get("policy")), projected(rule.get("ruleNumber")), projected(rule.get("ruleUid")),
                        projected(rule.get("tufinRuleId")), projected(rule.get("ruleName")),
                        projected(side(rule.get("sources"), rule.get("sourceNegated"))),
                        projected(join(list(rule.get("sourceZones")))), projected(zoneType(rule.get("sourceZoneType"))),
                        projected(side(rule.get("destinations"), rule.get("destinationNegated"))),
                        projected(join(list(rule.get("destinationZones")))),
                        projected(zoneType(rule.get("destinationZoneType"))), projected(join(own)),
                        projected(join(list(rule.get("openPorts")))), Cell.status(yesNo(rule.get("opensNonWeb"))),
                        projected(side(rule.get("services"), rule.get("serviceNegated"))),
                        projected(join(list(rule.get("applications")))), projected(memberWords(rule.get("sourceMembers"))),
                        projected(memberWords(rule.get("destinationMembers"))),
                        projected(memberWords(rule.get("serviceMembers"))), projected(cover(rule.get("coveringDrop"))),
                        projected(rule.get("comment")), projected(firewall.get("readAt"))));
                if (group == null) row.add(projected(join(list(rule.get("notEvaluatedReasons")))));
                if (portsColumn) row.add(projected(rule.get("portsNote")));
                rows.add(row);
            }
        }
        return new Table(id, title, ReportBuilder.columns(columns.toArray(String[]::new)), rows, empty);
    }

    /** Each member of each listed rule once. */
    private static Table members(List<Map<String, Object>> read) {
        Set<List<String>> seen = new LinkedHashSet<>();
        for (Map<String, Object> firewall : read) {
            List<Map<String, Object>> rules = new ArrayList<>(maps(firewall.get("hits")));
            rules.addAll(maps(firewall.get("notEvaluated")));
            for (Map<String, Object> rule : rules) {
                for (String side : List.of("source", "destination", "service")) {
                    Map<String, Object> members = map(rule.get(side + "Members"));
                    List<Map<String, Object>> listed = maps(members.get("members"));
                    for (Map<String, Object> member : listed) {
                        seen.add(memberRow(rule, side, text(member.get("group")), text(member.get("member")),
                                member.get("value") == null ? "not read" : text(member.get("value")),
                                list(member.get("path")).stream().map(String::valueOf).collect(Collectors.joining(" > "))));
                    }
                    int more = number(members.get("total")) - listed.size();
                    if (more > 0) seen.add(memberRow(rule, side, "", "+" + more + " more members", "not kept", ""));
                }
            }
        }
        return new Table(MEMBERS, "Group members", ReportBuilder.columns("firewall", "Firewall", "rule_number", "Rule",
                "rule_uid", "Rule uid", "side", "Side", "group", "Group", "member", "Member", "value", "Value", "path",
                "Group path"), seen.stream().map(row -> row.stream().map(ExposureReportBuilder::projected).toList()).toList(),
                "No rule object was read for the listed rules.");
    }

    private static List<String> memberRow(Map<String, Object> rule, String side, String group, String member, String value,
            String path) {
        return List.of(text(rule.get("firewall")), text(rule.get("ruleNumber")), text(rule.get("ruleUid")), side, group, member,
                value, path);
    }

    private static Table addresses(Map<String, Object> export) {
        List<List<Cell>> rows = maps(export.get("addresses")).stream().map(a -> List.of(projected(a.get("side")),
                projected(a.get("address")), Cell.number(number(a.get("matched"))), Cell.number(number(a.get("uncertain"))),
                projected(a.get("statement")))).toList();
        return new Table(ADDRESSES, "Asked addresses", ReportBuilder.columns("side", "Side", "address", "Address", "matched",
                "Matching rules", "uncertain", "Not decided", "statement", "Answer"), rows, "No address was asked.");
    }

    private static Table asked(Map<String, Object> input, String type) {
        List<List<Cell>> rows = new ArrayList<>();
        BiConsumer<String, String> add = (what, value) -> rows.add(List.of(Cell.text(what), projected(value)));
        add.accept("Firewalls or policies", join(list(input.get("targets"))));
        add.accept("Ports", list(input.get("ports")).isEmpty() ? "every port" : join(list(input.get("ports"))));
        if ("OPEN_FROM_INTERNET".equals(type) || "OPEN_TO_INTERNET".equals(type)) {
            add.accept("Own public networks", join(list(input.get("publicNetworks"))));
            add.accept("Networks on the firewall's own interfaces",
                    Boolean.TRUE.equals(input.get("leaveOutInterfaceNetworks")) ? "not counted" : "counted");
        }
        if ("BY_ADDRESS".equals(type)) {
            add.accept("Source addresses", Boolean.TRUE.equals(input.get("sourceAnyOnly")) ? "Any only"
                    : join(list(input.get("sourceAddresses"))));
            add.accept("Destination addresses", Boolean.TRUE.equals(input.get("destinationAnyOnly")) ? "Any only"
                    : join(list(input.get("destinationAddresses"))));
        }
        if ("ANY_ANY".equals(type)) {
            add.accept("Service", Boolean.TRUE.equals(input.get("serviceAnyOnly")) ? "Any only" : "as listed");
        }
        add.accept("User rules", Boolean.FALSE.equals(input.get("leaveOutUserRules")) ? "kept" : "left out");
        return new Table(ASKED, "Asked", ReportBuilder.columns("what", "What", "value", "Value"), rows, "Nothing was asked.");
    }

    // ------------------------------------------------------------------ values

    private static Map<String, Object> counts(Map<String, Object> firewall) {
        return map(firewall.get("counts"));
    }

    private static int total(List<Map<String, Object>> read, String map, String group) {
        return read.stream().mapToInt(f -> number(map(counts(f).get(map)).get(group))).sum();
    }

    private static Cell count(boolean read, Object value) {
        return read ? Cell.number(number(value)) : Cell.text("not read");
    }

    private static String reason(Map<String, Object> firewall) {
        return firewall.get("notReadReason") == null ? "NOT ASKED" : text(firewall.get("notReadReason"));
    }

    private static String named(List<Object> names) {
        String shown = names.stream().limit(NAMED_IN_NOTICE).map(String::valueOf).collect(Collectors.joining(", "));
        return names.size() > NAMED_IN_NOTICE ? shown + ", +" + (names.size() - NAMED_IN_NOTICE) + " more" : shown;
    }

    private static String zoneType(Object value) {
        return ZONE_TYPES.getOrDefault(text(value), "unknown");
    }

    private static String yesNo(Object value) {
        return value == null ? "UNKNOWN" : Boolean.TRUE.equals(value) ? "YES" : "NO";
    }

    private static String side(Object values, Object negated) {
        String joined = join(list(values));
        return Boolean.TRUE.equals(negated) ? "NOT " + joined : joined;
    }

    private static String memberWords(Object value) {
        Map<String, Object> members = map(value);
        List<Map<String, Object>> listed = maps(members.get("members"));
        List<Object> words = new ArrayList<>();
        for (Map<String, Object> member : listed) {
            String name = text(member.get("member"));
            String is = member.get("value") == null ? "not read" : text(member.get("value"));
            words.add(name.isEmpty() || name.equals(is) ? is : name + " = " + is);
        }
        int more = number(members.get("total")) - listed.size();
        if (more > 0) words.add("+" + more + " more");
        return join(words);
    }

    private static String cover(Object value) {
        if (!(value instanceof Map<?, ?> cover)) return "";
        String number = text(cover.get("ruleNumber"));
        String name = text(cover.get("name"));
        return "rule " + (number.isEmpty() ? "?" : number) + (name.isEmpty() ? "" : " " + name);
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
        return Cell.projected(text.length() > CELL_CAP ? text.substring(0, CELL_CAP) + " (cut)"
                : text.isEmpty() ? "none" : text);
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
        return list(value).stream().filter(Map.class::isInstance).map(ExposureReportBuilder::map).toList();
    }

    /** A table as a printed page carries it: the rules with their main columns, the members only counted. */
    static Table pageForm(Table table) {
        if (MEMBERS.equals(table.id())) {
            return new Table(table.id(), table.title(), table.columns(), List.of(), table.rows().isEmpty() ? table.emptyText()
                    : table.rows().size() + " member rows: see the XLSX or CSV file.");
        }
        if (!table.id().startsWith(GROUP_PREFIX) && !NOT_EVALUATED.equals(table.id())) return table;
        List<Integer> kept = new ArrayList<>();
        List<Column> columns = table.columns();
        for (int i = 0; i < columns.size(); i++) {
            if (PAGE_COLUMNS.contains(columns.get(i).key())) kept.add(i);
        }
        return new Table(table.id(), table.title(), kept.stream().map(columns::get).toList(),
                table.rows().stream().map(row -> kept.stream().map(row::get).toList()).toList(), table.emptyText());
    }
}
