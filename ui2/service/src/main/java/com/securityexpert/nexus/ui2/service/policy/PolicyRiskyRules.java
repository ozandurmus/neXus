package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.ToIntBiFunction;

/**
 * The "Risky rules" lists of one stored package (PO 2026-12-23): which enabled accept rules carry which of six risk marks.
 * A mark is an observation read from the stored snapshot, not a violation; nothing here reads a device or proposes a change.
 *
 * <p>Every membership is three-valued: {@code TRUE} (listed), {@code FALSE} (not listed) or {@code null} (not evaluable,
 * counted apart and never as safe).</p>
 * <ul>
 *   <li>{@link #ANY_SOURCE}, {@link #ANY_DESTINATION}, {@link #ANY_SERVICE}: the Any test of {@link PolicyRuleMetrics} on the
 *       rule's own cell. A negated cell is not Any; application-default is not Any service. A rule limited to users or user
 *       groups is not Any source. A security group criterion whose side is not stored leaves an Any source or destination
 *       not evaluable. For these lists only, a source or destination whose resolved IPv4 ranges cover the whole address space
 *       (Cisco ASA {@code any4}, an object of {@code 0.0.0.0/0}, directly or in a group) is listed as Any too; {@code any6}
 *       alone is not.</li>
 *   <li>{@link #ANY_ALL}: all three at once.</li>
 *   <li>{@link #BROAD_ACCESS}: the permissiveness level High; Unknown is not evaluable.</li>
 *   <li>{@link #HIGH_RISK_SERVICE}: the closed table of {@link PolicyBroadRisk}: listed when the service cell proves one of
 *       its tcp ports, not evaluable when it only may permit one (an application, application-default, an unread object).
 *       An Any service is listed under Any service and not here.</li>
 * </ul>
 *
 * <p>Only rules of security rulebases that are enabled and whose action accepts are read. A rule whose enabled state or
 * action is unknown is counted as not assessed.</p>
 */
final class PolicyRiskyRules {
    private PolicyRiskyRules() {}

    static final String ANY_SOURCE = "ANY_SOURCE", ANY_DESTINATION = "ANY_DESTINATION", ANY_SERVICE = "ANY_SERVICE",
        ANY_ALL = "ANY_ALL", BROAD_ACCESS = "BROAD_ACCESS", HIGH_RISK_SERVICE = "HIGH_RISK_SERVICE";
    /** The six lists in screen order. */
    static final List<String> LISTS = List.of(ANY_SOURCE, ANY_DESTINATION, ANY_SERVICE, ANY_ALL, BROAD_ACCESS, HIGH_RISK_SERVICE);
    static final Map<String, String> LIST_WORDS = Map.of(ANY_SOURCE, "Any source", ANY_DESTINATION, "Any destination",
        ANY_SERVICE, "Any service", ANY_ALL, "Any source, destination and service", BROAD_ACCESS, "Broad access",
        HIGH_RISK_SERVICE, "High-risk service");
    static final String MEMBERS = "MEMBERS", NOT_EVALUABLE = "NOT_EVALUABLE";
    static final Set<String> STATES = Set.of(MEMBERS, NOT_EVALUABLE);
    /** Every fixed word the response carries (the AIView projection lets only these through). */
    static final Set<String> WORDS;
    static {
        var words = new java.util.HashSet<>(LISTS);
        words.addAll(STATES);
        WORDS = Set.copyOf(words);
    }
    static final Set<String> VENDORS = Set.of("CP", "PAN", "ASA", "FGT");
    static final int PAGE_SIZE = 100;
    /** The rule extras that name who a rule matches, which the text filter reads. */
    static final List<String> USER_EXTRAS = List.of("source-user", "user", "security-group");

    /** One assessed rule. {@code identities} are the stored user or group criteria that narrow who the rule matches. */
    record Entry(Rule rule, String sectionName, List<String> marks, List<String> unknown, List<Integer> riskyPorts,
            List<String> identities, int points) {
        boolean in(String list, String state) { return (NOT_EVALUABLE.equals(state) ? unknown : marks).contains(list); }
    }

    /** {@code entries} are in the default order: most marks, then ranking points, then rule number. */
    record Result(List<Entry> entries, int assessed, int notAssessed) {
        List<Entry> list(String list, String state) { return entries.stream().filter(e -> e.in(list, state)).toList(); }
        /** One count pair per list, over every assessed rule. The counts overlap and are never added up. */
        List<Map<String, Object>> counts() {
            return LISTS.stream().map(list -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", list);
                m.put("count", list(list, MEMBERS).size());
                m.put("notEvaluable", list(list, NOT_EVALUABLE).size());
                return m;
            }).toList();
        }
    }

    /**
     * Reads every rule of {@code snapshot} once. {@code snapshot} carries the objects the permissiveness verdict reads;
     * {@code verdict} is that verdict of one rule; {@code points} its ranking points, -1 where the rule is not ranked.
     */
    static Result evaluate(PolicySnapshot snapshot, Function<Rule, Map<String, Object>> verdict,
            ToIntBiFunction<Rule, Map<String, Object>> points) {
        String vendor = snapshot.metadata().vendor();
        List<Entry> entries = new ArrayList<>();
        int notAssessed = 0;
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                if (Boolean.FALSE.equals(rule.enabled())) continue;
                String action = rule.action();
                boolean unknownAction = action == null || action.isBlank() || "UNKNOWN".equals(action);
                if (!unknownAction && !PolicyNormalization.ALLOWING_ACTIONS.contains(action)) continue;
                if (unknownAction || rule.enabled() == null) { notAssessed++; continue; }
                var permissiveness = verdict.apply(rule);
                entries.add(entry(snapshot, vendor, section, rule, permissiveness, points.applyAsInt(rule, permissiveness)));
            }
        }
        // A stable sort: rules that tie keep the policy's own order.
        entries.sort(Comparator.<Entry>comparingInt(e -> -e.marks().size()).thenComparingInt(e -> -e.points())
            .thenComparingInt(e -> e.rule().number()));
        return new Result(List.copyOf(entries), entries.size(), notAssessed);
    }

    private static Entry entry(PolicySnapshot snapshot, String vendor, Section section, Rule rule,
            Map<String, Object> permissiveness, int points) {
        Map<String, PolicyObject> objects = snapshot.objects();
        List<String> users = users(rule);
        List<String> groups = rule.extras().getOrDefault("security-group", List.of());
        Boolean source = users.isEmpty() ? anyAddress(snapshot, rule.source(), "source") : Boolean.FALSE;
        Boolean destination = anyAddress(snapshot, rule.destination(), "destination");
        Boolean service = PolicyRuleMetrics.anyCell(rule.service(), "service", objects, vendor);
        if (!groups.isEmpty()) {
            if (Boolean.TRUE.equals(source)) source = null;
            if (Boolean.TRUE.equals(destination)) destination = null;
        }
        List<Integer> riskyPorts = new ArrayList<>();
        Map<String, Boolean> membership = new LinkedHashMap<>();
        membership.put(ANY_SOURCE, source);
        membership.put(ANY_DESTINATION, destination);
        membership.put(ANY_SERVICE, service);
        membership.put(ANY_ALL, all(source, destination, service));
        membership.put(BROAD_ACCESS, broad(permissiveness));
        membership.put(HIGH_RISK_SERVICE, Boolean.TRUE.equals(service) ? Boolean.FALSE : riskyService(snapshot, rule, riskyPorts));
        List<String> marks = new ArrayList<>(), unknown = new ArrayList<>();
        membership.forEach((list, value) -> {
            if (value == null) unknown.add(list);
            else if (value) marks.add(list);
        });
        return new Entry(rule, section.name(), List.copyOf(marks), List.copyOf(unknown), List.copyOf(riskyPorts),
            identities(rule), points);
    }

    private static List<String> users(Rule rule) {
        List<String> users = new ArrayList<>();
        for (String key : List.of("source-user", "user"))
            for (String value : rule.extras().getOrDefault(key, List.of())) if (!"any".equals(value)) users.add(value);
        return users;
    }

    /** The stored user and security group criteria that narrow who the rule matches. */
    static List<String> identities(Rule rule) {
        List<String> identities = users(rule);
        identities.addAll(rule.extras().getOrDefault("security-group", List.of()));
        return List.copyOf(identities);
    }

    /** The Any test of the address lists: {@link PolicyRuleMetrics#anyCell}, or a cell proven to cover all of IPv4. */
    private static Boolean anyAddress(PolicySnapshot snapshot, Cell cell, String field) {
        Boolean any = PolicyRuleMetrics.anyCell(cell, field, snapshot.objects(), snapshot.metadata().vendor());
        return !Boolean.TRUE.equals(any) && !cell.negated() && coversIpv4(snapshot, cell) ? Boolean.TRUE : any;
    }

    /**
     * True when the references that resolve to static addresses together cover {@code 0.0.0.0-255.255.255.255}. Each is read
     * on its own, so an unreadable reference beside them cannot take the proof away; a dynamic object or access role proves nothing.
     */
    private static boolean coversIpv4(PolicySnapshot snapshot, Cell cell) {
        var budget = new PolicyNormalization.Budget(ZoneMatrixPolicyBridge.RULE_WORK_BUDGET);
        List<ZoneMatrixPolicyBridge.IpRange> ranges = new ArrayList<>();
        try {
            for (String ref : cell.refs()) {
                var bound = ZoneMatrixPolicyBridge.resolveAddressCell(snapshot, new Cell(List.of(ref), false), false, budget);
                if (bound.notEvaluableReason() == null) ranges.addAll(bound.lowerIpv4());
            }
        } catch (RuntimeException unreadable) {
            return false;
        }
        ranges.sort(Comparator.comparingLong(ZoneMatrixPolicyBridge.IpRange::start));
        long next = 0;
        for (var range : ranges) {
            if (range.start() > next) return false;
            next = Math.max(next, range.end() + 1);
        }
        return next > 0xFFFF_FFFFL;
    }

    /** Three-valued "and": one certain no decides, otherwise one unknown keeps it unknown. */
    private static Boolean all(Boolean... values) {
        boolean unknown = false;
        for (Boolean value : values) {
            if (Boolean.FALSE.equals(value)) return false;
            unknown |= value == null;
        }
        return unknown ? null : true;
    }

    private static Boolean broad(Map<String, Object> permissiveness) {
        String level = PolicyInsights.permissivenessLevel(permissiveness);
        return "High".equals(level) ? Boolean.TRUE : "Low".equals(level) || "Medium".equals(level) ? Boolean.FALSE : null;
    }

    /** Adds the proven table ports to {@code proven}; see the class comment for the three answers. */
    private static Boolean riskyService(PolicySnapshot snapshot, Rule rule, List<Integer> proven) {
        try {
            // A negated or empty service cell and an unread object come back with a reason.
            var bound = ZoneMatrixPolicyBridge.resolveServiceAndApplication(snapshot, rule.service(), rule.application(),
                snapshot.metadata().vendor(), new PolicyNormalization.Budget(ZoneMatrixPolicyBridge.RULE_WORK_BUDGET));
            if (bound.notEvaluableReason() != null || bound.panApplicationDefault()) return null;
            var lower = bound.lowerPorts().getOrDefault("tcp", List.of());
            var upper = bound.upperPorts().getOrDefault("tcp", List.of());
            boolean possible = false;
            for (int port : PolicyBroadRisk.RISKY_TCP_PORTS) {
                if (lower.stream().anyMatch(r -> r.low() <= port && port <= r.high())) proven.add(port);
                possible |= upper.stream().anyMatch(r -> r.low() <= port && port <= r.high());
            }
            return !proven.isEmpty() ? Boolean.TRUE : possible ? null : Boolean.FALSE;
        } catch (RuntimeException unreadable) {
            proven.clear();
            return null;
        }
    }

    /**
     * The text filter: rule number, rule name, the names of the objects in the four cells and the user criteria, as a
     * case-insensitive substring. {@code shown} is the snapshot whose names the caller may see (masked for AIView).
     */
    static <T> List<T> filter(List<T> entries, Function<T, Rule> ruleOf, String query, PolicySnapshot shown) {
        String needle = query == null ? "" : query.strip().toLowerCase(Locale.ROOT);
        if (needle.isEmpty()) return entries;
        Map<String, Rule> rules = new java.util.HashMap<>();
        for (Section section : shown.sections()) for (Rule rule : section.rules()) rules.putIfAbsent(rule.id(), rule);
        return entries.stream().filter(entry -> {
            Rule rule = rules.get(ruleOf.apply(entry).id());
            if (rule == null) return false;
            List<String> words = new ArrayList<>(List.of(String.valueOf(rule.number()), String.valueOf(rule.name())));
            for (Cell cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application()))
                for (String ref : cell.refs()) {
                    var object = shown.objects().get(ref);
                    if (object != null) words.add(object.name());
                }
            for (String key : USER_EXTRAS) words.addAll(rule.extras().getOrDefault(key, List.of()));
            return words.stream().anyMatch(w -> w != null && w.toLowerCase(Locale.ROOT).contains(needle));
        }).toList();
    }

    /** The wire row of one rule, unmasked; names leave only through the AIView projection of the response. */
    static Map<String, Object> row(Entry entry) {
        Rule rule = entry.rule();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ruleId", rule.id());
        m.put("number", rule.number());
        m.put("name", rule.name());
        m.put("sectionName", entry.sectionName());
        m.put("source", cell(rule.source()));
        m.put("destination", cell(rule.destination()));
        m.put("service", cell(rule.service()));
        m.put("application", cell(rule.application()));
        // The wire key is the Palo Alto field name for every vendor, so one masking rule covers the identities.
        m.put("source-user", entry.identities());
        m.put("riskMarks", entry.marks());
        m.put("riskUnknown", entry.unknown());
        m.put("riskyPorts", entry.riskyPorts());
        var hits = rule.hitCounts();
        m.put("hits", hits == null ? null : hits.hits());
        m.put("lastHit", hits == null ? null : hits.lastHit());
        if (hits != null && hits.counterState() != null) m.put("counterState", hits.counterState());
        return m;
    }

    static Map<String, Object> cell(Cell cell) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("refs", cell.refs());
        m.put("negated", cell.negated());
        return m;
    }

    static final String NOT_CARRIED = "This policy does not carry the chosen labels: no rule of it is listed.";

    /**
     * The CSV of a label-filtered export: a first line that names the filter, then the file as it is without labels, or for a
     * policy that does not match only a line saying so and the column names.
     */
    static byte[] filteredCsv(String words, boolean matches, java.util.function.Supplier<byte[]> rows) {
        String head = PolicyQueryService.csvCell("Label filter (approved labels): " + words) + "\r\n"
            + (matches ? "" : PolicyQueryService.csvCell(NOT_CARRIED) + "\r\n" + CSV_HEADER);
        var out = new java.io.ByteArrayOutputStream();
        out.writeBytes(head.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (matches) out.writeBytes(rows.get());
        return out.toByteArray();
    }

    static final String CSV_HEADER = "Rule number,Section,Rule name,Source,Destination,Service,Application,Users,"
        + "Risk marks,Not evaluable for,High-risk services,Hits,Last hit,Rule id\r\n";

    /**
     * The CSV of rows already projected for the caller. {@code rows} and {@code objects} are {@link #row} maps and object
     * views, masked for AIView.
     */
    static byte[] csv(List<?> rows, List<?> objects) {
        return csv(rows, objects, null);
    }

    /** {@code oldestFirstHit} is the policy fact a zero-hit rule's "Last hit" cell is worded with ({@link PolicyZeroHits}). */
    static byte[] csv(List<?> rows, List<?> objects, String oldestFirstHit) {
        Map<Object, Object> names = new java.util.HashMap<>();
        for (Object item : objects) if (item instanceof Map<?, ?> o) names.put(o.get("id"), o.get("name"));
        StringBuilder csv = new StringBuilder(CSV_HEADER);
        for (Object item : rows) {
            Map<?, ?> row = (Map<?, ?>) item;
            var fields = java.util.Arrays.asList(row.get("number"), row.get("sectionName"), row.get("name"),
                cellText(row.get("source"), names), cellText(row.get("destination"), names), cellText(row.get("service"), names),
                cellText(row.get("application"), names), joined(row.get("source-user")),
                words(row.get("riskMarks")), words(row.get("riskUnknown")), ports(row.get("riskyPorts")),
                row.get("hits"),
                PolicyZeroHits.applies(row.get("hits"), row.get("lastHit")) ? PolicyZeroHits.sentence(oldestFirstHit) : row.get("lastHit"),
                row.get("ruleId"));
            csv.append(fields.stream().map(PolicyQueryService::csvCell).collect(java.util.stream.Collectors.joining(","))).append("\r\n");
        }
        return csv.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /** An object the snapshot does not hold is written as UNKNOWN, never left out. */
    static String cellText(Object value, Map<Object, Object> names) {
        if (!(value instanceof Map<?, ?> cell) || !(cell.get("refs") instanceof List<?> refs)) return "";
        String text = refs.stream().map(ref -> String.valueOf(names.getOrDefault(ref, "UNKNOWN")))
            .collect(java.util.stream.Collectors.joining("; "));
        return Boolean.TRUE.equals(cell.get("negated")) ? "not " + text : text;
    }

    static String joined(Object value) {
        return value instanceof List<?> list ? list.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining("; ")) : "";
    }

    private static String words(Object value) {
        return value instanceof List<?> list
            ? list.stream().map(code -> LIST_WORDS.getOrDefault(String.valueOf(code), "UNKNOWN")).collect(java.util.stream.Collectors.joining("; "))
            : "";
    }

    private static String ports(Object value) {
        return value instanceof List<?> list
            ? list.stream().map(port -> PolicyBroadRisk.RISKY_SERVICE_WORDS.getOrDefault(((Number) port).intValue(), "UNKNOWN"))
                .collect(java.util.stream.Collectors.joining("; "))
            : "";
    }
}
