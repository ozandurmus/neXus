package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PortExpression;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import java.time.Instant;
import java.util.*;

final class PolicyRuleMetrics {
    /**
     * {@code zoneUnknown}: the status is "unknown" only because a schedule's device time zone is not stored (at least one schedule
     * is {@link PolicySchedule#zoneOnlyUnknown}, every other one reads and every object resolved). It is a reason, not a verdict.
     */
    record Time(String status, List<PolicySchedule> schedules, boolean expiring, boolean zoneUnknown, boolean complete) {
        Time(String status, List<PolicySchedule> schedules, boolean expiring, boolean zoneUnknown) { this(status, schedules, expiring, zoneUnknown, true); }
    }
    static Time time(Rule rule, Map<String, PolicyObject> objects, Instant now) { return time(rule, objects, now, ""); }
    static Time time(Rule rule, Map<String, PolicyObject> objects, Instant now, String vendor) {
        return time(rule, objects, now, vendor, new int[]{2048});
    }
    static Time time(Rule rule, Map<String, PolicyObject> objects, Instant now, String vendor, int[] budget) {
        return time(rule, objects, now, vendor, budget, PolicySchedule.DEFAULT_EXPIRING_HORIZON);
    }
    static Time time(Rule rule, Map<String, PolicyObject> objects, Instant now, String vendor, java.time.Duration horizon) {
        return time(rule, objects, now, vendor, new int[]{2048}, horizon);
    }
    /** {@code horizon} only decides how far ahead "expiring" looks; "expired" and the unknown-zone margin do not depend on it. */
    static Time time(Rule rule, Map<String, PolicyObject> objects, Instant now, String vendor, int[] budget, java.time.Duration horizon) {
        List<String> refs = new ArrayList<>(rule.extras().getOrDefault("time", List.of()));
        refs.addAll(rule.extras().getOrDefault("schedule", List.of()));
        // A0-FG-5: a FortiGate policy whose schedule was not collected has no default schedule; it is never read as "always".
        boolean scheduleMissing = rule.extras().getOrDefault("fgt-missing-default", List.of()).contains("schedule");
        if (refs.isEmpty()) return new Time((vendor.equals("CP") || rule.extras().containsKey("time-uncollected") || scheduleMissing) ? "unknown" : "always", List.of(), false, false, !(vendor.equals("CP") || rule.extras().containsKey("time-uncollected") || scheduleMissing));
        List<PolicySchedule> schedules = new ArrayList<>();
        boolean known = true, any = false;
        for (String id : refs) {
            if (--budget[0] < 0) { known = false; break; }
            var o = objects.get(id);
            if (o != null && o.status().equals("RESOLVED") && o.type().equals("any")) any = true;
            else known &= schedules(id, objects, schedules, new HashSet<>(), budget);
        }
        if (any) return new Time("always", List.of(), false, false);
        List<String> states = schedules.stream().map(s -> s.status(now)).toList();
        String status = states.contains("active") ? "active" : states.contains("always") ? "always"
                : !known || states.isEmpty() || states.contains("unknown") ? "unknown"
                : states.contains("upcoming") ? "upcoming" : "expired";
        // Union: expiry is meaningful only when every alternative has a finite end.
        boolean expiring = known && !schedules.isEmpty() && schedules.stream().allMatch(s -> s.expiring(now, horizon) || s.status(now).equals("expired")) && !status.equals("expired");
        // The time zone alone explains an "unknown" when no schedule is unreadable for another reason (those keep the incomplete-evidence reading).
        boolean zoneUnknown = status.equals("unknown") && known && schedules.stream().anyMatch(s -> s.zoneOnlyUnknown(now))
                && schedules.stream().allMatch(s -> !s.status(now).equals("unknown") || s.zoneOnlyUnknown(now));
        return new Time(status, schedules, expiring, zoneUnknown, known);
    }
    /**
     * The instant a rule's time restriction finally closes: the latest stored end among its schedule alternatives (the rule is
     * open while any alternative is), and only for a rule whose evaluated status is active, upcoming or expired and whose every
     * alternative has a finite end. {@code null} otherwise (always, unknown, unresolved, no schedule, an alternative without an
     * end, a recurring window with no end date): "no provable end" is never a far-future instant.
     */
    static Instant windowCloses(Time time) {
        if (!Set.of("active", "upcoming", "expired").contains(time.status()) || time.schedules().isEmpty()) return null;
        Instant latest = null;
        for (PolicySchedule schedule : time.schedules()) {
            Instant end = schedule.endInstant();
            if (end == null) return null;
            if (latest == null || end.isAfter(latest)) latest = end;
        }
        return latest;
    }
    private static boolean schedules(String id, Map<String, PolicyObject> objects, List<PolicySchedule> out, Set<String> path, int[] budget) {
        var o = objects.get(id);
        if (--budget[0] < 0 || o == null || !o.status().equals("RESOLVED") || !path.add(id) || path.size() > 32) return false;
        boolean known = true;
        if (o.schedule() != null) out.add(o.schedule());
        else if (!o.type().equals("time-group") || o.members().isEmpty()) known = false;
        for (String child : o.members()) { if (budget[0] <= 0) return false; known &= schedules(child, objects, out, path, budget); }
        path.remove(id); return known;
    }
    /** Work units per rule for the breadth traversal; independent of the snapshot-wide shadowing budget. */
    static final int RULE_BUDGET = 2048;
    static final String BUDGET = "Analysis budget reached";
    static final String NO_BROAD = "No broad selectors in resolved objects";
    static final String INVENTORY = "Group members resolved from the domain object inventory";
    /** A Check Point dictionary object without values (or an empty group) whose values/members the domain inventory carries. */
    static final String VALUES_INVENTORY = "Object values resolved from the domain object inventory";
    /**
     * Fixed vocabulary for why a selector cannot be assessed. Each names the cause instead of one generic sentence, so the
     * remaining Unknown verdicts can be counted per cause (no names, no values).
     */
    static final String NOT_COLLECTED = "Unresolved: object not in collected evidence";
    static final String APPLICATION_NOT_COLLECTED = "Unresolved: application not in collected configuration";
    static final String SERVICE_NOT_COLLECTED = "Unresolved: service not in collected configuration";
    static final String PRECEDENCE = "Unresolved: object precedence unknown";
    static final String EXCLUSION = "Unresolved: group with exclusion";
    static final String UNSUPPORTED = "Unresolved: unsupported object type";
    static final String REGION = "Unresolved: region object";
    static final String FQDN = "Unresolved: FQDN object";
    static final String EMPTY_GROUP = "Unresolved: empty group";
    static final String NO_VALUES = "Unresolved: object without values";
    static final String EMPTY_SELECTOR = "Unresolved: empty selector";
    static final String CYCLE = "Unresolved: group cycle or depth limit";
    static final String PORT = "Unresolved: unsupported port expression";
    static final String DYNAMIC = "Unresolved: dynamic membership";
    /** Check Point wildcard object: address plus wildcard mask, possibly non-contiguous, so not an interval. */
    static final String WILDCARD = "Unresolved: wildcard object";
    /** PO 2026-10-20 (addendum): a Check Point access role is an identity-based specific selection, 0 points. */
    static final String ACCESS_ROLE = "Access role (identity-based)";
    /** PO 2026-10-20 (addendum): a Check Point security zone selection adds 1 point. */
    static final String ZONE = "Zone-based selection";
    /** PO 2026-10-20: a named Palo Alto predefined App-ID or service is a specific selection, 0 breadth points. */
    static final String PREDEFINED = "Predefined App-ID/service, ports not collected";
    /** PO 2026-10-20: application any adds no point when the service is specific (including application-default). */
    static final String ANY_APPLICATION_SPECIFIC_SERVICE = "Any application (0 points: service is specific)";
    static final Map<String, String> DYNAMIC_BY_TYPE = Map.of(
        "access-role", "Unresolved: access role", "dynamic-object", "Unresolved: dynamic object",
        "dns-domain", "Unresolved: DNS domain", "security-zone", "Unresolved: security zone",
        "updatable-object", "Unresolved: updatable object", "address-group", "Unresolved: dynamic address group",
        "external-list", "Unresolved: external dynamic list", "dynamic-user-group", "Unresolved: dynamic user group",
        "application-filter", "Unresolved: application filter");
    static final Set<String> FIXED_REASONS;
    static {
        var all = new LinkedHashSet<>(List.of(BUDGET, NO_BROAD, INVENTORY, NOT_COLLECTED, APPLICATION_NOT_COLLECTED,
            SERVICE_NOT_COLLECTED, PRECEDENCE, EXCLUSION, UNSUPPORTED, REGION, FQDN, EMPTY_GROUP, NO_VALUES, EMPTY_SELECTOR,
            CYCLE, PORT, DYNAMIC, PREDEFINED, ANY_APPLICATION_SPECIFIC_SERVICE, "Broad service range", "Service: application default ports",
            VALUES_INVENTORY, WILDCARD, ACCESS_ROLE, ZONE));
        all.addAll(DYNAMIC_BY_TYPE.values());
        FIXED_REASONS = Set.copyOf(all);
    }
    private static final Set<String> ADDRESS_SERVICE_TYPES = Set.of("any", "address", "host", "network", "address-range", "group",
        "address-group", "service", "service-tcp", "service-udp", "service-group", "application-group", "application", "gateway");

    static Map<String, Object> permissiveness(Rule r, Map<String, PolicyObject> objects) {
        return permissiveness(r, objects, new int[]{RULE_BUDGET}, "");
    }
    static Map<String, Object> permissiveness(Rule r, Map<String, PolicyObject> objects, int[] budget) {
        return permissiveness(r, objects, budget, "");
    }
    /**
     * Scoring per PO_DECISION_RECORD_2026_10_20_POLICY_PERMISSIVENESS_SCORING.md (documented in
     * POLICY_HYGIENE_W1_A_NOTES.md): Any source, Any destination and Any service 3 points each; Any application 1 point,
     * but 0 when the service is specific or application-default; each Large CIDR (IPv4 prefix <= 16, or an IPv4 range of
     * at least 65,536 addresses) or Broad service range (>= 1024 ports) 1 point; an allow rule with a Large CIDR in source
     * and in destination {@link #LARGE_BOTH_SIDES_POINTS} more (PO 2026-12-26, section 6 of the record); 0 Low, 1-3 Medium, >= 4 High. Any unassessable selector makes the verdict Unknown
     * irrespective of the score, and the Unknown names its causes. {@code vendor} "PAN" enables the predefined rule.
     * Check Point (any vendor but PAN), addendum of the same record: an access role is a specific selection (0 points,
     * {@link #ACCESS_ROLE}); a security zone adds 1 point once per rule ({@link #ZONE}).
     */
    static Map<String, Object> permissiveness(Rule r, Map<String, PolicyObject> objects, int[] budget, String vendor) {
        boolean pan = "PAN".equals(vendor);
        Set<String> reasons = new LinkedHashSet<>(), gaps = new LinkedHashSet<>(); boolean known = true;
        for (var entry : List.of(Map.entry("source", r.source()), Map.entry("destination", r.destination()), Map.entry("service", r.service()), Map.entry("application", r.application()))) {
            if (entry.getKey().equals("application") && entry.getValue().refs().isEmpty() && !entry.getValue().negated()) continue;
            Cell cell = entry.getValue();
            if (cell.negated()) { reasons.add("Negated " + entry.getKey() + " needs analysis"); known = false; continue; }
            if (cell.refs().isEmpty()) { gaps.add(EMPTY_SELECTOR); known = false; }
            for (String id : cell.refs()) {
                if (budget[0] <= 0) { gaps.add(BUDGET); known = false; break; }
                known &= breadth(id, entry.getKey(), objects, reasons, gaps, new HashSet<>(), budget, vendor);
            }
        }
        if (reasons.contains("Any application") && !reasons.contains("Any service")) {
            var ordered = new ArrayList<>(reasons); ordered.set(ordered.indexOf("Any application"), ANY_APPLICATION_SPECIFIC_SERVICE);
            reasons = new LinkedHashSet<>(ordered);
        }
        int score = 0;
        for (String field : List.of("source", "destination", "service")) if (reasons.contains("Any " + field)) score += 3;
        if (reasons.contains("Any application")) score += 1;
        score += (int) reasons.stream().filter(s -> s.startsWith("Large ") || s.startsWith("Broad ") || s.equals(ZONE)).count();
        if (reasons.contains("Large CIDR in source") && reasons.contains("Large CIDR in destination") && allows(r)) score += LARGE_BOTH_SIDES_POINTS;
        if (known && score == 0 && !reasons.contains(ANY_APPLICATION_SPECIFIC_SERVICE)) reasons.add(NO_BROAD);
        reasons.addAll(gaps);
        return permissiveness(!known ? "Unknown" : score >= 4 ? "High" : score >= 1 ? "Medium" : "Low", List.copyOf(reasons), score);
    }
    /** PO 2026-12-26: a large network on both sides of an allow rule is High (1 + 1 + 2 = 4) whatever the service is. */
    static final int LARGE_BOTH_SIDES_POINTS = 2;
    /** The size of an IPv4 /16: from here on a range counts as a Large CIDR. */
    private static final long LARGE_ADDRESSES = 65_536;
    private static final Set<String> ALLOW_ACTIONS = Set.of("accept", "allow", "permit");
    private static boolean allows(Rule r) {
        return r.action() != null && ALLOW_ACTIONS.contains(r.action().strip().toLowerCase(java.util.Locale.ROOT));
    }
    /** Whether an object is one IPv4 range (Check Point first/last pair, or {@code ip-range: a-b}) of at least {@link #LARGE_ADDRESSES}. */
    private static boolean largeRange(List<String> values) {
        String first = null, last = null;
        for (String v : values) {
            if (v.startsWith("ip-range: ")) {
                String[] ends = v.substring(10).split("-");
                if (ends.length == 2 && wide(ends[0], ends[1])) return true;
            } else if (v.startsWith("ipv4-address-first: ") || v.startsWith("ip-address-first: ")) first = v.substring(v.indexOf(": ") + 2);
            else if (v.startsWith("ipv4-address-last: ") || v.startsWith("ip-address-last: ")) last = v.substring(v.indexOf(": ") + 2);
        }
        return first != null && last != null && wide(first, last);
    }
    private static boolean wide(String first, String last) {
        long from = ipv4(first), to = ipv4(last);
        return from >= 0 && to >= from && to - from + 1 >= LARGE_ADDRESSES;
    }
    /** The address as a number, or -1 when the text is not a dotted IPv4 address. */
    private static long ipv4(String text) {
        String[] parts = text.strip().split("\\.", -1);
        if (parts.length != 4) return -1;
        long value = 0;
        for (String part : parts) {
            if (!part.matches("[0-9]{1,3}") || Integer.parseInt(part) > 255) return -1;
            value = value * 256 + Integer.parseInt(part);
        }
        return value;
    }
    /** The gaps after which a cell may still stand for "any": a reference whose identity is not established. */
    private static final Set<String> UNREAD_FOR_ANY = Set.of(BUDGET, NOT_COLLECTED, APPLICATION_NOT_COLLECTED, SERVICE_NOT_COLLECTED,
        PRECEDENCE, EXCLUSION, EMPTY_GROUP, EMPTY_SELECTOR, CYCLE);
    /**
     * The Any test of the permissiveness verdict for one cell alone: {@code TRUE} when the cell holds an {@code any} object
     * (directly or through a group), {@code FALSE} when it does not (a negated cell is never Any; a named object whose
     * values are not expanded is a named selection), {@code null} when a reference cannot be resolved, so that Any can
     * neither be shown nor excluded. {@code field} is source, destination or service.
     */
    static Boolean anyCell(Cell cell, String field, Map<String, PolicyObject> objects, String vendor) {
        if (cell.negated()) return false;
        if (cell.refs().isEmpty()) return null;
        Set<String> reasons = new HashSet<>(), gaps = new HashSet<>();
        int[] budget = {RULE_BUDGET};
        for (String id : cell.refs()) {
            if (budget[0] <= 0) { gaps.add(BUDGET); break; }
            breadth(id, field, objects, reasons, gaps, new HashSet<>(), budget, vendor);
        }
        if (reasons.contains("Any " + field)) return true;
        return gaps.stream().anyMatch(UNREAD_FOR_ANY::contains) ? null : false;
    }
    private static boolean fail(Set<String> gaps, String reason) { gaps.add(reason); return false; }
    private static boolean breadth(String id, String field, Map<String, PolicyObject> objects, Set<String> reasons, Set<String> gaps,
            Set<String> path, int[] budget, String vendor) {
        boolean pan = "PAN".equals(vendor);
        if (--budget[0] < 0) return fail(gaps, BUDGET);
        var o = objects.get(id);
        if (o == null) return fail(gaps, NOT_COLLECTED);
        if (!path.add(id) || path.size() > 32) return fail(gaps, CYCLE);
        switch (o.status()) {
            case "RESOLVED" -> { }
            case "DYNAMIC" -> {
                // PO 2026-10-20 addendum (Check Point): membership stays enforcement-time (shadowing still does not
                // evaluate it), but for permissiveness an access role is a specific identity selection and a security
                // zone a zone-wide selection worth 1 point.
                if (!pan && o.type().equals("access-role")) { reasons.add(ACCESS_ROLE); path.remove(id); return true; }
                if (!pan && o.type().equals("security-zone")) { reasons.add(ZONE); path.remove(id); return true; }
                return fail(gaps, DYNAMIC_BY_TYPE.getOrDefault(o.type(), DYNAMIC));
            }
            case "UNKNOWN" -> { return fail(gaps, PRECEDENCE); }
            case "UNSUPPORTED" -> {
                if (o.type().equals("group")) return fail(gaps, EXCLUSION);
                return fail(gaps, o.values().contains("native-type: wildcard") ? WILDCARD : UNSUPPORTED);
            }
            case "UNRESOLVED" -> {
                // A Palo Alto rule names an App-ID or service that is not in the collected configuration: a predefined
                // (vendor content) object. PO 2026-10-20: a specific selection, 0 breadth points ("any" is never this).
                if (pan && o.type().equals("unresolved") && (field.equals("application") || field.equals("service"))) {
                    reasons.add(PREDEFINED); path.remove(id); return true;
                }
                return fail(gaps, field.equals("application") ? APPLICATION_NOT_COLLECTED
                    : field.equals("service") ? SERVICE_NOT_COLLECTED : NOT_COLLECTED);
            }
            default -> { return fail(gaps, field.equals("application") ? APPLICATION_NOT_COLLECTED
                : field.equals("service") ? SERVICE_NOT_COLLECTED : NOT_COLLECTED); }
        }
        if (!ADDRESS_SERVICE_TYPES.contains(o.type())) return fail(gaps, o.type().equals("region") ? REGION : UNSUPPORTED);
        if (o.type().equals("any")) { reasons.add("Any " + field); path.remove(id); return true; }
        // A named application (Check Point application/site or category, Palo Alto custom application) is a specific
        // selection: the documented model scores only Any application. A gateway object is the gateway's own addresses.
        if (o.type().equals("application") || o.type().equals("gateway") && o.members().isEmpty()) { path.remove(id); return true; }
        // Palo Alto application-default: the selected applications on their standard ports only (PAN-OS 9.0 App-ID
        // release note); not Any service. The mapper resolves only the reserved keyword itself to this shape.
        if (o.type().equals("service") && o.name().equals("application-default") && o.members().isEmpty() && o.values().isEmpty()) {
            reasons.add("Service: application default ports"); path.remove(id); return true;
        }
        if (o.members().isEmpty() && o.values().isEmpty())
            return fail(gaps, Set.of("group", "address-group", "service-group", "application-group").contains(o.type()) ? EMPTY_GROUP : NO_VALUES);
        if (largeRange(o.values())) reasons.add("Large CIDR in " + field);
        for (String v : o.values()) {
            if (--budget[0] < 0) return fail(gaps, BUDGET);
            if (v.startsWith("fqdn:")) return fail(gaps, FQDN);
            if (v.startsWith("dynamic/")) return fail(gaps, DYNAMIC_BY_TYPE.get("address-group"));
            if (v.matches(".*\\/(?:[0-9]|1[0-6])$") || v.matches("mask-length4: (?:[0-9]|1[0-6])")) reasons.add("Large CIDR in " + field);
            if (v.startsWith("port: ") || v.matches("protocol/(tcp|udp)/port: .*")) {
                boolean comparisons = v.startsWith("port: ") && (PortExpression.readsComparisons(vendor, "tcp") && o.values().contains("protocol: tcp")
                        || PortExpression.readsComparisons(vendor, "udp") && o.values().contains("protocol: udp"));
                for (String range : v.substring(v.indexOf(": ") + 2).split(",")) {
                    String[] ends = range.trim().split("-");
                    try {
                        if (comparisons && (range.strip().startsWith(">") || range.strip().startsWith("<"))) {
                            var read = PortExpression.read(range, true);
                            if (read != null && read.last() - read.first() >= 1024) reasons.add("Broad service range");
                            continue;
                        }
                        if (ends.length == 2 && Integer.parseInt(ends[1]) - Integer.parseInt(ends[0]) >= 1024) reasons.add("Broad service range"); }
                    catch (NumberFormatException ignored) { return fail(gaps, PORT); }
                }
            }
        }
        boolean known = true;
        for (String child : o.members()) {
            if (budget[0] <= 0) return fail(gaps, BUDGET);
            known &= breadth(child, field, objects, reasons, gaps, path, budget, vendor);
        }
        path.remove(id); return known;
    }
    /** The permissiveness metric with a fixed key order (level, reasons, score), the same in every JVM run. */
    static Map<String, Object> permissiveness(Object level, Object reasons, Object score) {
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("level", level); out.put("reasons", reasons); out.put("score", score);
        return java.util.Collections.unmodifiableMap(out);
    }
}
