package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.platform.RuleLabel;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The rule list as a CSV file (backlog policy_insights_p2__rules_csv_export): one row per rule that matches the query, in
 * the order the list shows them, unpaged, up to {@link #MAX_ROWS}. It renders the same projection the JSON list returns
 * (the body {@link PolicyQueryService#rulesCsv} builds and, for a masked caller, masks as a whole with
 * {@link PolicyPrivacy#mask}), so a cell never says something different from the screen: address and service cells print the
 * object names, a missing hit count is UNKNOWN (never 0), a masked caller gets pseudonyms. Cells are written by
 * {@link PolicyQueryService#csvCell} (the hygiene and insight exports' writer, with the formula guard); there is no second escaper.
 *
 * <p>The file ends with four schedule columns ({@link #SCHEDULE_HEADER}: days left, time zone known, evaluated at, recurring), 27 columns
 * without a ledger. They are read from the rule's {@code scheduleStates} (one judgement per schedule alternative at the request's
 * one instant), so a saved file says when "active" or "expired" was true.</p>
 *
 * <p>The route's file has, before them, twelve "Seen in logs" columns (the usage ledger's evidence of the rule, {@link #LEDGER_HEADER}),
 * a second kind of evidence beside the firewall's counters and never merged with them. This class takes the ledger entries as a
 * plain map and reads no repository; a rule without an entry is UNKNOWN / LEDGER_UNREADABLE, and numbers are empty (never 0) for
 * NO_LEDGER_DAYS and UNKNOWN.</p>
 *
 * <p>With {@code contents=true} three more columns ({@link PolicyRuleContents#HEADER}: what the Sources, Destinations and Services
 * objects contain) are appended at the very end, after the schedule columns, so no existing column moves; without it the file is
 * byte for byte what it was.</p>
 */
final class PolicyRulesCsv {
    private PolicyRulesCsv() {}
    /** A technical bound on the file, not a policy refusal: above it the file ends with {@link #cappedLine} and the response says so. */
    static final int MAX_ROWS = 20_000;
    static final String HEADER = "Policy,Rule number,Section,Rule name,Enabled,Action,Sources,Destinations,Services,Applications,Users,"
        + "Zones from,Zones to,Log / track,Schedule,Schedule status,Install on / targets,Comment,Hit count,Last hit,Hit counts collected at,Evidence collected at";
    /**
     * The usage ledger's "Seen in logs" evidence (amendment 13), appended after the counters so no existing column moves. It is a
     * second kind of evidence and is never merged with the hit counters: only closed words, UTC calendar days and counts.
     */
    static final String LEDGER_HEADER = ",Seen in logs state,Seen in logs last day (UTC),Seen in logs first day (UTC),Log days with traffic,Log flows counted,"
        + "Covered log days,Log calendar span days,Latest log coverage word,Latest log coverage day,Seen in logs reason,Rule identified by name only,Never in an upload";
    /**
     * The schedule judgement's own columns (PO 2026-12-01 decision 8, "print 'as of'"), the last four of every file, after the
     * ledger columns when there are any, so no existing column moves: the days left per schedule alternative, whether the device
     * time zone was known, the one instant the statuses were judged at and, last (PO priority 3, "expired, active, recurring"),
     * whether each alternative repeats (YES / NO / UNKNOWN, as the server judged it; empty for a rule with no schedule).
     */
    static final String SCHEDULE_HEADER = ",Schedule days left,Schedule time zone known,Schedule evaluated at,Schedule recurring";
    /**
     * One column of every file, right before the four schedule columns (PO 2026-12-09, section 9 item 4): the rulebase the rule is in, ACCESS (access and security
     * rules, inline layers included), NAT or OTHER (default, implicit and not-evaluated rules), so a count taken from the file never
     * adds NAT rules to access rules. A section the file cannot classify says UNKNOWN.
     */
    static final String RULEBASE_HEADER = ",Rulebase";
    /** The 22 counter columns, the rulebase column and the four schedule columns, for the overload that carries no ledger. */
    static final String COUNTER_HEADER = HEADER + RULEBASE_HEADER + SCHEDULE_HEADER + "\r\n";
    static final String DELIVERY_HEADER = ",Manager delivery";
    private static final String SEP = " | ";
    private static final String UNRESOLVED = "Unresolved object";
    private static final String[] MONTHS = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    private static final String[] DAYS = {"", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
    private static final Pattern DATE = Pattern.compile("^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}:\\d{2}).*$", Pattern.DOTALL);

    /** The file, whether more rules matched than it holds and whether a contents cell left members out. */
    record Result(byte[] body, boolean capped, boolean cellsCut) {}

    static String cappedLine(int cap) { return "capped at " + cap + " rules; narrow the query"; }

    /**
     * The cells of the file before any format is applied, shared by the CSV and the Excel file ({@link PolicyRulesXlsx}).
     *
     * @param header   the comma separated column names (no name holds a comma)
     * @param ruleUids the {@code uuid} of each row's rule, in row order; empty when the rule has none
     * @param cap      the row cap this table was built with
     */
    record Table(String header, List<List<String>> rows, List<String> ruleUids, List<String> ruleIds, boolean capped, boolean cellsCut, int cap) {}

    /**
     * @param body   the list body: {@code metadata}, {@code sections} (each {@code name} and {@code rules}, in file order) and
     *               {@code objects}; already masked for a masked caller
     * @param matched how many rules matched the query (the rows written never exceed {@code cap})
     */
    static Result render(Map<String, Object> body, int matched, int cap) {
        return render(body, matched, cap, null);
    }

    /**
     * @param ledger the ledger entry of each written rule by rule id; {@code null} writes the 22 counter columns only. A rule with
     *               no entry here reads UNKNOWN / LEDGER_UNREADABLE (a missing answer is never "no traffic").
     */
    static Result render(Map<String, Object> body, int matched, int cap, Map<String, RouRuleLedgerView.RuleLedger> ledger) {
        return render(body, matched, cap, ledger, null);
    }

    /** @param contents {@code null} for the names-only file; else the resolver of the three contents columns. */
    static Result render(Map<String, Object> body, int matched, int cap, Map<String, RouRuleLedgerView.RuleLedger> ledger,
            PolicyRuleContents contents) {
        var table = table(body, matched, cap, ledger, contents);
        return new Result(csv(table), table.capped(), table.cellsCut());
    }

    /** The CSV bytes of a table. */
    static byte[] csv(Table table) {
        StringBuilder csv = new StringBuilder(table.header()).append("\r\n");
        for (List<String> fields : table.rows()) csv.append(fields.stream().map(PolicyQueryService::csvCell).collect(Collectors.joining(","))).append("\r\n");
        if (table.capped()) csv.append(PolicyQueryService.csvCell(cappedLine(table.cap()))).append("\r\n");
        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    static Table table(Map<String, Object> body, int matched, int cap, Map<String, RouRuleLedgerView.RuleLedger> ledger,
            PolicyRuleContents contents) {
        Map<?, ?> metadata = body.get("metadata") instanceof Map<?, ?> m ? m : Map.of();
        String policy = text(metadata.get("name")), collectedAt = text(metadata.get("collectedAt"));
        String zeroHits = PolicyZeroHits.sentence(metadata.get(PolicyZeroHits.FIELD));
        // Only for a policy its manager no longer delivers: one more column, the last, on every row. Other files are unchanged.
        String delivery = text(metadata.get("deliveryNote"));
        Map<String, Map<?, ?>> objects = new HashMap<>();
        if (body.get("objects") instanceof List<?> list) for (Object o : list) if (o instanceof Map<?, ?> m && m.get("id") != null) objects.put(String.valueOf(m.get("id")), m);
        String header = HEADER + (ledger == null ? "" : LEDGER_HEADER) + RULEBASE_HEADER + SCHEDULE_HEADER
            + (contents == null ? "" : PolicyRuleContents.HEADER) + (delivery.isEmpty() ? "" : DELIVERY_HEADER);
        List<List<String>> rows = new ArrayList<>();
        List<String> ruleUids = new ArrayList<>();
        List<String> ruleIds = new ArrayList<>();
        if (body.get("sections") instanceof List<?> sections) for (Object s : sections) {
            if (!(s instanceof Map<?, ?> section) || !(section.get("rules") instanceof List<?> rules)) continue;
            String sectionName = text(section.get("name"));
            String rulebase = text(section.get("rulebase")).isEmpty() ? "UNKNOWN" : text(section.get("rulebase"));
            for (Object r : rules) {
                if (!(r instanceof Map<?, ?> rule)) continue;
                rows.add(row(policy, sectionName, rule, objects, collectedAt, zeroHits, ledger, rulebase, contents, delivery));
                ruleUids.add(text(rule.get("uuid")));
                ruleIds.add(text(rule.get("id")));
            }
        }
        return new Table(header, rows, ruleUids, ruleIds, matched > cap, contents != null && contents.cut(), cap);
    }

    private static List<String> row(String policy, String section, Map<?, ?> rule, Map<String, Map<?, ?>> objects, String collectedAt,
            String zeroHits, Map<String, RouRuleLedgerView.RuleLedger> ledger, String rulebase, PolicyRuleContents contents,
            String delivery) {
        Map<?, ?> extras = rule.get("extras") instanceof Map<?, ?> m ? m : Map.of();
        var hits = hits(rule.get("hitCounts"), zeroHits);
        List<Object> fields = Arrays.asList(policy, rule.get("number"), section, RuleLabel.text(text(rule.get("name")), text(rule.get("comment"))), enabled(rule.get("enabled")), actionWord(text(rule.get("action"))),
            cell(rule.get("source"), objects), cell(rule.get("destination"), objects), cell(rule.get("service"), objects), cell(rule.get("application"), objects),
            join(extra(extras, "source-user", objects), extra(extras, "user", objects)),
            join(extra(extras, "from", objects)), join(extra(extras, "to", objects)),
            text(rule.get("log")), schedules(rule.get("schedules")), scheduleStatus(rule),
            join(extra(extras, "install-on", objects), targets(extras, rule.get("targetDevices"))),
            text(rule.get("comment")), hits[0], hits[1], hits[2], collectedAt);
        fields = new ArrayList<>(fields);
        if (ledger != null) fields.addAll(Arrays.asList(ledgerCells(ledger.get(text(rule.get("id"))))));
        fields.add(rulebase);
        fields.addAll(Arrays.asList(scheduleCells(rule)));
        if (contents != null) for (String column : List.of("source", "destination", "service")) fields.add(contents.cell(rule.get(column)));
        if (!delivery.isEmpty()) fields.add(delivery);
        return fields.stream().map(PolicyRulesCsv::text).toList();
    }

    /**
     * The twelve ledger cells of one rule. Dates are UTC calendar days (never "N days ago"). Numbers and dates print for SEEN,
     * NOT_SEEN_IN_COVERED_PERIOD and NOT_EVALUABLE; for NO_LEDGER_DAYS and UNKNOWN they are empty, never 0 ("nothing uploaded" and
     * "could not read" must not read as "no traffic"). A missing entry is UNKNOWN / LEDGER_UNREADABLE.
     */
    static String[] ledgerCells(RouRuleLedgerView.RuleLedger entry) {
        if (entry == null) return new String[] {"UNKNOWN", "", "", "", "", "", "", "", "", RouRuleLedgerView.Reason.LEDGER_UNREADABLE.name(), "", ""};
        var state = entry.state();
        boolean figures = state == RouRuleLedgerView.State.SEEN || state == RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD
            || state == RouRuleLedgerView.State.NOT_EVALUABLE;
        boolean identityKnown = !(state == RouRuleLedgerView.State.UNKNOWN && (entry.reason() == RouRuleLedgerView.Reason.LEDGER_UNREADABLE
            || entry.reason() == RouRuleLedgerView.Reason.SNAPSHOT_UNREADABLE || entry.reason() == RouRuleLedgerView.Reason.RULE_NOT_IN_SNAPSHOT));
        return new String[] {state.name(),
            figures ? day(entry.lastSeen()) : "", figures ? day(entry.firstSeen()) : "",
            figures ? String.valueOf(entry.daysSeen()) : "", figures ? String.valueOf(entry.flowCount()) : "",
            figures ? String.valueOf(entry.coveredDays()) : "", figures ? String.valueOf(entry.calendarSpanDays()) : "",
            figures && entry.latestCoverageWord() != null ? entry.latestCoverageWord().name() : "",
            figures && entry.latestCoverageDay() != null ? entry.latestCoverageDay().toString() : "",
            state == RouRuleLedgerView.State.UNKNOWN && entry.reason() != null ? entry.reason().name() : "",
            identityKnown ? (entry.identityFallback() ? "yes" : "no") : "",
            state == RouRuleLedgerView.State.UNKNOWN ? "" : (entry.neverInExport() ? "yes" : "no")};
    }
    /**
     * Days left, time zone known, evaluated at and recurring, read from the rule's {@code scheduleStates} (one entry per schedule alternative,
     * judged by {@link PolicyScheduleState} at the request's one instant; nothing is recomputed and no clock is read here). Days
     * left and time zone known are joined in the order of the Schedule cell; days left is empty for an alternative that is not
     * expiring and UNKNOWN when it is expiring with no number. A rule with no schedule has nothing to judge (four empty cells);
     * a rule with schedules and no judgement says UNKNOWN, never a guess. Recurring is YES for {@code recurring == true}, NO for
     * {@code false} and UNKNOWN for null or an absent key (an unreadable schedule or an older judgement), one place per alternative.
     */
    static String[] scheduleCells(Map<?, ?> rule) {
        int alternatives = rule.get("schedules") instanceof List<?> list ? (int) list.stream().filter(s -> s instanceof Map<?, ?>).count() : 0;
        List<Map<?, ?>> states = rule.get("scheduleStates") instanceof List<?> list
            ? list.stream().filter(s -> s instanceof Map<?, ?>).<Map<?, ?>>map(s -> (Map<?, ?>) s).toList() : List.of();
        return scheduleCells(states, alternatives);
    }
    /**
     * The same four cells from the already evaluated {@code scheduleStates} of one rule and the number of its stored schedule
     * alternatives (the hygiene CSV, which judges the schedules itself at the request's instant). Same words, same " | " joins.
     */
    static String[] scheduleCells(List<? extends Map<?, ?>> states, int alternatives) {
        if (alternatives == 0) return new String[] {"", "", "", ""};
        if (states.size() != alternatives) return new String[] {"UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"};
        String asOf = states.stream().map(s -> text(s.get("asOf"))).filter(t -> !t.isEmpty()).findFirst().orElse("UNKNOWN");
        return new String[] {
            states.stream().map(s -> Boolean.TRUE.equals(s.get("expiring")) ? (s.get("daysLeft") instanceof Number n ? String.valueOf(n.longValue()) : "UNKNOWN") : "")
                .collect(Collectors.joining(SEP)),
            states.stream().map(s -> s.get("timezoneKnown") instanceof Boolean b ? (b ? "YES" : "NO") : "UNKNOWN").collect(Collectors.joining(SEP)),
            asOf,
            states.stream().map(s -> s.get("recurring") instanceof Boolean b ? (b ? "YES" : "NO") : "UNKNOWN").collect(Collectors.joining(SEP))};
    }
    private static String day(java.time.Instant instant) {
        return instant == null ? "" : instant.atOffset(java.time.ZoneOffset.UTC).toLocalDate().toString();
    }

    /** true / false, and UNKNOWN when the source did not say. */
    private static String enabled(Object value) { return value instanceof Boolean b ? String.valueOf(b) : "UNKNOWN"; }
    /** The viewer's {@code actionWord}: the vendor's action word, readable; UNKNOWN when empty. */
    static String actionWord(String action) {
        if (action.isEmpty()) return "UNKNOWN";
        String spaced = Pattern.compile("\\bnat\\b", Pattern.CASE_INSENSITIVE).matcher(action.replace('-', ' ')).replaceFirst("NAT");
        return Character.toUpperCase(spaced.charAt(0)) + spaced.substring(1);
    }
    /** An address / service / application cell as object names joined by " | "; a negated cell is {@code NOT (...)}. */
    private static String cell(Object cell, Map<String, Map<?, ?>> objects) {
        if (!(cell instanceof Map<?, ?> map) || !(map.get("refs") instanceof List<?> refs) || refs.isEmpty()) return "";
        String names = refs.stream().map(ref -> name(String.valueOf(ref), objects)).collect(Collectors.joining(SEP));
        return Boolean.TRUE.equals(map.get("negated")) ? "NOT (" + names + ")" : names;
    }
    /** The viewer's chip: the object's name, "Unresolved object" when the id is not in the objects the list carries. */
    private static String name(String ref, Map<String, Map<?, ?>> objects) {
        var object = objects.get(ref);
        return object != null && object.get("name") != null ? String.valueOf(object.get("name")) : UNRESOLVED;
    }
    /** An extras field: a value naming a listed object prints that object's name, any other value prints as it is (as the viewer does). */
    private static List<String> extra(Map<?, ?> extras, String key, Map<String, Map<?, ?>> objects) {
        if (!(extras.get(key) instanceof List<?> values)) return List.of();
        return values.stream().map(v -> {
            String value = String.valueOf(v);
            return objects.containsKey(value) ? name(value, objects) : value;
        }).toList();
    }
    /** Palo Alto target selectors: the enrolled firewall's name, else "not enrolled (serial)"; a value that is no known serial passes through. */
    private static List<String> targets(Map<?, ?> extras, Object devices) {
        if (!(extras.get("target-selectors") instanceof List<?> serials)) return List.of();
        Map<String, Map<?, ?>> bySerial = new HashMap<>();
        if (devices instanceof List<?> list) for (Object d : list) if (d instanceof Map<?, ?> m && m.get("serial") != null) bySerial.put(String.valueOf(m.get("serial")), m);
        return serials.stream().map(s -> {
            String serial = String.valueOf(s);
            var device = bySerial.get(serial);
            if (device == null) return serial;
            return Boolean.TRUE.equals(device.get("enrolled")) ? (text(device.get("name")).isEmpty() ? serial : text(device.get("name"))) : "not enrolled (" + serial + ")";
        }).toList();
    }
    @SafeVarargs
    private static String join(List<String>... parts) {
        return Arrays.stream(parts).flatMap(List::stream).collect(Collectors.joining(SEP));
    }
    private static String schedules(Object value) {
        if (!(value instanceof List<?> list)) return "";
        return list.stream().filter(s -> s instanceof Map<?, ?>).map(s -> scheduleLabel((Map<?, ?>) s)).collect(Collectors.joining(SEP));
    }
    /** The analysis's schedule status as the detail panel prints it: always / active / upcoming / expired, UNKNOWN when it cannot be told; plus "expiring". */
    private static String scheduleStatus(Map<?, ?> rule) {
        String status = text(rule.get("timeStatus"));
        String word = status.isEmpty() || status.equals("unknown") ? "UNKNOWN" : status;
        return Boolean.TRUE.equals(rule.get("expiring")) && !status.equals("expired") ? word + " · expiring" : word;
    }
    /**
     * Hit count, last hit and the counters' collection time as the usage column prints them, except that a count that was
     * not collected (no counters, or no count in them) is UNKNOWN, never 0. A zero count with no recorded last hit is "0" and
     * the sentence of {@link PolicyZeroHits}, as the table's tooltip says it.
     */
    private static String[] hits(Object counters, String zeroHits) {
        if (!(counters instanceof Map<?, ?> counts)) return new String[] {"UNKNOWN", "UNKNOWN", "UNKNOWN"};
        Object count = counts.get("hits");
        String last = text(counts.get("lastHit")), collected = text(counts.get("collectedAt"));
        if (com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts.NOT_ON_FIREWALL.equals(counts.get("counterState")))
            return new String[] {"Not on the firewall yet", "Not on the firewall yet", collected.isEmpty() ? "UNKNOWN" : collected};
        String hits = count instanceof Number n ? String.valueOf(n.longValue()) : "UNKNOWN";
        boolean none = PolicyZeroHits.applies(count, last);
        return new String[] {hits, none ? zeroHits : last.isEmpty() ? "UNKNOWN" : last, collected.isEmpty() ? "UNKNOWN" : collected};
    }

    /** The viewer's {@code scheduleLabel} (PolicyRuleViewer.tsx), word for word. */
    static String scheduleLabel(Map<?, ?> s) {
        String kind = text(s.get("kind")), start = text(s.get("start")), end = text(s.get("end"));
        List<?> windows = s.get("windows") instanceof List<?> l ? l : List.of();
        String zone = Boolean.TRUE.equals(s.get("timezoneKnown")) ? text(s.get("timezone")) : "(device timezone unknown)";
        if (kind.equals("unknown")) return "Unknown schedule · " + zone;
        if (kind.equals("one-time")) {
            if (windows.size() > 1) return windows.stream().map(w -> w instanceof Map<?, ?> m ? date(text(m.get("start"))) + " – " + date(text(m.get("end"))) : "")
                .collect(Collectors.joining("; ")) + " · " + zone;
            return (start.isEmpty() ? "" : "From " + date(start) + " · ") + (end.isEmpty() ? "No end date" : "Until " + date(end)) + " · " + zone;
        }
        String windowText = windows.stream().map(w -> w instanceof Map<?, ?> m ? window(m) : "").collect(Collectors.joining("; "));
        return (start.isEmpty() ? "" : "From " + date(start) + " · ") + windowText + (end.isEmpty() ? "" : " · Until " + date(end)) + " · " + zone;
    }
    private static String window(Map<?, ?> w) {
        List<?> months = w.get("months") instanceof List<?> l ? l : List.of(), days = w.get("days") instanceof List<?> l ? l : List.of(),
            monthDays = w.get("monthDays") instanceof List<?> l ? l : List.of();
        String prefix = months.isEmpty() ? "" : "Months " + months.stream().map(String::valueOf).collect(Collectors.joining(", ")) + " · ";
        String which;
        if (days.stream().map(String::valueOf).collect(Collectors.joining(",")).equals("1,2,3,4,5")) which = "Weekdays";
        else if (!days.isEmpty()) which = days.stream().map(d -> d instanceof Number n && n.intValue() >= 1 && n.intValue() <= 7 ? DAYS[n.intValue()] : "").collect(Collectors.joining(", "));
        else if (!monthDays.isEmpty()) which = "Days " + monthDays.stream().map(String::valueOf).collect(Collectors.joining(", ")) + " of month";
        else which = "Daily";
        return prefix + which + " " + text(w.get("start")) + "–" + text(w.get("end"));
    }
    private static String date(String value) {
        Matcher m = DATE.matcher(value);
        if (!m.matches()) return value;
        int month = Integer.parseInt(m.group(2));
        return Integer.parseInt(m.group(3)) + " " + (month >= 1 && month <= 12 ? MONTHS[month - 1] : "undefined") + " " + m.group(1) + " " + m.group(4);
    }
    private static String text(Object value) { return value == null ? "" : String.valueOf(value); }
}
