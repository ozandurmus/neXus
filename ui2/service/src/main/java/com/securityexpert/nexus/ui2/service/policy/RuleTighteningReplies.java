package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysis.Seen;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Which destinations of an uploaded log never answered (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md, "Destinations
 * that never answered"). An optional column holds the packets the server sent back; an endpoint is a destination and a service. An
 * internet-facing rule also carries scans, and without this their destinations would be proposed like any other. Used only by
 * {@link RuleTighteningAnalysis}; the column is no field of {@link OfflineCsv}, so other uploads stay as they are.
 */
final class RuleTighteningReplies {
    static final String COLUMN = "replies", LEAVE_OUT = "leaveOutUnanswered";
    static final String GAP = "UNANSWERED_LEFT_OUT", NOTHING_LEFT = "ONLY_UNANSWERED_FLOWS";
    static final int MOST_ENDPOINTS = 200;

    private enum Verdict { ANSWERED, UNANSWERED, ONE_WAY, UNKNOWN }
    private record Endpoint(long destination, long service) {}
    /** What the rows of one endpoint say. {@code days} is kept only when flows may be left out. */
    private static final class Rows {
        boolean replied, unreadable;
        long rows, untimed;
        BitSet days;
    }
    /** What one unanswered endpoint rests on; every flow of it is another source. */
    private static final class Listed {
        final Seen seen = new Seen();
        long sources;
    }
    /** What was removed, and the days of the rows that remain. */
    record LeftOut(long rows, long untimed, Set<LocalDate> days) {}

    private final String header;
    private final boolean leaveOut;
    private int column = -1;
    private final Map<Endpoint, Rows> endpoints = new HashMap<>();
    private final Map<LocalDate, Integer> dayIndex = new HashMap<>();
    private final List<LocalDate> indexed = new ArrayList<>();

    private RuleTighteningReplies(String header, boolean leaveOut) {
        this.header = header; this.leaveOut = leaveOut;
    }

    /** Takes the two keys out of {@code mapping}; null when no replies column is mapped. */
    static RuleTighteningReplies take(Map<String, String> mapping) {
        boolean mapped = mapping.containsKey(COLUMN), asked = mapping.containsKey(LEAVE_OUT);
        String header = mapping.remove(COLUMN), leave = mapping.remove(LEAVE_OUT);
        if (asked && !"true".equals(leave)) throw new IllegalArgumentException("CSV_MAPPING: leaveOutUnanswered must be true or absent");
        if (asked && !mapped) throw new IllegalArgumentException("CSV_MAPPING: leaveOutUnanswered needs a replies column");
        return mapped ? new RuleTighteningReplies(header, asked) : null;
    }

    boolean leaveOut() { return leaveOut; }

    /** As strict as {@link OfflineCsv#mapping}, which has run before and so has taken a byte order mark off the first header. */
    void resolve(List<String> headers, Map<String, Integer> columns) {
        if (header == null || !headers.contains(header) || columns.containsValue(headers.indexOf(header)))
            throw new IllegalArgumentException("CSV_MAPPING: select a different existing column for each field");
        column = headers.indexOf(header);
    }

    /** One accepted row. A value that is not a number is unknown: it never makes the row invalid and never means no answer. */
    void add(List<String> row, Flow flow, Instant time) {
        Rows rows = endpoints.computeIfAbsent(endpoint(flow), k -> new Rows());
        String value = row.get(column).trim();
        if (!value.matches("[0-9]{1,18}")) rows.unreadable = true;
        else if (Long.parseLong(value) > 0) rows.replied = true;
        rows.rows++;
        if (time == null) rows.untimed++;
        else if (leaveOut) {
            if (rows.days == null) rows.days = new BitSet();
            rows.days.set(dayIndex.computeIfAbsent(RuleTighteningAnalysis.day(time), day -> { indexed.add(day); return indexed.size() - 1; }));
        }
    }

    /** The {@code replies} part of the answer, over all accepted flows, so it is the same whether they are left out or not. */
    Map<String, Object> describe(Map<Flow, Seen> flows) {
        long[] counted = new long[Verdict.values().length];
        endpoints.forEach((endpoint, rows) -> counted[verdict(endpoint, rows).ordinal()]++);
        Map<Endpoint, Listed> unanswered = new HashMap<>();
        long distinct = 0, rowCount = 0, count = 0;
        for (var flow : flows.entrySet()) {
            Endpoint endpoint = endpoint(flow.getKey());
            if (verdict(endpoint, endpoints.get(endpoint)) != Verdict.UNANSWERED) continue;
            Listed listed = unanswered.computeIfAbsent(endpoint, k -> new Listed());
            listed.seen.add(flow.getValue());
            listed.sources++; distinct++; count += flow.getValue().count;
        }
        for (Endpoint endpoint : unanswered.keySet()) rowCount += endpoints.get(endpoint).rows;
        var ordered = new ArrayList<>(unanswered.entrySet());
        ordered.sort(Comparator.<Map.Entry<Endpoint, Listed>>comparingLong(e -> e.getValue().seen.count).reversed()
            .thenComparingLong(e -> e.getKey().destination()).thenComparingLong(e -> e.getKey().service()));
        var list = new ArrayList<Map<String, Object>>();
        for (var entry : ordered.subList(0, Math.min(MOST_ENDPOINTS, ordered.size()))) {
            var view = new LinkedHashMap<String, Object>(); Seen seen = entry.getValue().seen;
            view.put("destination", RouObservedValueSets.dotted(entry.getKey().destination()));
            // Only tcp can be unanswered.
            view.put("service", "tcp/" + entry.getKey().service());
            view.put("flowCount", seen.count); view.put("sources", entry.getValue().sources);
            view.put("firstSeen", seen.first == null ? "" : seen.first.toString()); view.put("lastSeen", seen.last == null ? "" : seen.last.toString());
            list.add(view);
        }
        var out = new LinkedHashMap<String, Object>();
        out.put("leftOut", leaveOut);
        out.put("answered", counted[Verdict.ANSWERED.ordinal()]); out.put("unanswered", counted[Verdict.UNANSWERED.ordinal()]);
        out.put("oneWay", counted[Verdict.ONE_WAY.ordinal()]); out.put("unknown", counted[Verdict.UNKNOWN.ordinal()]);
        out.put("unansweredFlows", distinct); out.put("unansweredRows", rowCount); out.put("unansweredCount", count);
        out.put("unansweredEndpoints", list); out.put("unansweredEndpointsTotal", ordered.size());
        return out;
    }

    /** Removes the flows of unanswered endpoints from {@code flows}. */
    LeftOut remove(Map<Flow, Seen> flows) {
        flows.keySet().removeIf(flow -> verdict(endpoint(flow), endpoints.get(endpoint(flow))) == Verdict.UNANSWERED);
        long rows = 0, untimed = 0;
        var remaining = new BitSet();
        for (var entry : endpoints.entrySet()) {
            Rows of = entry.getValue();
            if (verdict(entry.getKey(), of) == Verdict.UNANSWERED) { rows += of.rows; untimed += of.untimed; }
            else if (of.days != null) remaining.or(of.days);
        }
        var days = new HashSet<LocalDate>();
        remaining.stream().forEach(i -> days.add(indexed.get(i)));
        return new LeftOut(rows, untimed, days);
    }

    private static Endpoint endpoint(Flow flow) { return new Endpoint(flow.destination(), flow.service()); }
    /** A udp server may never answer, so silence says nothing about udp. */
    private static Verdict verdict(Endpoint endpoint, Rows rows) {
        if (rows.replied) return Verdict.ANSWERED;
        if (rows.unreadable) return Verdict.UNKNOWN;
        return endpoint.service() < RuleTightening.UDP_OFFSET ? Verdict.UNANSWERED : Verdict.ONE_WAY;
    }
}
