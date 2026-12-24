package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.*;
import java.io.*;
import java.time.*;
import java.util.*;
import java.util.function.LongFunction;
import java.util.regex.Pattern;

/** Only the returned aggregate shape may cross the persistence boundary. All row state is ephemeral. */
public final class OfflineAnalysis {
    private OfflineAnalysis() {}
    public static final String CAUTION = "Verify before applying; sample may be incomplete. No changes are applied.";
    public static final String COMPARISON = "Disagreement may indicate a stale snapshot or NAT/routing effects. SIEM names are compared exactly; ambiguous names are UNKNOWN.";
    public static final String ATTRIBUTION = "Counts describe attributed sample flows, not device hit counters. Period bounds use valid rows only. An ordered-layer flow can contribute to more than one rule. Unseen means not seen in attributed flows only. UNKNOWN reason counts can overlap. With a rule column, a row whose rule resolves to exactly one rule of the snapshot is attributed to that rule; other rows keep the lookup engine's attribution. A reason that applies to every evaluated flow is a policy limitation, reported once.";
    public static final String SET_LIMIT = "Exact observed sets exceed 50 entries; no bounded narrowing suggestion is available.";
    // Compiled once: each of these runs for every row of an uploaded log.
    private static final Pattern PORT = Pattern.compile("[0-9]{1,5}"), PROTOCOL = Pattern.compile("[a-z0-9-]{1,20}"), COUNT = Pattern.compile("[0-9]{1,10}"),
        EPOCH_SECONDS = Pattern.compile("[0-9]{10}"), EPOCH_MILLIS = Pattern.compile("[0-9]{13}"), IPV6_TEXT = Pattern.compile("[0-9a-fA-F:.]{2,45}"),
        IPV4_TEXT = Pattern.compile("[0-9.]{7,15}");
    private static final Instant EARLIEST = Instant.parse("1970-01-01T00:00:00Z"), LATEST = Instant.parse("9999-12-31T23:59:59Z");
    private static final Set<String> TCP_UDP = Set.of("tcp", "udp"), DECIDED_VERDICTS = Set.of("ALLOWED", "DENIED");
    private static final int WORK = 250_000;
    private static final int MAX_DISTINCT = 500_000;
    /** Whole-policy per-object states: the stored aggregate keeps counts per rule and at most this many entries per rule, and this many overall (ROU-5, V146). */
    static final int MEMBER_CAP = 20, TOTAL_MEMBER_CAP = 50_000;
    private static final List<String> STATE_ORDER = List.of("NOT_SEEN", "UNKNOWN", "NOT_AUDITABLE", "USED");
    static final class RowProblem extends RuntimeException {
        RowProblem(String reason) { super(reason, null, false, false); }
    }
    /** Package-private for the ledger day intake ({@link RouLedgerDayIntake}), which feeds it one S1 row at a time. */
    static final class Traffic {
        final Section section; final Rule rule;
        final NavigableMap<Long, Long> source = new TreeMap<>(), destination = new TreeMap<>(), service = new TreeMap<>();
        /** Earliest and latest valid row time per observed value; a value seen only by rows without a time has no entry. */
        final NavigableMap<Long, Instant[]> sourceTimes = new TreeMap<>(), destinationTimes = new TreeMap<>(), serviceTimes = new TreeMap<>();
        long flows; Instant first, last;
        /** Whole-policy mode with a rule column: rows (weighted by count) whose attribution to this rule differs from the engine-only result, and engine-undecided flows the log gave to this rule, per reason. */
        long changedRows; Map<String, Long> reasons;
        /** Flows (weighted by count) the log's own rule identity gave to this rule: the vendor already decided that this rule matched them, whatever the lookup engine can evaluate. */
        long logFlows;
        /** One-rule mode: rows (weighted by count) the log gives to another rule while the lookup engine decides this rule. Never USED: they only mark which objects could have been hit. */
        long engineOwnRows; final NavigableMap<Long, Long> otherSource = new TreeMap<>(), otherDestination = new TreeMap<>(), otherService = new TreeMap<>();
        Traffic(Section section, Rule rule) { this.section = section; this.rule = rule; }
        void time(Instant time) {
            if (time != null) { if (first == null || time.isBefore(first)) first = time; if (last == null || time.isAfter(last)) last = time; }
        }
    }
    public static Map<String, Object> analyze(PolicySnapshot snapshot, InputStream input, Map<String, String> mapping) throws IOException {
        return analyze(snapshot, input, mapping, OfflineCsv.MAX_BYTES, OfflineCsv.MAX_ROWS, null);
    }
    /** One-rule mode when {@code ruleId} is not null: exact match against a rule's id or uuid, RULE_NOT_FOUND / RULE_AMBIGUOUS otherwise. */
    public static Map<String, Object> analyze(PolicySnapshot snapshot, InputStream input, Map<String, String> mapping, String ruleId) throws IOException {
        return analyze(snapshot, input, mapping, OfflineCsv.MAX_BYTES, OfflineCsv.MAX_ROWS, ruleId);
    }
    static Map<String, Object> analyze(PolicySnapshot snapshot, InputStream input, Map<String, String> mapping, long maxBytes, int maxRows) throws IOException {
        return analyze(snapshot, input, mapping, maxBytes, maxRows, null);
    }
    static Map<String, Object> analyze(PolicySnapshot snapshot, InputStream input, Map<String, String> mapping, long maxBytes, int maxRows, String ruleId) throws IOException {
        var csv = new OfflineCsv(input, maxBytes); var headers = csv.next(); var columns = OfflineCsv.mapping(headers, mapping);
        var engine = PolicyLookup.prepare(snapshot, WORK, ExpirySkip.NONE);
        var traffic = new LinkedHashMap<String, Traffic>(); var names = new HashMap<String, Set<String>>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                if (traffic.putIfAbsent(rule.id(), new Traffic(section, rule)) != null)
                    throw new IllegalArgumentException("SNAPSHOT_IDENTITY: duplicate rule identifiers");
                names.computeIfAbsent(rule.id(), k -> new HashSet<>()).add(rule.id());
                if (rule.uuid() != null && !rule.uuid().isBlank()) names.computeIfAbsent(rule.uuid(), k -> new HashSet<>()).add(rule.id());
                if (rule.name() != null && !rule.name().isBlank()) names.computeIfAbsent(rule.name(), k -> new HashSet<>()).add(rule.id());
            }
        }
        String chosen = ruleId == null ? null : resolveRule(snapshot, traffic, ruleId);
        long otherRuleRows = 0, logGap = 0, engineFlows = 0, byLogRule = 0;
        boolean wholeLog = chosen == null && columns.containsKey("rule");
        Map<String, Long> gapByRule = new HashMap<>(), engineReasons = new TreeMap<>(), looseReasons = new TreeMap<>();
        Map<String, Long> parse = new TreeMap<>(), unknown = new TreeMap<>(), verdicts = new TreeMap<>();
        long rows = 0, invalid = 0, flows = 0, attributed = 0, agreements = 0, disagreements = 0, comparisonUnknown = 0;
        int distinct = 0; Instant first = null, last = null;
        List<String> row;
        while ((row = csv.next()) != null) {
            if (++rows > maxRows) throw new IllegalArgumentException("CSV_ROW_LIMIT: maximum 2000000 rows");
            if (Thread.currentThread().isInterrupted()) throw new IOException("ANALYSIS_INTERRUPTED");
            long count; Instant time; String source, destination, protocol, port, sourceZone, destinationZone;
            try {
                if (row.size() != headers.size()) throw new RowProblem("column count mismatch");
                count = count(value(row, columns, "count"), columns.containsKey("count"));
                time = time(value(row, columns, "time"), columns.containsKey("time"));
                source = address(value(row, columns, "source")); destination = address(value(row, columns, "destination"));
                port = value(row, columns, "port");
                if (!PORT.matcher(port).matches() || Integer.parseInt(port) > 65535) throw new RowProblem("invalid destination port");
                port = Integer.toString(Integer.parseInt(port));
                protocol = value(row, columns, "protocol").toLowerCase(Locale.ROOT);
                if (protocol.equals("6")) protocol = "tcp"; if (protocol.equals("17")) protocol = "udp";
                if (!PROTOCOL.matcher(protocol).matches()) throw new RowProblem("invalid protocol");
                sourceZone = zone(rawValue(row, columns, "sourceZone")); destinationZone = zone(rawValue(row, columns, "destinationZone"));
            } catch (RowProblem bad) { invalid++; parse.merge(bad.getMessage(), 1L, Long::sum); continue; }
            flows += count;
            // ROU-2 (contract section 4): with a rule identity column that resolves to exactly one rule of the snapshot, the log's own answer
            // decides which rule a row belongs to. An empty, unknown or ambiguous value gives no answer and the lookup engine's attribution applies.
            Set<String> logRule = columns.containsKey("rule") ? names.get(rawValue(row, columns, "rule")) : null;
            String logId = logRule != null && logRule.size() == 1 ? logRule.iterator().next() : null;
            boolean logChosen = chosen != null && logId != null && logId.equals(chosen);
            boolean logOther = chosen != null && logId != null && !logChosen;
            // Whole-policy mode (L7): the same single resolving identity decides the rule of a row.
            String logWhole = wholeLog ? logId : null;
            if (time != null) { if (first == null || time.isBefore(first)) first = time; if (last == null || time.isAfter(last)) last = time; }
            if (source.contains(":") || destination.contains(":") || !TCP_UDP.contains(protocol)) {
                unknown.merge(source.contains(":") || destination.contains(":") ? "IPv6 unsupported" : "protocol unsupported", count, Long::sum);
                verdicts.merge("UNKNOWN", count, Long::sum); if (columns.containsKey("rule")) comparisonUnknown += count;
                // No interval can be added for a value that is not IPv4 tcp/udp: a flow the log gives to the chosen rule stays unattributed, so no member may read NOT_SEEN.
                if (logChosen) logGap += count; else if (logOther) otherRuleRows += count; else if (logWhole != null) gapByRule.merge(logWhole, count, Long::sum);
                continue;
            }
            var result = engine.evaluate(new PolicyLookup.Query(source, destination, protocol + "/" + port, sourceZone, destinationZone, null, null)).body();
            String verdict = (String) result.get("verdict"); verdicts.merge(verdict, count, Long::sum); engineFlows += count;
            if (!DECIDED_VERDICTS.contains(verdict)) {
                Set<String> reasons = new LinkedHashSet<>(); unknownReasons(result, reasons);
                undecided(reasons, count, logWhole == null ? null : traffic.get(logWhole), wholeLog, unknown, engineReasons, looseReasons);
                // Preserve detailed uncertainty without attributing a first proven match after an uncertain rule.
                if (columns.containsKey("rule")) comparisonUnknown += count;
                // The engine could not decide: only the log can give this row to the chosen rule.
                if (logChosen) { attributed += count; traffic.get(chosen).logFlows += count; distinct += feed(traffic.get(chosen), count, time, source, destination, protocol, port); checkDistinct(distinct); }
                else if (logOther) otherRuleRows += count;
                else if (logWhole != null) { attributed += count; byLogRule += count; distinct += feedWhole(traffic.get(logWhole), count, time, source, destination, protocol, port, Set.of()); checkDistinct(distinct); }
                continue;
            }
            Set<String> decided = new LinkedHashSet<>();
            addDecision(result, decided);
            for (Object layer : (List<?>) result.get("layers")) {
                var decision = (Map<?, ?>) layer;
                if (DECIDED_VERDICTS.contains(decision.get("verdict"))) addDecision(decision, decided);
            }
            if (decided.isEmpty()) {
                undecided(Set.of("no deciding rule"), count, logWhole == null ? null : traffic.get(logWhole), wholeLog, unknown, engineReasons, looseReasons);
                if (columns.containsKey("rule")) comparisonUnknown += count;
                if (logChosen) { attributed += count; traffic.get(chosen).logFlows += count; distinct += feed(traffic.get(chosen), count, time, source, destination, protocol, port); checkDistinct(distinct); }
                else if (logOther) otherRuleRows += count;
                else if (logWhole != null) { attributed += count; byLogRule += count; distinct += feedWhole(traffic.get(logWhole), count, time, source, destination, protocol, port, Set.of()); checkDistinct(distinct); }
                continue;
            }
            // Agreement is counted for every decided row, whoever it is attributed to, and never changes the attribution.
            if (columns.containsKey("rule")) {
                String reported = rawValue(row, columns, "rule"); Set<String> matches = names.get(reported);
                // There is no single deciding rule for an all-allow ordered-layer result.
                Object finalRule = result.get("decidingRule");
                if (reported.isEmpty() || finalRule == null || matches != null && matches.size() != 1) comparisonUnknown += count;
                else if (matches != null && matches.contains(((Map<?, ?>) finalRule).get("ruleId"))) agreements += count;
                else disagreements += count;
            }
            if (chosen != null) {
                if (logChosen || !logOther && decided.contains(chosen)) {
                    attributed += count; if (logChosen) traffic.get(chosen).logFlows += count; distinct += feed(traffic.get(chosen), count, time, source, destination, protocol, port); checkDistinct(distinct);
                } else {
                    otherRuleRows += count;
                    // The log and the engine disagree about this rule: the row stays set aside, but it may have been a flow of this rule, so no object it could fall in may read NOT_SEEN.
                    if (logOther && decided.contains(chosen)) { traffic.get(chosen).engineOwnRows += count; distinct += feedOther(traffic.get(chosen), count, source, destination, protocol, port); checkDistinct(distinct); }
                }
                continue;
            }
            attributed += count;
            if (logWhole != null) {
                // The log's rule decides; every rule the engine alone would have credited, other than that one, loses the row.
                byLogRule += count;
                distinct += feedWhole(traffic.get(logWhole), count, time, source, destination, protocol, port, decided); checkDistinct(distinct);
                for (String id : decided) if (!id.equals(logWhole)) { var other = traffic.get(id); if (other == null) throw new IllegalArgumentException("SNAPSHOT_IDENTITY: deciding rule missing"); other.changedRows += count; }
                continue;
            }
            for (String id : decided) {
                var rule = traffic.get(id);
                if (rule == null) throw new IllegalArgumentException("SNAPSHOT_IDENTITY: deciding rule missing");
                distinct += feed(rule, count, time, source, destination, protocol, port); checkDistinct(distinct);
            }
        }
        if (rows == 0) throw new IllegalArgumentException("CSV_EMPTY: at least one data row is required");
        var out = new LinkedHashMap<String, Object>();
        out.put("mode", chosen == null ? "WHOLE_POLICY" : "ONE_RULE");
        if (chosen != null) {
            out.put("ruleId", chosen); out.put("otherRuleRows", otherRuleRows);
            // Of the set-aside rows, those the lookup engine would give to this rule; absent when there are none.
            long engineOwn = traffic.get(chosen).engineOwnRows; if (engineOwn > 0) out.put("otherRuleRowsEngineThisRule", engineOwn);
        }
        out.put("policyId", snapshot.metadata().id()); out.put("collectedAt", snapshot.metadata().collectedAt());
        out.put("rowCount", rows); out.put("invalidRows", invalid); out.put("flowCount", flows); out.put("attributedFlows", attributed);
        out.put("periodStart", text(first)); out.put("periodEnd", text(last));
        // A reason every evaluated flow carries is a policy limitation, said once; the others stay per flow (unattributed) or per rule.
        Set<String> policyWide = new TreeSet<>();
        if (wholeLog) {
            for (var reason : engineReasons.entrySet()) if (reason.getValue() == engineFlows && engineFlows > 0) policyWide.add(reason.getKey());
            looseReasons.forEach((reason, n) -> { if (!policyWide.contains(reason)) unknown.merge(reason, n, Long::sum); });
        }
        out.put("parseStats", statistics(parse)); out.put("unknownStats", statistics(unknown)); out.put("verdictStats", statistics(verdicts));
        out.put("agreementCount", agreements); out.put("disagreementCount", disagreements); out.put("comparisonUnknownCount", comparisonUnknown);
        out.put("comparisonEnabled", columns.containsKey("rule")); out.put("comparisonNote", COMPARISON); out.put("attributionNote", ATTRIBUTION);
        out.put("limitations", PolicyLookup.LIMITATIONS); out.put("caution", CAUTION);
        if (wholeLog) {
            out.put("policyLimitations", policyWide.stream().map(r -> Map.<String, Object>of("statReason", r)).toList());
            out.put("policyLimitedFlows", policyWide.isEmpty() ? 0L : engineFlows);
            // Of attributedFlows, the flows whose rule was named by the log's own rule identity; the rest were attributed by the lookup engine.
            out.put("attributedByLogRule", byLogRule);
        }
        var results = new ArrayList<Map<String, Object>>();
        long[] memberBudget = {TOTAL_MEMBER_CAP};
        for (Traffic rule : traffic.values()) if (chosen == null || rule.rule.id().equals(chosen))
            results.add(finish(snapshot, rule, rows, first, last, chosen != null, chosen != null ? logGap : gapByRule.getOrDefault(rule.rule.id(), 0L), wholeLog, policyWide, memberBudget));
        results.sort(Comparator.comparingLong((Map<String, Object> r) -> (Long) r.get("flowCount")).reversed());
        out.put("rules", results); return out;
    }
    /** Exact equality with a rule's id or uuid only: no name match, no normalization. Returns the resolved rule id. */
    private static String resolveRule(PolicySnapshot snapshot, Map<String, Traffic> traffic, String ruleId) {
        Set<String> found = new LinkedHashSet<>(); int matches = 0;
        for (Section section : snapshot.sections()) for (Rule rule : section.rules())
            if (ruleId.equals(rule.id()) || ruleId.equals(rule.uuid())) { matches++; found.add(rule.id()); }
        if (matches == 0) throw new IllegalArgumentException("RULE_NOT_FOUND: no rule of the snapshot has this identifier");
        if (matches > 1) throw new IllegalArgumentException("RULE_AMBIGUOUS: more than one rule of the snapshot has this identifier");
        // A rule outside security evaluation has no traffic entry and cannot be analysed.
        if (!traffic.containsKey(found.iterator().next())) throw new IllegalArgumentException("RULE_NOT_FOUND: no rule of the snapshot has this identifier");
        return found.iterator().next();
    }
    private static void unknownReasons(Map<?, ?> decision, Set<String> reasons) {
        if (decision.get("lookupReason") instanceof String reason) reasons.add(reason);
        for (String field : List.of("undecidableRules", "layers")) if (decision.get(field) instanceof List<?> nested)
            for (Object item : nested) if (item instanceof Map<?, ?> row && !"ALLOWED".equals(row.get("verdict")) && !"DENIED".equals(row.get("verdict")))
                unknownReasons(row, reasons);
    }
    private static void addDecision(Map<?, ?> result, Set<String> out) {
        if (result.get("decidingRule") instanceof Map<?, ?> rule) out.add((String) rule.get("ruleId"));
    }
    /** Engine could not decide a row: with a rule column in whole-policy mode its reasons are kept apart (per rule or loose) so policy-wide ones can be said once; otherwise as before. */
    private static void undecided(Set<String> reasons, long count, Traffic target, boolean wholeLog, Map<String, Long> unknown, Map<String, Long> engineReasons, Map<String, Long> loose) {
        if (!wholeLog) { for (String reason : reasons) unknown.merge(reason, count, Long::sum); return; }
        for (String reason : reasons) {
            engineReasons.merge(reason, count, Long::sum);
            if (target == null) loose.merge(reason, count, Long::sum);
            else { if (target.reasons == null) target.reasons = new TreeMap<>(); target.reasons.merge(reason, count, Long::sum); }
        }
    }
    /** A whole-policy row the log gives to one rule; counts a changed row (weighted by its count column, like every flow figure) when the engine alone would not have credited that rule. */
    private static int feedWhole(Traffic rule, long count, Instant time, String source, String destination, String protocol, String port, Set<String> engineRules) {
        if (!engineRules.contains(rule.rule.id())) rule.changedRows += count;
        rule.logFlows += count;
        return feed(rule, count, time, source, destination, protocol, port);
    }
    /** Adds one attributed row to a rule's observed values; returns the number of new distinct values. */
    static int feed(Traffic rule, long count, Instant time, String source, String destination, String protocol, String port) {
        rule.flows += count; rule.time(time);
        long sourceKey = PolicyRuleQuery.interval(source)[0], destinationKey = PolicyRuleQuery.interval(destination)[0];
        long serviceKey = (protocol.equals("udp") ? 65536L : 0) + Integer.parseInt(port);
        stamp(rule.sourceTimes, sourceKey, time); stamp(rule.destinationTimes, destinationKey, time); stamp(rule.serviceTimes, serviceKey, time);
        return add(rule.source, sourceKey, count) + add(rule.destination, destinationKey, count) + add(rule.service, serviceKey, count);
    }
    /**
     * The ledger day intake's row: like {@link #feed} for one aggregated S1 row that carries a first and a last time. Both times are stamped on
     * every observed value, so an object's first/last seen cover the whole span of the row.
     */
    static int feedSpan(Traffic rule, long count, Instant first, Instant last, String source, String destination, String protocol, String port) {
        int fresh = feed(rule, count, first, source, destination, protocol, port);
        if (last != null && !last.equals(first)) {
            rule.time(last);
            long sourceKey = PolicyRuleQuery.interval(source)[0], destinationKey = PolicyRuleQuery.interval(destination)[0];
            long serviceKey = (protocol.equals("udp") ? 65536L : 0) + Integer.parseInt(port);
            stamp(rule.sourceTimes, sourceKey, last); stamp(rule.destinationTimes, destinationKey, last); stamp(rule.serviceTimes, serviceKey, last);
        }
        return fresh;
    }
    /** A row the log gives to another rule while the engine decides this one: its values are kept apart from the observed ones, so they never make an object USED. */
    private static int feedOther(Traffic rule, long count, String source, String destination, String protocol, String port) {
        long sourceKey = PolicyRuleQuery.interval(source)[0], destinationKey = PolicyRuleQuery.interval(destination)[0];
        long serviceKey = (protocol.equals("udp") ? 65536L : 0) + Integer.parseInt(port);
        return add(rule.otherSource, sourceKey, count) + add(rule.otherDestination, destinationKey, count) + add(rule.otherService, serviceKey, count);
    }
    private static void stamp(Map<Long, Instant[]> times, long value, Instant time) {
        if (time == null) return;
        Instant[] span = times.get(value);
        if (span == null) times.put(value, new Instant[]{time, time});
        else { if (time.isBefore(span[0])) span[0] = time; if (time.isAfter(span[1])) span[1] = time; }
    }
    private static void checkDistinct(int distinct) {
        if (distinct > MAX_DISTINCT) throw new IllegalArgumentException("AGGREGATE_LIMIT: maximum 500000 distinct rule/value aggregates; split the sample");
    }
    private static int add(Map<Long, Long> values, long value, long count) { boolean fresh = !values.containsKey(value); values.merge(value, count, Long::sum); return fresh ? 1 : 0; }
    static String rawValue(List<String> row, Map<String, Integer> columns, String field) { return columns.containsKey(field) ? row.get(columns.get(field)) : ""; }
    static String value(List<String> row, Map<String, Integer> columns, String field) { return rawValue(row, columns, field).trim(); }
    static long count(String value, boolean present) {
        if (!present) return 1;
        if (!COUNT.matcher(value).matches()) throw new RowProblem("invalid count");
        long count = Long.parseLong(value); if (count < 1 || count > 1_000_000_000) throw new RowProblem("invalid count"); return count;
    }
    static Instant time(String value, boolean present) {
        if (!present) return null;
        try {
            Instant time = OfflineTimeValue.parse(value);
            if (time.isBefore(EARLIEST) || time.isAfter(LATEST)) throw new IllegalArgumentException();
            return time;
        } catch (RuntimeException invalid) { throw new RowProblem("invalid time (use ISO-8601 UTC or epoch seconds/milliseconds)"); }
    }
    static String address(String value) {
        if (value.contains(":")) {
            if (!IPV6_TEXT.matcher(value).matches()) throw new RowProblem("invalid IP address");
            try { java.net.InetAddress.getByName(value); return value; }
            catch (java.net.UnknownHostException invalid) { throw new RowProblem("invalid IP address"); }
        }
        try { if (!IPV4_TEXT.matcher(value).matches()) throw new IllegalArgumentException(); PolicyRuleQuery.interval(value); return value; }
        catch (IllegalArgumentException invalid) { throw new RowProblem("invalid IP address"); }
    }
    static String zone(String value) {
        if (value.length() > 200 || value.chars().anyMatch(Character::isISOControl)) throw new RowProblem("invalid zone"); return value;
    }
    private static String text(Instant value) { return value == null ? "" : value.toString(); }
    private static List<Map<String, Object>> statistics(Map<String, Long> stats) {
        return stats.entrySet().stream().map(e -> Map.<String, Object>of("statReason", e.getKey(), "count", e.getValue())).toList();
    }
    private static Map<String, Object> finish(PolicySnapshot snapshot, Traffic traffic, long rows, Instant first, Instant last, boolean oneRule, long logGap,
                                              boolean wholeLog, Set<String> policyWide, long[] memberBudget) {
        String[] problem = new String[1];
        var out = finish(snapshot, traffic, rows, first, last, problem);
        if (!oneRule && !wholeLog) return out;
        // A rule the log's own identity gave flows to was matched by the vendor, so what the lookup engine cannot say about the rule itself (install-on, an earlier rule, an ordered layer,
        // an identity constraint on another cell, a dynamic object in another cell) says nothing about which of its objects contain those flows: each object is judged on its own.
        // A rule the log gave no flow to keeps the rule-level reason: the engine could not attribute flows to it either.
        var usage = Usage.list(snapshot, traffic, traffic.logFlows > 0 ? null : problem[0], logGap, oneRule ? traffic.engineOwnRows : 0);
        out.put("objectUnknownReasons", unknownObjectReasons(usage));
        if (oneRule) { out.put("objectUsage", usage); return out; }
        // Whole-policy mode (ROU-8, L7): with a rule column every rule gets the same states one-rule mode computes. The stored aggregate keeps only counts and a capped list
        // (ROU-5). Without a rule column the result is exactly what it was before L7, so nothing of this is added.
        out.put("attributionChangedRows", traffic.changedRows);
        var reasons = new TreeMap<String, Long>(); if (traffic.reasons != null) traffic.reasons.forEach((r, n) -> { if (!policyWide.contains(r)) reasons.put(r, n); });
        out.put("unknownStats", statistics(reasons));
        long used = 0, notSeen = 0, notAuditable = 0, unknown = 0;
        for (var entry : usage) switch ((String) entry.get("state")) {
            case "USED" -> used++; case "NOT_SEEN" -> notSeen++; case "NOT_AUDITABLE" -> notAuditable++; default -> unknown++;
        }
        var states = new LinkedHashMap<String, Object>();
        states.put("used", used); states.put("notSeen", notSeen); states.put("notAuditable", notAuditable); states.put("unknown", unknown);
        out.put("objectStates", states);
        // The same counts per rule cell, so a screen can say which cell holds the objects that were never seen without the member list (counts only, ROU-5).
        var cells = new ArrayList<Map<String, Object>>();
        for (String dimension : List.of("source", "destination", "service")) {
            long cellUsed = 0, cellNotSeen = 0, cellNotAuditable = 0, cellUnknown = 0;
            for (var entry : usage) if (dimension.equals(entry.get("dimension"))) switch ((String) entry.get("state")) {
                case "USED" -> cellUsed++; case "NOT_SEEN" -> cellNotSeen++; case "NOT_AUDITABLE" -> cellNotAuditable++; default -> cellUnknown++;
            }
            var cell = new LinkedHashMap<String, Object>();
            cell.put("dimension", dimension); cell.put("used", cellUsed); cell.put("notSeen", cellNotSeen); cell.put("notAuditable", cellNotAuditable); cell.put("unknown", cellUnknown);
            cells.add(cell);
        }
        out.put("objectStatesByCell", cells);
        var kept = new ArrayList<Map<String, Object>>();
        for (String state : STATE_ORDER) for (var entry : usage) if (state.equals(entry.get("state")) && kept.size() < MEMBER_CAP && memberBudget[0] > 0) { kept.add(entry); memberBudget[0]--; }
        out.put("objectUsage", kept); out.put("objectUsageTruncated", kept.size() < usage.size());
        return out;
    }
    /** Per reason, how many objects of one rule are UNKNOWN for it: counted per object, never per flow. */
    private static List<Map<String, Object>> unknownObjectReasons(List<Map<String, Object>> usage) {
        var counts = new TreeMap<String, Long>();
        for (var entry : usage) if ("UNKNOWN".equals(entry.get("state"))) counts.merge((String) entry.get("reason"), 1L, Long::sum);
        return counts.entrySet().stream().map(e -> Map.<String, Object>of("objectReason", e.getKey(), "count", e.getValue())).toList();
    }
    private static Map<String, Object> finish(PolicySnapshot snapshot, Traffic traffic, long rows, Instant first, Instant last, String[] ruleProblem) {
        Rule rule = traffic.rule; var out = new LinkedHashMap<String, Object>();
        out.put("ruleId", rule.id()); out.put("name", rule.name()); out.put("number", rule.number()); out.put("action", rule.action());
        out.put("sectionId", traffic.section.id()); out.put("sectionName", traffic.section.name()); out.put("flowCount", traffic.flows);
        out.put("firstTime", text(traffic.first)); out.put("lastTime", text(traffic.last));
        out.put("distinctSources", traffic.source.size()); out.put("distinctDestinations", traffic.destination.size()); out.put("distinctServices", traffic.service.size());
        var top = new ArrayList<Map<String, Object>>();
        top(top, traffic.source, "observedSource", OfflineAnalysis::ip); top(top, traffic.destination, "observedDestination", OfflineAnalysis::ip);
        top(top, traffic.service, "observedService", OfflineAnalysis::service);
        top.sort(Comparator.comparingLong((Map<String, Object> e) -> (Long) e.get("count")).reversed());
        out.put("topObserved", top.stream().limit(50).toList());
        out.put("zeroTraffic", traffic.flows == 0 ? "No traffic in this sample (period " + (first == null ? "UNKNOWN" : text(first)) + "–"
            + (last == null ? "UNKNOWN" : text(last)) + ", " + rows + " rows)." : ""); out.put("severity", "LOW");
        var budget = new Budget(WORK); var resolver = new Resolver(snapshot.objects(), budget);
        var unseen = new ArrayList<Map<String, Object>>();
        out.put("unseenMembers", unseen); out.put("narrowing", Map.of());
        try {
            Match match;
            // The rule's own expansion ran out of work budget: the lookup could not evaluate it either, so no member of it may read NOT_SEEN.
            try { match = normalize(snapshot, traffic.section, rule, resolver, true); }
            catch (Unknown exhausted) { ruleProblem[0] = exhausted.getMessage(); throw exhausted; }
            ruleProblem[0] = match.problem();
            if (match.problem() != null || !snapshot.failures().isEmpty()) {
                out.put("memberStatus", "UNKNOWN"); out.put("lookupReason", match.problem() == null ? "snapshot collection incomplete" : match.problem()); return out;
            }
            List<Cell> cells = List.of(rule.source(), rule.destination(), rule.service());
            List<NavigableMap<Long, Long>> observed = List.of(traffic.source, traffic.destination, traffic.service);
            for (int i = 0; i < 3; i++) {
                String family = i == 2 ? "service" : "address";
                Set<String> ids = new LinkedHashSet<>();
                for (String id : cells.get(i).refs()) members(snapshot, id, ids, new HashSet<>(), budget);
                for (String id : ids) {
                    var selector = resolver.object(id, family, new HashSet<>());
                    if (selector.any()) continue;
                    if (!seen(selector, observed.get(i), i == 2)) unseen.add(Map.of("memberId", id, "name", snapshot.objects().get(id).name(),
                        "dimension", List.of("source", "destination", "service").get(i)));
                    if (unseen.size() > 1000) throw new Unknown("analysis budget");
                }
            }
            out.put("memberStatus", "RESOLVED");
            boolean broad = match.selectors().subList(0, 3).stream().anyMatch(s -> s.any() || s.ranges().getOrDefault("ipv4", List.of()).stream().anyMatch(r -> r.end() - r.start() >= 65535));
            if (broad && traffic.flows > 0) {
                var source = cidrs(traffic.source.navigableKeySet()); var destination = cidrs(traffic.destination.navigableKeySet()); var services = ports(traffic.service.navigableKeySet());
                if (source.size() > 50 || destination.size() > 50 || services.size() > 50)
                    out.put("narrowing", Map.of("memberStatus", "UNKNOWN", "suggestionNote", SET_LIMIT));
                else {
                    // The relations between the three values are not kept: the lists are proven to open only observed combinations
                    // when at most one of them holds more than one value (values, not CIDR or port-range entries).
                    boolean mayAllowUnobserved = observed.stream().filter(values -> values.size() > 1).count() > 1;
                    out.put("narrowing", Map.of("memberStatus", "RESOLVED", "observedSource", source, "observedDestination", destination,
                        "observedService", services, "coveragePercent", 100, "coveredFlows", traffic.flows, "caution", CAUTION,
                        "mayAllowUnobserved", mayAllowUnobserved));
                }
            }
        } catch (Unknown unknown) { unseen.clear(); out.put("memberStatus", "UNKNOWN"); out.put("lookupReason", unknown.getMessage()); }
        return out;
    }
    private static void members(PolicySnapshot snapshot, String id, Set<String> ids, Set<String> path, Budget budget) {
        budget.spend(); if (!path.add(id) || path.size() > 32) throw new Unknown("group cycle or depth limit");
        var object = snapshot.objects().get(id); if (object == null || !object.status().equals("RESOLVED")) throw new Unknown("unresolved object");
        ids.add(id); for (String child : object.members()) members(snapshot, child, ids, path, budget); path.remove(id);
    }
    private static boolean seen(Selector selector, NavigableMap<Long, Long> values, boolean service) {
        for (var family : selector.ranges().entrySet()) for (Range range : family.getValue()) {
            long offset = service && family.getKey().equals("udp") ? 65536 : 0;
            Long first = values.ceilingKey(range.start() + offset); if (first != null && first <= range.end() + offset) return true;
        }
        return false;
    }
    /** One-rule mode: per-object USED / NOT_SEEN / NOT_AUDITABLE / UNKNOWN states, tree order. */
    static final class Usage {
        static final int MAX = 2000;
        static final Set<String> GROUPS = Set.of("group", "address-group", "service-group");
        static final String INCOMPLETE = "snapshot collection incomplete";
        static final String ENGINE_OWN_PREFIX = "the log gives ", ENGINE_OWN_SUFFIX = " rows to another rule while the lookup engine decides this rule";
        static final String LOG_GAP = "the log names this rule for flows that could not be attributed (IPv6 or a protocol other than TCP or UDP)";
        // Reasons of the per-member judgement (G1271). A member is judged on its own object; what it sits in only says which reason its group carries.
        static final String NOT_IN_SNAPSHOT = "object not in snapshot", MEMBER_NOT_IN_SNAPSHOT = "member object not in snapshot";
        static final String MEMBER_UNRESOLVED = "a member is not resolved", EXCLUSION_OPERANDS = "group with exclusion operands not in snapshot";
        static final String EXCLUSION_UNRESOLVED = "exclusion operand not resolved";
        static final String FULLY_EXCLUDED = "excluded by an except operand";
        static final long IPV4_MAX = 0xFFFFFFFFL;
        /** What an enclosing group with exclusion removes from the members below it: the union of its except operands, or the reason one could not be computed. */
        record Excluded(Selector set, String problem) {}
        final PolicySnapshot snapshot; final Resolver resolver; final Budget budget = new Budget(WORK);
        final Map<String, Selector> memo = new HashMap<>();
        final List<Map<String, Object>> out = new ArrayList<>(); boolean full;
        String dimension, family, blanket, ruleProblem; boolean negated, service; Observed observed, otherObserved; long logGap, engineOwnRows; String engineOwnReason;
        Usage(PolicySnapshot snapshot) { this.snapshot = snapshot; resolver = new Resolver(snapshot.objects(), budget); }
        static List<Map<String, Object>> list(PolicySnapshot snapshot, Traffic traffic, String ruleProblem, long logGap, long engineOwnRows) {
            var usage = new Usage(snapshot); Rule rule = traffic.rule; usage.logGap = logGap; usage.engineOwnRows = engineOwnRows;
            usage.engineOwnReason = ENGINE_OWN_PREFIX + engineOwnRows + ENGINE_OWN_SUFFIX;
            List<NavigableMap<Long, Long>> other = List.of(traffic.otherSource, traffic.otherDestination, traffic.otherService);
            List<Cell> cells = List.of(rule.source(), rule.destination(), rule.service());
            List<NavigableMap<Long, Long>> values = List.of(traffic.source, traffic.destination, traffic.service);
            List<NavigableMap<Long, Instant[]>> times = List.of(traffic.sourceTimes, traffic.destinationTimes, traffic.serviceTimes);
            for (int i = 0; i < 3 && !usage.full; i++) {
                Cell cell = cells.get(i);
                usage.dimension = List.of("source", "destination", "service").get(i); usage.service = i == 2; usage.family = i == 2 ? "service" : "address";
                usage.negated = cell.negated(); usage.observed = new Observed(values.get(i), times.get(i));
                usage.otherObserved = engineOwnRows > 0 ? new Observed(other.get(i), new TreeMap<>()) : null;
                usage.blanket = !snapshot.failures().isEmpty() ? INCOMPLETE : null;
                // A rule the lookup engine cannot evaluate gets no attributed flows, so nothing in it may be called unseen.
                usage.ruleProblem = ruleProblem == null ? null : "rule cannot be evaluated: " + ruleProblem;
                for (String id : cell.refs()) usage.node(id, null, 0, new HashSet<>(), null);
            }
            return usage.out;
        }
        /** An object the snapshot does not hold: no dictionary entry, or the mapper's placeholder for a reference it could not find (type unresolved, nothing stored). */
        static boolean absent(PolicyObject o) {
            return o == null || o.status().equals("UNRESOLVED") && o.type().equals("unresolved") && o.members().isEmpty() && o.values().isEmpty();
        }
        /** Check Point group-with-exclusion as the mapper stores it: a group the lookup engine does not evaluate (UNSUPPORTED), with or without its two operand references. */
        static boolean exclusion(PolicyObject o) { return o != null && o.type().equals("group") && o.status().equals("UNSUPPORTED") && o.members().isEmpty(); }
        /** The include and except references of a group with exclusion, or null when the snapshot does not carry exactly one of each. */
        static String[] operands(PolicyObject o) {
            String include = null, except = null;
            for (String value : o.values()) {
                if (value.startsWith("include: ") && include == null) include = value.substring("include: ".length());
                else if (value.startsWith("except: ") && except == null) except = value.substring("except: ".length());
                else return null;
            }
            return include == null || except == null || include.isBlank() || except.isBlank() ? null : new String[]{include, except};
        }
        void node(String id, String parent, int depth, Set<String> path, Excluded excluded) {
            if (full) return;
            if (out.size() >= MAX) { full = true; out.add(entry(dimension, "", "", null, 0, "UNKNOWN", 0, "object limit")); return; }
            var o = snapshot.objects().get(id);
            var e = entry(dimension, id, o == null ? "" : o.name(), parent, depth, "UNKNOWN", 0, ""); int at = out.size(); out.add(e);
            boolean group = false, exclusion = false; String[] operands = null; Excluded inner = excluded;
            try {
                budget.spend();
                // A reference the snapshot does not hold is a collection gap, said as such; it is this member's reason, never its group's or its siblings'.
                if (absent(o)) throw new Unknown(parent == null ? NOT_IN_SNAPSHOT : MEMBER_NOT_IN_SNAPSHOT);
                exclusion = exclusion(o);
                if (!o.status().equals("RESOLVED") && !exclusion) throw new Unknown("unresolved object");
                if (path.contains(id) || path.size() >= 32) throw new Unknown("group cycle or depth limit");
                group = GROUPS.contains(o.type()) && !exclusion;
                if (exclusion) {
                    operands = operands(o);
                    if (operands == null) throw new Unknown(EXCLUSION_OPERANDS);
                    if (!family.equals("address")) throw new Unknown("dynamic or unsupported object type");
                    inner = combine(excluded, operands[1]);
                }
            } catch (Unknown unknown) { state(e, "UNKNOWN", 0, unknown.getMessage()); return; }
            if (group) {
                path.add(id);
                for (String child : o.members()) node(child, id, depth + 1, path, excluded);
                path.remove(id);
            } else if (exclusion) {
                // The include operand is the member below it; the except operand is applied to everything below, not listed.
                path.add(id); node(operands[0], id, depth + 1, path, inner); path.remove(id);
            }
            if (blanket != null) state(e, "UNKNOWN", 0, blanket);
            else if (negated) state(e, "NOT_AUDITABLE", 0, "negated cell");
            else classify(e, o, id, group || exclusion, excluded);
        }
        /** The members below a group with exclusion are judged outside its except operand; one that cannot be computed only blocks USED below it (a smaller set cannot gain a flow). */
        Excluded combine(Excluded outer, String exceptId) {
            String problem = outer == null ? null : outer.problem();
            Selector set = null;
            try {
                var except = select(exceptId, new HashSet<>());
                set = outer == null || outer.set() == null ? except : resolver.union(List.of(outer.set(), except));
            } catch (Unknown unknown) { if (problem == null) problem = unknown.getMessage().equals("analysis budget") ? "work budget exceeded" : EXCLUSION_UNRESOLVED; }
            return new Excluded(problem == null ? set : null, problem);
        }
        /**
         * The addresses or services one object selects, computed per object from the snapshot's own dictionary: a group is the union of its members, a group with
         * exclusion is include minus except (exact interval arithmetic), every other object is the lookup resolver's. A failure inside a group reaches its callers as
         * {@link #MEMBER_UNRESOLVED} (the failing member carries its own reason in its own entry); the group's own faults and the work budget keep their words.
         */
        Selector select(String id, Set<String> path) {
            budget.spend();
            var known = memo.get(id); if (known != null) return known;
            var o = snapshot.objects().get(id);
            if (absent(o)) throw new Unknown(MEMBER_NOT_IN_SNAPSHOT);
            boolean exclusion = exclusion(o);
            if (!exclusion && !(GROUPS.contains(o.type()) && o.status().equals("RESOLVED"))) return resolver.object(id, family, new HashSet<>());
            Selector result;
            if (exclusion) {
                String[] operands = operands(o);
                if (operands == null) throw new Unknown(EXCLUSION_OPERANDS);
                if (!family.equals("address")) throw new Unknown("dynamic or unsupported object type");
                enter(id, path);
                Selector include = member(operands[0], path), except;
                try { except = select(operands[1], path); }
                catch (Unknown unknown) { throw new Unknown(unknown.getMessage().equals("analysis budget") ? unknown.getMessage() : EXCLUSION_UNRESOLVED); }
                result = subtract(include, except);
            } else {
                if (!(family.equals("address") && Set.of("group", "address-group").contains(o.type()) || family.equals("service") && o.type().equals("service-group")))
                    throw new Unknown("dynamic or unsupported object type");
                if (o.members().isEmpty() || !o.values().isEmpty()) throw new Unknown("empty or dynamic group");
                enter(id, path);
                List<Selector> children = new ArrayList<>();
                for (String child : o.members()) children.add(member(child, path));
                result = resolver.union(children);
            }
            path.remove(id); memo.put(id, result); return result;
        }
        private static void enter(String id, Set<String> path) { if (!path.add(id) || path.size() > 32) throw new Unknown("group cycle or depth limit"); }
        private Selector member(String id, Set<String> path) {
            try { return select(id, path); }
            catch (Unknown unknown) {
                String reason = unknown.getMessage();
                if (reason.equals("analysis budget") || reason.equals("unsupported service constraint") || reason.equals("unsupported address representation")) throw unknown;
                throw new Unknown(MEMBER_UNRESOLVED);
            }
        }
        /** Include minus except over the IPv4 intervals; an include of any is the whole IPv4 space. Anything else a subtraction cannot be exact for is not computed. */
        Selector subtract(Selector include, Selector except) {
            if (except.any() || !except.tokens().isEmpty() || !include.tokens().isEmpty()) throw new Unknown(EXCLUSION_UNRESOLVED);
            if (include.any()) include = new Selector(false, Map.of("ipv4", List.of(new Range(0, IPV4_MAX))));
            include = resolver.union(List.of(include)); except = resolver.union(List.of(except));
            var result = new TreeMap<String, List<Range>>();
            for (var family : include.ranges().entrySet()) {
                var minus = except.ranges().getOrDefault(family.getKey(), List.of()); var kept = new ArrayList<Range>(); int j = 0;
                for (Range r : family.getValue()) {
                    budget.spend(); long start = r.start(); boolean covered = false;
                    while (j < minus.size() && minus.get(j).end() < start) j++;
                    for (int k = j; k < minus.size() && minus.get(k).start() <= r.end(); k++) {
                        Range x = minus.get(k);
                        if (x.start() > start) kept.add(new Range(start, x.start() - 1));
                        if (x.end() >= r.end()) { covered = true; break; }
                        start = Math.max(start, x.end() + 1);
                    }
                    if (!covered && start <= r.end()) kept.add(new Range(start, r.end()));
                }
                if (!kept.isEmpty()) result.put(family.getKey(), List.copyOf(kept));
            }
            return new Selector(false, result);
        }
        void classify(Map<String, Object> e, PolicyObject o, String id, boolean group, Excluded excluded) {
            try {
                if (o.type().equals("any") && excluded == null) { state(e, "NOT_AUDITABLE", 0, "any"); return; }
                var selector = select(id, new HashSet<>());
                String blocked = null; boolean subtracted = false;
                if (excluded != null) {
                    if (excluded.problem() != null) blocked = excluded.problem();
                    else { subtracted = !selector.any() && !selector.ranges().isEmpty(); selector = subtract(selector, excluded.set()); }
                }
                if (selector.any()) { state(e, "NOT_AUDITABLE", 0, "any"); return; }
                var intervals = new ArrayList<long[]>();
                for (var entry : selector.ranges().entrySet()) {
                    String key = entry.getKey();
                    if (!(service ? key.equals("tcp") || key.equals("udp") : key.equals("ipv4"))) continue;
                    long offset = service && key.equals("udp") ? 65536 : 0;
                    for (Range r : entry.getValue()) { budget.spend(); intervals.add(new long[]{r.start() + offset, r.end() + offset}); }
                }
                // Everything this object holds lies inside the except operand of a group above it: it matches nothing of that group.
                if (intervals.isEmpty()) { state(e, "NOT_AUDITABLE", 0, subtracted ? FULLY_EXCLUDED : "not matchable"); return; }
                intervals.sort(Comparator.comparingLong((long[] r) -> r[0]));
                long total = 0, own = 0, start = intervals.get(0)[0], end = intervals.get(0)[1];
                Instant[] seen = null;
                for (int i = 1; i < intervals.size(); i++) {
                    var r = intervals.get(i);
                    if (r[0] <= end + 1) end = Math.max(end, r[1]);
                    else { total += observed.between(start, end); if (otherObserved != null) own += otherObserved.between(start, end); seen = merge(seen, observed.times(start, end)); start = r[0]; end = r[1]; }
                }
                total += observed.between(start, end); seen = merge(seen, observed.times(start, end));
                if (otherObserved != null) own += otherObserved.between(start, end);
                if (ruleProblem != null) state(e, "UNKNOWN", 0, ruleProblem);
                else if (total == 0 && logGap > 0) state(e, "UNKNOWN", 0, LOG_GAP);
                // Rows the log gives to another rule while the engine decides this one (ROU-10): an object they could have hit is not called not seen.
                else if (total == 0 && own > 0) state(e, "UNKNOWN", 0, engineOwnReason);
                // The set below a group with an except operand that could not be computed only shrinks: no flow in the whole object is still no flow in it, but a flow may be one the group excludes.
                else if (total > 0 && blocked != null) state(e, "UNKNOWN", 0, blocked);
                else {
                    state(e, total > 0 ? "USED" : "NOT_SEEN", total, "");
                    // Contract section 5: a USED object carries first/last seen only when the export has times and an attributed flow of it carried one.
                    if (total > 0 && seen != null) { e.put("firstSeen", seen[0].toString()); e.put("lastSeen", seen[1].toString()); }
                }
            } catch (Unknown unknown) {
                String reason = unknown.getMessage();
                if (reason.equals("analysis budget")) reason = "work budget exceeded";
                else if (reason.equals("unsupported service constraint") || reason.equals("unsupported address representation")) {
                    if (!group) { state(e, "NOT_AUDITABLE", 0, "not matchable"); return; }
                    reason = "a member is not matchable";
                }
                state(e, "UNKNOWN", 0, reason);
            }
        }
        static Instant[] merge(Instant[] a, Instant[] b) {
            if (a == null) return b; if (b == null) return a;
            return new Instant[]{b[0].isBefore(a[0]) ? b[0] : a[0], b[1].isAfter(a[1]) ? b[1] : a[1]};
        }
        static void state(Map<String, Object> e, String state, long flows, String reason) { e.remove("firstSeen"); e.remove("lastSeen"); e.put("state", state); e.put("flowCount", flows); e.put("reason", reason); }
        static Map<String, Object> entry(String dimension, String id, String name, String parent, int depth, String state, long flows, String reason) {
            var e = new LinkedHashMap<String, Object>();
            e.put("dimension", dimension); e.put("objectId", id); e.put("name", name); e.put("parentId", parent); e.put("depth", depth);
            state(e, state, flows, reason); return e;
        }
    }
    /**
     * Prefix sums over the observed values of one dimension: sum of counts inside [lo, hi] in O(log n); and an iterative segment tree over the
     * values that carried a time: earliest and latest row time inside [lo, hi] in O(log n), null when no value inside carried a time.
     */
    private static final class Observed {
        final long[] keys, cum, timeKeys; final Instant[] earliest, latest; final int n;
        Observed(NavigableMap<Long, Long> values, NavigableMap<Long, Instant[]> times) {
            keys = new long[values.size()]; cum = new long[values.size() + 1]; int i = 0;
            for (var entry : values.entrySet()) { keys[i] = entry.getKey(); cum[i + 1] = cum[i] + entry.getValue(); i++; }
            n = times.size(); timeKeys = new long[n]; earliest = new Instant[2 * n]; latest = new Instant[2 * n]; i = 0;
            for (var entry : times.entrySet()) { timeKeys[i] = entry.getKey(); earliest[n + i] = entry.getValue()[0]; latest[n + i] = entry.getValue()[1]; i++; }
            for (i = n - 1; i >= 1; i--) {
                earliest[i] = earliest[2 * i].isBefore(earliest[2 * i + 1]) ? earliest[2 * i] : earliest[2 * i + 1];
                latest[i] = latest[2 * i].isAfter(latest[2 * i + 1]) ? latest[2 * i] : latest[2 * i + 1];
            }
        }
        long between(long lo, long hi) { return cum[lower(keys, hi + 1)] - cum[lower(keys, lo)]; }
        Instant[] times(long lo, long hi) {
            int l = lower(timeKeys, lo) + n, r = lower(timeKeys, hi + 1) + n; Instant min = null, max = null;
            for (; l < r; l >>= 1, r >>= 1) {
                if ((l & 1) == 1) { if (min == null || earliest[l].isBefore(min)) min = earliest[l]; if (max == null || latest[l].isAfter(max)) max = latest[l]; l++; }
                if ((r & 1) == 1) { --r; if (min == null || earliest[r].isBefore(min)) min = earliest[r]; if (max == null || latest[r].isAfter(max)) max = latest[r]; }
            }
            return min == null ? null : new Instant[]{min, max};
        }
        private static int lower(long[] keys, long x) { int a = 0, b = keys.length; while (a < b) { int m = (a + b) >>> 1; if (keys[m] < x) a = m + 1; else b = m; } return a; }
    }
    private static void top(List<Map<String, Object>> out, Map<Long, Long> values, String field, LongFunction<String> format) {
        values.entrySet().stream().sorted(Map.Entry.<Long, Long>comparingByValue().reversed()).limit(50)
            .forEach(e -> out.add(Map.of(field, format.apply(e.getKey()), "count", e.getValue())));
    }
    static List<String> cidrs(NavigableSet<Long> values) {
        var out = new ArrayList<String>(); Long start = null, end = null;
        for (long value : values) {
            if (end != null && value == end + 1) { end = value; continue; }
            if (start != null) cidrs(out, start, end);
            if (out.size() > 50) return out;
            start = value; end = value;
        }
        if (start != null) cidrs(out, start, end); return out;
    }
    private static void cidrs(List<String> out, long start, long end) {
        while (start <= end) {
            long block = start == 0 ? 1L << 32 : Long.lowestOneBit(start);
            while (block > end - start + 1) block >>= 1;
            int prefix = 32 - Long.numberOfTrailingZeros(block);
            out.add(ip(start) + "/" + prefix); start += block;
        }
    }
    static List<String> ports(NavigableSet<Long> values) {
        var out = new ArrayList<String>(); Long start = null, end = null;
        for (long value : values) {
            if (end != null && value == end + 1 && value / 65536 == end / 65536) { end = value; continue; }
            if (start != null) out.add(service(start) + (start.equals(end) ? "" : "-" + end % 65536));
            if (out.size() > 50) return out;
            start = value; end = value;
        }
        if (start != null) out.add(service(start) + (start.equals(end) ? "" : "-" + end % 65536)); return out;
    }
    private static String service(long value) { return (value >= 65536 ? "udp/" : "tcp/") + value % 65536; }
    private static String ip(long value) { return (value >>> 24) + "." + ((value >>> 16) & 255) + "." + ((value >>> 8) & 255) + "." + (value & 255); }
}
