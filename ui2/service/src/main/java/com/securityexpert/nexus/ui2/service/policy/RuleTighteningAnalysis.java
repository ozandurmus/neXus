package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Match;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Resolver;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Selector;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Unknown;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Dim;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Limits;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Proposed;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Proposes narrower rules for one broad allow rule from one uploaded traffic log and the stored policy
 * (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md). The log is read once, in memory; no row, relation or proposal is stored,
 * logged or put into an error text. Nothing contacts a device and nothing changes a policy.
 *
 * <p>A flow belongs to the rule only when the log itself names the rule (id, uuid or a name only one rule has); the lookup engine is
 * never asked to guess. Observed is not authorized: the best answer is {@link Status#PROVISIONAL_RECOMMENDATION}, for people to review.
 */
final class RuleTighteningAnalysis {
    private RuleTighteningAnalysis() {}

    enum Status {
        /** The rule cannot be narrowed safely from stored data; {@code reasons} say why. The log is not read. */
        NOT_ELIGIBLE,
        /** The log holds no usable flow of the rule. */
        NO_TRAFFIC_OBSERVED,
        /** The exact result passes a limit. It is not widened to fit. */
        MANUAL_REVIEW_REQUIRED,
        /** The validator refuted the proposal, or could not finish. The proposed rules are withheld. */
        VALIDATION_FAILED,
        /** The rules are exact for what was observed, but the evidence has a named gap. */
        INSUFFICIENT_EVIDENCE,
        /** The rules are exact for what was observed and no evidence check found a gap. Still needs people to authorize it. */
        PROVISIONAL_RECOMMENDATION
    }
    static final String CAUTION = "Observed traffic is not authorized traffic, and traffic that was not observed is not proven unnecessary."
        + " The application owner and network security decide. No changes are applied.";
    static final String SCOPE = "Only source, destination and service can be narrowed. Application, zones, users, install targets, security profiles and logging are"
        + " carried over from the original rule unchanged and stay as broad as they are. NAT, routing and the vendor's implicit rules are not evaluated.";
    static final String PLACEMENT = "Directly above the original rule, which stays enabled and logged until its remaining traffic was reviewed.";
    static final List<String> LIMITATIONS = List.of(CAUTION, SCOPE);
    /** Said for a rule whose source or destination names what it does not match. */
    static final String EXCLUSION = "The original rule excludes addresses (a NOT cell). The proposed rules name addresses directly, without NOT, and never hold an excluded"
        + " address; a NOT cell cannot stay as it is in a new rule, so only choices that narrow it are offered. The original rule also allows every IPv6 address there, as an Any cell does; this analysis reads IPv4 only and says nothing about IPv6.";
    private static final Set<String> VENDORS = Set.of("CP", "PAN"), ACCEPTED = Set.of("accept", "accepted", "allow", "allowed", "permit", "permitted");
    private static final int WORK = 250_000;
    private static final String PASS = RuleTighteningValidator.PASS;

    /** What a relation, or a proposed rule, rests on. */
    static final class Seen {
        long count; Instant first, last;
        /** The days the relation was seen on, as indexes of the run's day list; null when none. */
        BitSet days;
        void seenOn(int index) {
            if (days == null) days = new BitSet();
            days.set(index);
        }
        void add(long n, Instant time) {
            count += n;
            if (time == null) return;
            if (first == null || time.isBefore(first)) first = time;
            if (last == null || time.isAfter(last)) last = time;
        }
        void add(Seen other) {
            add(other.count, other.first);
            if (other.last != null) add(0, other.last);
            if (other.days != null) {
                if (days == null) days = new BitSet();
                days.or(other.days);
            }
        }
        boolean oneDay() { return first != null && day(first).equals(day(last)); }
    }
    private record Target(Section section, Rule rule) {}
    /** The original rule's resolved cells, or the closed reason it cannot be narrowed. */
    private record Eligible(Match match, Box box, String reason) {}

    static Map<String, Object> analyze(PolicySnapshot snapshot, InputStream input, Map<String, String> mapping, String ruleId, Limits limits) throws IOException {
        return analyze(snapshot, input, mapping, ruleId, limits, null);
    }

    /** {@code practical} is null unless the practical proposal was asked for too ({@link RuleTighteningPractical}). */
    static Map<String, Object> analyze(PolicySnapshot snapshot, InputStream input, Map<String, String> mapping, String ruleId, Limits limits,
            RuleTighteningPractical.Options practical) throws IOException {
        if (ruleId == null || ruleId.isBlank()) throw new IllegalArgumentException("RULE_REQUIRED: name the rule to analyse");
        if (!mapping.containsKey("rule")) throw new IllegalArgumentException("CSV_MAPPING: a rule identity column is required");
        var fields = new HashMap<>(mapping);
        RuleTighteningReplies replies = RuleTighteningReplies.take(fields);
        Target target = target(snapshot, ruleId); Rule rule = target.rule();
        var out = new LinkedHashMap<String, Object>();
        out.put("mode", "RULE_TIGHTENING"); out.put("policyId", snapshot.metadata().id()); out.put("collectedAt", snapshot.metadata().collectedAt());
        out.put("ruleId", rule.id()); out.put("limits", Map.of("maxFlows", limits.maxFlows(), "maxRules", limits.maxRules(), "maxEntries", limits.maxEntries(), "minDays", limits.minDays()));
        out.put("limitations", LIMITATIONS);
        Eligible eligible = eligible(snapshot, target);
        if (eligible.reason() != null) return end(out, Status.NOT_ELIGIBLE, List.of(eligible.reason()));
        boolean excluding = rule.source().negated() || rule.destination().negated();
        if (excluding) out.put("limitations", List.of(CAUTION, SCOPE, EXCLUSION));

        Map<String, Set<String>> names = names(snapshot);
        Map<Flow, Seen> flows = new HashMap<>(); Set<LocalDate> days = new HashSet<>();
        Map<LocalDate, Integer> dayIndex = new HashMap<>(); List<LocalDate> indexed = new ArrayList<>();
        Map<Flow, RuleTighteningPractical.Daily> daily = new HashMap<>();
        long rows = 0, invalid = 0, accepted = 0, otherRule = 0, unknownRule = 0, unknownInside = 0, unidentified = 0, notAccepted = 0, unrecognised = 0, unsupported = 0, outside = 0, excluded = 0, untimed = 0;
        Instant first = null, last = null;
        var csv = new OfflineCsv(input, OfflineCsv.MAX_BYTES); var headers = csv.next(); var columns = OfflineCsv.mapping(headers, fields);
        if (replies != null) replies.resolve(headers, columns);
        List<String> row;
        while ((row = csv.next()) != null) {
            if (++rows > OfflineCsv.MAX_ROWS) throw new IllegalArgumentException("CSV_ROW_LIMIT: maximum 2000000 rows");
            if (Thread.currentThread().isInterrupted()) throw new IOException("ANALYSIS_INTERRUPTED");
            if (row.size() != headers.size()) { invalid++; continue; }
            // The rule identity is read first: a row the log gives to another rule cannot weaken this rule's evidence, whatever else it holds.
            String raw = OfflineAnalysis.rawValue(row, columns, "rule"), reported = raw.trim();
            Set<String> resolved = names.getOrDefault(raw, names.getOrDefault(reported, Set.of()));
            // An identity the stored policy does not hold may still be this rule under another name, unless the flow is clearly not its own.
            if (!reported.isBlank() && resolved.isEmpty()) { unknownRule++; if (!clearlyOutside(eligible.box(), row, columns)) unknownInside++; continue; }
            if (!reported.isBlank() && !resolved.contains(rule.id())) { otherRule++; continue; }
            long count; Instant time; String source, destination, protocol; int port;
            try {
                count = OfflineAnalysis.count(OfflineAnalysis.value(row, columns, "count"), columns.containsKey("count"));
                time = OfflineAnalysis.time(OfflineAnalysis.value(row, columns, "time"), columns.containsKey("time"));
                protocol = protocol(row, columns);
                source = OfflineAnalysis.address(OfflineAnalysis.value(row, columns, "source"));
                destination = OfflineAnalysis.address(OfflineAnalysis.value(row, columns, "destination"));
                if (!matchable(protocol, source, destination)) { if (resolved.size() == 1) unsupported++; else unidentified++; continue; }
                port = port(row, columns);
                if (port < 0) { invalid++; continue; }
            } catch (OfflineAnalysis.RowProblem bad) { invalid++; continue; }
            long from = PolicyRuleQuery.interval(source)[0], to = PolicyRuleQuery.interval(destination)[0];
            boolean inside = contains(eligible.box(), protocol, from, to, port);
            // No identity, or a name several rules share: it matters only when it could have been this rule's flow.
            if (resolved.size() != 1) { if (inside) unidentified++; else otherRule++; continue; }
            if (columns.containsKey("action")) {
                String action = OfflineAnalysis.value(row, columns, "action").toLowerCase(Locale.ROOT);
                // Only a known drop word may be left out silently; any other word could be traffic that passed.
                if (!ACCEPTED.contains(action)) { if (CutoverAssessment.DROP_ACTIONS.contains(action)) notAccepted++; else unrecognised++; continue; }
            }
            // The log names this rule for a flow the stored rule cannot match: another version of the rule, or translated addresses.
            if (!inside) { outside++; if (excluding && excluded(rule, eligible.box(), from, to)) excluded++; continue; }
            accepted++;
            if (time == null) untimed++;
            else { days.add(day(time)); if (first == null || time.isBefore(first)) first = time; if (last == null || time.isAfter(last)) last = time; }
            var flow = new Flow(from, to, port + (protocol.equals("udp") ? RuleTightening.UDP_OFFSET : 0));
            Seen seen = flows.computeIfAbsent(flow, k -> new Seen());
            seen.add(count, time);
            if (time != null) {
                int index = dayIndex.computeIfAbsent(day(time), day -> { indexed.add(day); return indexed.size() - 1; });
                seen.seenOn(index);
                if (practical != null) daily.computeIfAbsent(flow, k -> new RuleTighteningPractical.Daily()).add(index, count);
            }
            if (replies != null) replies.add(row, flow, time);
            if (flows.size() > limits.maxFlows()) {
                out.put("distinctFlows", flows.size());
                return end(out, Status.MANUAL_REVIEW_REQUIRED, List.of("FLOW_LIMIT_EXCEEDED"));
            }
        }
        if (rows == 0) throw new IllegalArgumentException("CSV_EMPTY: at least one data row is required");
        Map<String, Object> answers = null; long leftOut = 0;
        if (replies != null && !flows.isEmpty()) {
            answers = replies.describe(flows);
            if (replies.leaveOut()) {
                var removed = replies.remove(flows);
                // Everything from here on rests on the rows that remain, the observed days and the period included.
                if (removed.rows() > 0) {
                    leftOut = removed.rows(); accepted -= removed.rows(); untimed -= removed.untimed(); days = removed.days();
                    first = null; last = null;
                    for (Seen seen : flows.values()) {
                        if (seen.first != null && (first == null || seen.first.isBefore(first))) first = seen.first;
                        if (seen.last != null && (last == null || seen.last.isAfter(last))) last = seen.last;
                    }
                }
            }
        }
        var evidence = new LinkedHashMap<String, Object>();
        evidence.put("rowCount", rows); evidence.put("ruleRows", accepted); evidence.put("otherRuleRows", otherRule); evidence.put("unknownRuleRows", unknownRule);
        evidence.put("unknownRuleRowsInside", unknownInside); evidence.put("unrecognisedActionRows", unrecognised);
        evidence.put("unidentifiedRows", unidentified); evidence.put("notAcceptedRows", notAccepted); evidence.put("unsupportedRows", unsupported);
        evidence.put("outsideRuleRows", outside); evidence.put("invalidRows", invalid); evidence.put("observedDays", days.size());
        evidence.put("periodStart", first == null ? "" : first.toString()); evidence.put("periodEnd", last == null ? "" : last.toString());
        // Part of outsideRuleRows: the ones whose source or destination is an address the rule excludes.
        if (excluding) evidence.put("excludedAddressRows", excluded);
        if (replies != null) evidence.put("leftOutRows", leftOut);
        out.put("evidence", evidence); out.put("distinctFlows", flows.size());
        if (answers != null) out.put("replies", answers);
        List<String> gaps = new ArrayList<>();
        if (invalid > 0) gaps.add("INVALID_ROWS");
        if (unidentified > 0) gaps.add("ROWS_WITHOUT_RULE_IDENTITY");
        if (unknownInside > 0) gaps.add("ROWS_WITH_UNKNOWN_RULE");
        if (unrecognised > 0) gaps.add("ACTION_VALUES_NOT_RECOGNISED");
        if (unsupported > 0) gaps.add("FLOWS_NOT_IPV4_TCP_UDP");
        if (outside > 0) gaps.add("FLOWS_OUTSIDE_STORED_RULE");
        if (untimed > 0 || days.size() < limits.minDays()) gaps.add("OBSERVATION_TOO_SHORT");
        gaps.addAll(versionGaps(snapshot, rule, first, last));
        if (leftOut > 0) gaps.add(RuleTighteningReplies.GAP);
        out.put("evidenceGaps", gaps);
        if (flows.isEmpty()) return end(out, Status.NO_TRAFFIC_OBSERVED, List.of(leftOut > 0 ? RuleTighteningReplies.NOTHING_LEFT : "NO_FLOW_OF_THIS_RULE"));

        out.put("combinationsBefore", combinations(eligible.match()).toString());
        var synthesis = RuleTightening.synthesize(flows.keySet(), limits);
        out.put("rulesNeeded", synthesis.rulesNeeded());
        // Also when the three cells together end without a proposal: narrowing only some of them may still be possible.
        out.put("narrowing", RuleTighteningCells.evaluate(flows, days, untimed > 0, eligible.match(), eligible.box(), synthesis, limits));
        // Also past the rule limit of the exact result: the practical one may fit.
        if (practical != null) out.put("practical", RuleTighteningPractical.evaluate(practical, flows, daily, indexed, untimed == 0,
            eligible.box(), cellSize(eligible.match(), 2), limits, synthesis.rulesNeeded()));
        if (!synthesis.withinLimits()) return end(out, Status.MANUAL_REVIEW_REQUIRED, List.of("RULE_EXPANSION_LIMIT_EXCEEDED"));
        var checks = RuleTighteningValidator.validate(synthesis.rules(), flows.keySet(), eligible.box());
        out.put("checks", checks.stream().map(RuleTighteningAnalysis::view).toList());
        if (checks.stream().anyMatch(c -> !c.result().equals(PASS)))
            return end(out, Status.VALIDATION_FAILED, checks.stream().filter(c -> !c.result().equals(PASS)).map(RuleTighteningValidator.Check::name).toList());
        out.put("proposedRules", view(synthesis.rules(), flows)); out.put("placement", PLACEMENT);
        out.put("combinationsAfter", RuleTighteningValidator.size(synthesis.rules()).toString());
        out.put("singleRule", singleRule(flows.keySet(), limits));
        // How many relations rest on a single day: each may be a one-time access or a rare but needed one.
        out.put("flowsSeenOnOneDay", flows.values().stream().filter(Seen::oneDay).count());
        var later = RuleTighteningDownstream.evaluate(snapshot, rule, eligible.match());
        var removal = new LinkedHashMap<String, Object>();
        removal.put("outcome", later.outcome().name()); removal.put("laterAllowRules", later.allowRules()); removal.put("laterAllowRuleIds", later.allowRuleIds());
        removal.put("undecidedRules", later.undecidedRules()); removal.put("coveredByLaterAllow", later.coveredByLaterAllow());
        out.put("afterRemoval", removal);
        return end(out, gaps.isEmpty() ? Status.PROVISIONAL_RECOMMENDATION : Status.INSUFFICIENT_EVIDENCE, gaps);
    }

    private static String protocol(List<String> row, Map<String, Integer> columns) {
        String value = OfflineAnalysis.value(row, columns, "protocol").toLowerCase(Locale.ROOT);
        return value.equals("6") ? "tcp" : value.equals("17") ? "udp" : value;
    }
    private static boolean matchable(String protocol, String source, String destination) {
        return (protocol.equals("tcp") || protocol.equals("udp")) && !source.contains(":") && !destination.contains(":");
    }
    /** The destination port, or -1 when the cell is not a port number. */
    private static int port(List<String> row, Map<String, Integer> columns) {
        String text = OfflineAnalysis.value(row, columns, "port");
        return text.matches("[0-9]{1,5}") && Integer.parseInt(text) <= 65535 ? Integer.parseInt(text) : -1;
    }
    private static boolean contains(Box box, String protocol, long source, long destination, int port) {
        return box.contains(List.of("ipv4", "ipv4", protocol, "any"), new long[]{source, destination, port, 0});
    }
    /** The address lies in a negated cell's list: it is not in the complement the box holds. */
    private static boolean excluded(Rule rule, Box box, long source, long destination) {
        return rule.source().negated() && !box.dims().get(0).contains("ipv4", source)
            || rule.destination().negated() && !box.dims().get(1).contains("ipv4", destination);
    }
    /** True only for a readable IPv4 tcp or udp flow that the stored rule does not match. */
    private static boolean clearlyOutside(Box box, List<String> row, Map<String, Integer> columns) {
        try {
            String protocol = protocol(row, columns);
            String source = OfflineAnalysis.address(OfflineAnalysis.value(row, columns, "source"));
            String destination = OfflineAnalysis.address(OfflineAnalysis.value(row, columns, "destination"));
            int port = port(row, columns);
            return matchable(protocol, source, destination) && port >= 0
                && !contains(box, protocol, PolicyRuleQuery.interval(source)[0], PolicyRuleQuery.interval(destination)[0], port);
        } catch (OfflineAnalysis.RowProblem unreadable) { return false; }
    }

    private static Map<String, Object> end(Map<String, Object> out, Status status, List<String> reasons) {
        out.put("status", status.name()); out.put("reasons", reasons); return out;
    }

    private static Target target(PolicySnapshot snapshot, String ruleId) {
        Target found = null;
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) if (ruleId.equals(rule.id()) || ruleId.equals(rule.uuid())) {
                if (found != null) throw new IllegalArgumentException("RULE_AMBIGUOUS: more than one rule of the snapshot has this identifier");
                found = new Target(section, rule);
            }
        }
        if (found == null) throw new IllegalArgumentException("RULE_NOT_FOUND: no rule of the snapshot has this identifier");
        return found;
    }

    /** Every identity the log may use for a rule. A value two rules share names neither. */
    private static Map<String, Set<String>> names(PolicySnapshot snapshot) {
        Map<String, Set<String>> names = new HashMap<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) for (String name : new String[]{rule.id(), rule.uuid(), rule.name()})
                if (name != null && !name.isBlank()) names.computeIfAbsent(name, k -> new HashSet<>(2)).add(rule.id());
        }
        return names;
    }

    private static Eligible eligible(PolicySnapshot snapshot, Target target) {
        Rule rule = target.rule();
        if (!VENDORS.contains(snapshot.metadata().vendor())) return refuse("UNSUPPORTED_VENDOR");
        if (!snapshot.ruleComplete()) return refuse("SNAPSHOT_INCOMPLETE");
        if (!Boolean.TRUE.equals(rule.enabled())) return refuse("RULE_NOT_ENABLED");
        if (!PolicyNormalization.ALLOWING_ACTIONS.contains(rule.action())) return refuse("NOT_AN_ALLOW_RULE");
        try {
            Match match = PolicyNormalization.normalize(snapshot, target.section(), rule, Resolver.narrowing(snapshot.objects(), new Budget(WORK)));
            if (match.problem() != null) return refuse("RULE_NOT_RESOLVED: " + match.problem());
            List<Dim> cells = new ArrayList<>();
            for (Selector selector : match.selectors().subList(0, 3)) {
                Dim dim = Dim.of(selector);
                if (dim == null || dim.ranges().keySet().stream().anyMatch(family -> family.contains("|s="))) return refuse("SERVICE_DEPENDS_ON_APPLICATION_OR_SOURCE_PORT");
                cells.add(dim);
            }
            // The application is carried over unchanged, so it is the same on both sides of every comparison.
            cells.add(Dim.ANY);
            return new Eligible(match, new Box(cells), null);
        } catch (Unknown exhausted) { return refuse("RULE_NOT_RESOLVED: " + exhausted.getMessage()); }
    }
    private static Eligible refuse(String reason) { return new Eligible(null, null, reason); }

    /** The stored rule is one collection's version; the log spans a period. Only a stored date can show that both speak of the same rule. */
    private static List<String> versionGaps(PolicySnapshot snapshot, Rule rule, Instant first, Instant last) {
        var gaps = new ArrayList<String>();
        if (first == null) return gaps;
        Instant collected = instant(snapshot.metadata().collectedAt());
        if (collected == null || collected.isBefore(last)) gaps.add("POLICY_OLDER_THAN_LOG");
        var modified = rule.extras().getOrDefault("last-modified", List.of());
        Instant changed = modified.size() == 1 ? instant(modified.get(0)) : null;
        if (changed == null) gaps.add("RULE_CHANGE_DATE_UNKNOWN");
        else if (!changed.isBefore(first)) gaps.add("RULE_CHANGED_DURING_PERIOD");
        return gaps;
    }
    private static Instant instant(String value) {
        try { return value == null ? null : Instant.parse(value); } catch (java.time.format.DateTimeParseException unreadable) { return null; }
    }
    static LocalDate day(Instant time) { return time.atZone(ZoneOffset.UTC).toLocalDate(); }

    /** Combinations of IPv4 source x IPv4 destination x tcp or udp port the original rule allows; other protocols of an any service are not counted. */
    private static BigInteger combinations(Match match) {
        BigInteger total = BigInteger.ONE;
        for (int i = 0; i < 3; i++) total = total.multiply(cellSize(match, i));
        return total;
    }
    /** How many values one cell of the original rule allows, as {@link #combinations} counts them: a negated cell's IPv6 is not counted, like Any's. */
    static BigInteger cellSize(Match match, int cell) {
        Selector selector = match.selectors().get(cell);
        if (selector.any()) return BigInteger.valueOf(cell == 2 ? 2 * RuleTightening.UDP_OFFSET : 1L << 32);
        BigInteger size = BigInteger.ZERO;
        for (var family : selector.ranges().entrySet()) if (cell < 2 ? family.getKey().equals("ipv4") : Set.of("tcp", "udp").contains(family.getKey()))
            for (var range : family.getValue()) size = size.add(BigInteger.valueOf(range.end()).subtract(BigInteger.valueOf(range.start())).add(BigInteger.ONE));
        return size;
    }

    /**
     * The same relations in one rule, for comparison. It may be chosen only when it opens nothing that was not observed (minimum
     * privilege); otherwise it is shown with the number of combinations it would open. Entry lists beyond the limit are left out.
     */
    private static Map<String, Object> singleRule(Set<Flow> flows, Limits limits) {
        var single = RuleTightening.single(flows); var out = new LinkedHashMap<String, Object>();
        BigInteger all = RuleTighteningValidator.size(List.of(single)), extra = all.subtract(BigInteger.valueOf(flows.size()));
        out.put("selectable", extra.signum() == 0); out.put("combinations", all.toString()); out.put("unobservedCombinations", extra.toString());
        if (Math.max(single.source().size(), Math.max(single.destination().size(), single.service().size())) <= limits.maxEntries()) {
            out.put("source", single.source()); out.put("destination", single.destination()); out.put("service", single.service());
        }
        return out;
    }

    private static Map<String, Object> view(RuleTighteningValidator.Check check) {
        var out = new LinkedHashMap<String, Object>();
        out.put("check", check.name()); out.put("result", check.result());
        if (check.rule() > 0) out.put("proposedRule", check.rule());
        if (check.counterexample() != null) out.put("counterexample", Map.of("source", RouObservedValueSets.dotted(check.counterexample().source()),
            "destination", RouObservedValueSets.dotted(check.counterexample().destination()), "service", service(check.counterexample().service())));
        return out;
    }
    private static String service(long key) { return key >= RuleTightening.UDP_OFFSET ? "udp/" + (key - RuleTightening.UDP_OFFSET) : "tcp/" + key; }

    /**
     * The proposed rules with what each one rests on. The rules partition the relations, so a relation counts in exactly one rule.
     * Call only with validated rules: every combination of a rule was observed, so walking them ends after at most one per relation,
     * and no relation has to be looked up in every rule.
     */
    private static List<Map<String, Object>> view(List<Proposed> rules, Map<Flow, Seen> flows) {
        var kinds = PolicyInsightsObservedNarrower.Dimension.values();
        var owner = new HashMap<Flow, Integer>(); var totals = new ArrayList<Seen>(rules.size()); long[] relations = new long[rules.size()];
        for (int r = 0; r < rules.size(); r++) {
            Proposed rule = rules.get(r);
            var cells = new ArrayList<List<PolicyInsightsObservedNarrower.Range>>(3);
            for (int i = 0; i < 3; i++) {
                var kind = kinds[i];
                cells.add((i == 0 ? rule.source() : i == 1 ? rule.destination() : rule.service()).stream().map(e -> PolicyInsightsObservedNarrowerFacts.parse(kind, e)).toList());
            }
            for (var s : cells.get(0)) for (long source = s.start(); source <= s.end(); source++)
                for (var d : cells.get(1)) for (long destination = d.start(); destination <= d.end(); destination++)
                    for (var v : cells.get(2)) for (long service = v.start(); service <= v.end(); service++)
                        owner.putIfAbsent(new Flow(source, destination, service), r);
            totals.add(new Seen());
        }
        flows.forEach((flow, seen) -> {
            int r = owner.get(flow);
            relations[r]++; totals.get(r).add(seen);
        });
        var out = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < rules.size(); i++) {
            var view = new LinkedHashMap<String, Object>();
            view.put("position", i + 1); view.put("source", rules.get(i).source()); view.put("destination", rules.get(i).destination()); view.put("service", rules.get(i).service());
            basis(view, relations[i], totals.get(i));
            view.put("daysSeen", totals.get(i).days == null ? 0 : totals.get(i).days.cardinality());
            out.add(view);
        }
        return out;
    }
    static void basis(Map<String, Object> view, long relations, Seen total) {
        view.put("distinctFlows", relations); view.put("flowCount", total.count);
        view.put("firstSeen", total.first == null ? "" : total.first.toString()); view.put("lastSeen", total.last == null ? "" : total.last.toString());
    }
}
