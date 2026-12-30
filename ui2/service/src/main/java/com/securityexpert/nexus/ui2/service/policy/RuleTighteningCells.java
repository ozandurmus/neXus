package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Match;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Selector;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Limits;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Proposed;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Synthesis;
import com.securityexpert.nexus.ui2.service.policy.RuleTighteningAnalysis.Seen;
import java.io.IOException;
import java.math.BigInteger;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * What narrowing only some cells of the broad rule gives (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md, "Narrowing
 * only some cells"). For each combination of cells the observed relations are projected on those cells and synthesized by
 * {@link RuleTightening}, so the relation between the narrowed cells is kept; a cell that is not narrowed stays exactly as in the
 * rule today and is written as null. Such a rule allows combinations that were never seen in the kept cells. The operator decides.
 * A negated cell is always narrowed: kept, it would make the new rule a negated one, and proposed rules name addresses directly.
 */
final class RuleTighteningCells {
    private RuleTighteningCells() {}

    /** Fewer observed days than this say nothing about growth. */
    private static final int GROWTH_MIN_DAYS = 8;
    /** The late part is the last of this many parts of the observed days, rounded up. */
    private static final int GROWTH_LATE_PART = 4;
    /** A cell is growing with at least this many late values that are also more than one in {@link #GROWTH_LATE_SHARE}. */
    private static final int GROWTH_MIN_LATE_VALUES = 3, GROWTH_LATE_SHARE = 10;

    /** A usual start of RTP media port ranges, and the start of the IANA dynamic range. */
    private static final int DYNAMIC_UDP_FROM = 16_384, DYNAMIC_TCP_FROM = 49_152;
    /** From this many separate runs of such ports, single ports are a doubtful rule; a fully observed range is one run. */
    private static final int DYNAMIC_MIN_RUNS = 3;

    private static final String[] CELLS = {"SOURCE", "DESTINATION", "SERVICE"};
    /** Cell sets as bits (1 source, 2 destination, 4 service), fewer cells first; the order of the options. */
    private static final int[] OPTIONS = {1, 2, 4, 3, 5, 6, 7};

    private record Option(Map<String, Object> view, String id, int cells, boolean available, int rules, BigInteger combinations) {}

    /**
     * @param days the distinct UTC days of the accepted rows
     * @param untimed whether an accepted row had no time
     * @param full the synthesis of all three cells, already computed by the caller
     */
    static Map<String, Object> evaluate(Map<Flow, Seen> flows, Set<LocalDate> days, boolean untimed, Match match, Box box, Synthesis full, Limits limits)
            throws IOException {
        interrupted();
        boolean known = !untimed && days.size() >= GROWTH_MIN_DAYS;
        LocalDate lateStart = null;
        if (known) {
            var ordered = new ArrayList<>(new TreeSet<>(days));
            lateStart = ordered.get(ordered.size() - (ordered.size() + GROWTH_LATE_PART - 1) / GROWTH_LATE_PART);
        }
        var single = RuleTightening.single(flows.keySet());
        var cells = new ArrayList<Map<String, Object>>(3);
        boolean[] narrow = new boolean[3];
        int free = 0;
        for (int i = 0; i < 3; i++) {
            var values = new HashSet<Long>(); var firstDays = new HashMap<Long, LocalDate>();
            for (var flow : flows.entrySet()) {
                long value = value(flow.getKey(), i);
                values.add(value);
                if (known && flow.getValue().first != null)
                    firstDays.merge(value, RuleTighteningAnalysis.day(flow.getValue().first), (a, b) -> a.isBefore(b) ? a : b);
            }
            long late = 0;
            if (known) for (LocalDate first : firstDays.values()) if (!first.isBefore(lateStart)) late++;
            boolean growing = late >= GROWTH_MIN_LATE_VALUES && late * GROWTH_LATE_SHARE > values.size();
            int entries = (i == 0 ? single.source() : i == 1 ? single.destination() : single.service()).size();
            int dynamic = i == 2 ? dynamicPorts(values) : 0;
            String reason = alreadyNarrow(match, i, values.size()) ? "ALREADY_NARROW"
                : entries > limits.maxEntries() ? "TOO_MANY_VALUES"
                : dynamic > 0 ? "DYNAMIC_PORTS" : growing ? "STILL_GROWING" : "";
            if (!reason.equals("ALREADY_NARROW")) free |= 1 << i;
            narrow[i] = reason.isEmpty();
            var view = new LinkedHashMap<String, Object>();
            view.put("cell", CELLS[i]); view.put("verdict", narrow[i] ? "NARROW" : "KEEP"); view.put("reason", reason);
            view.put("observedValues", values.size()); view.put("entries", entries);
            view.put("growth", !known ? "UNKNOWN" : growing ? "GROWING" : "STABLE"); view.put("lateValues", late);
            if (i == 2) view.put("dynamicPorts", dynamic);
            cells.add(view);
        }

        var options = new ArrayList<Option>();
        // Its complement holds every IPv6 address too, so a negated cell is never "already narrow" and stays in free.
        int negated = (match.rule().source().negated() ? 1 : 0) | (match.rule().destination().negated() ? 2 : 0);
        for (int set : OPTIONS) if ((set & ~free) == 0 && (set & negated) == negated) options.add(option(set, set == free, flows, match, box, full, limits));
        Option best = null;
        for (Option option : options) {
            boolean advised = option.available();
            for (int i = 0; i < 3; i++) if ((option.cells() & 1 << i) != 0) advised &= narrow[i];
            if (advised && (best == null || better(option, best))) best = option;
        }
        var out = new LinkedHashMap<String, Object>();
        out.put("cells", cells); out.put("options", options.stream().map(Option::view).toList()); out.put("recommended", best == null ? "" : best.id());
        return out;
    }

    /**
     * The observed ports that may be chosen anew for every connection, or 0 while they form too few runs of consecutive numbers.
     * The keys are those of {@link Flow#service()}: a udp key is the port plus {@link RuleTightening#UDP_OFFSET}, so the highest
     * tcp port and the lowest dynamic udp port are far apart and a run never holds both protocols.
     */
    private static int dynamicPorts(Set<Long> services) {
        var dynamic = new TreeSet<Long>();
        for (long key : services)
            if (key >= RuleTightening.UDP_OFFSET ? key - RuleTightening.UDP_OFFSET >= DYNAMIC_UDP_FROM : key >= DYNAMIC_TCP_FROM) dynamic.add(key);
        int runs = 0;
        long previous = -2;
        for (long key : dynamic) {
            if (key != previous + 1) runs++;
            previous = key;
        }
        return runs >= DYNAMIC_MIN_RUNS ? dynamic.size() : 0;
    }

    /** Fewer combinations, then fewer rules, then fewer cells; otherwise the earlier option stays. */
    private static boolean better(Option option, Option best) {
        int order = option.combinations().compareTo(best.combinations());
        if (order == 0) order = Integer.compare(option.rules(), best.rules());
        if (order == 0) order = Integer.compare(Integer.bitCount(option.cells()), Integer.bitCount(best.cells()));
        return order < 0;
    }

    private static Option option(int set, boolean exact, Map<Flow, Seen> flows, Match match, Box box, Synthesis full, Limits limits) throws IOException {
        interrupted();
        boolean[] narrowed = {(set & 1) != 0, (set & 2) != 0, (set & 4) != 0};
        var names = new ArrayList<String>(3);
        for (int i = 0; i < 3; i++) if (narrowed[i]) names.add(CELLS[i]);
        String id = String.join("+", names);
        Synthesis synthesis = full;
        if (set != 7) {
            var projected = new HashSet<Flow>();
            for (Flow flow : flows.keySet()) projected.add(project(flow, narrowed));
            synthesis = RuleTightening.synthesize(projected, limits);
        }
        String reason = "";
        if (!synthesis.withinLimits()) reason = "RULE_EXPANSION_LIMIT_EXCEEDED";
        else {
            interrupted();
            var checks = RuleTighteningValidator.validateCells(synthesis.rules(), narrowed, flows.keySet(), box);
            if (checks.stream().anyMatch(c -> !c.result().equals(RuleTighteningValidator.PASS))) reason = "VALIDATION_FAILED";
        }
        boolean available = reason.isEmpty();
        var out = new LinkedHashMap<String, Object>();
        out.put("id", id); out.put("cells", names); out.put("exact", exact); out.put("available", available); out.put("reason", reason);
        out.put("rulesNeeded", synthesis.rulesNeeded());
        BigInteger combinations = null;
        if (available) {
            combinations = BigInteger.ZERO;
            var kinds = PolicyInsightsObservedNarrower.Dimension.values();
            // Validated: every combination of the narrowed cells was observed, so walking them ends after at most one per relation.
            Map<Flow, Integer> owner = new HashMap<>();
            for (int r = 0; r < synthesis.rules().size(); r++) {
                Proposed rule = synthesis.rules().get(r);
                var ranges = new ArrayList<List<PolicyInsightsObservedNarrower.Range>>(3);
                BigInteger product = BigInteger.ONE;
                for (int i = 0; i < 3; i++) {
                    if (!narrowed[i]) {
                        ranges.add(List.of(new PolicyInsightsObservedNarrower.Range(0, 0)));
                        product = product.multiply(RuleTighteningAnalysis.cellSize(match, i));
                        continue;
                    }
                    var kind = kinds[i];
                    var parsed = entries(rule, i).stream().map(e -> PolicyInsightsObservedNarrowerFacts.parse(kind, e)).toList();
                    ranges.add(parsed);
                    BigInteger size = BigInteger.ZERO;
                    for (var range : parsed) size = size.add(BigInteger.valueOf(range.size()));
                    product = product.multiply(size);
                }
                combinations = combinations.add(product);
                for (var s : ranges.get(0)) for (long source = s.start(); source <= s.end(); source++)
                    for (var d : ranges.get(1)) for (long destination = d.start(); destination <= d.end(); destination++)
                        for (var v : ranges.get(2)) for (long service = v.start(); service <= v.end(); service++)
                            owner.put(new Flow(source, destination, service), r);
            }
            long[] relations = new long[synthesis.rules().size()];
            var totals = new ArrayList<Seen>(relations.length);
            for (int r = 0; r < relations.length; r++) totals.add(new Seen());
            flows.forEach((flow, seen) -> {
                int r = owner.get(project(flow, narrowed));
                relations[r]++; totals.get(r).add(seen);
            });
            var rules = new ArrayList<Map<String, Object>>(relations.length);
            for (int r = 0; r < relations.length; r++) {
                var view = new LinkedHashMap<String, Object>();
                view.put("position", r + 1);
                // Null is part of the answer: the cell stays exactly as in the rule today.
                for (int i = 0; i < 3; i++) view.put(i == 0 ? "source" : i == 1 ? "destination" : "service", narrowed[i] ? entries(synthesis.rules().get(r), i) : null);
                RuleTighteningAnalysis.basis(view, relations[r], totals.get(r));
                rules.add(view);
            }
            out.put("combinationsAfter", combinations.toString()); out.put("rules", rules);
        }
        return new Option(out, id, set, available, synthesis.rulesNeeded(), combinations);
    }

    /** The observed values of the cell are all the original cell allows: there is nothing to narrow. */
    private static boolean alreadyNarrow(Match match, int cell, int observed) {
        Selector selector = match.selectors().get(cell);
        if (selector.any()) return false;
        Set<String> readable = cell == 2 ? Set.of("tcp", "udp") : Set.of("ipv4");
        // Another family (IPv6, another protocol) is allowed by the rule too, though no flow of it is counted.
        if (selector.ranges().entrySet().stream().anyMatch(family -> !family.getValue().isEmpty() && !readable.contains(family.getKey()))) return false;
        return BigInteger.valueOf(observed).equals(RuleTighteningAnalysis.cellSize(match, cell));
    }

    private static long value(Flow flow, int cell) { return cell == 0 ? flow.source() : cell == 1 ? flow.destination() : flow.service(); }
    private static List<String> entries(Proposed rule, int cell) { return cell == 0 ? rule.source() : cell == 1 ? rule.destination() : rule.service(); }
    /** A kept cell holds one constant, so only the narrowed cells tell relations apart. */
    private static Flow project(Flow flow, boolean[] narrowed) {
        return new Flow(narrowed[0] ? flow.source() : 0, narrowed[1] ? flow.destination() : 0, narrowed[2] ? flow.service() : 0);
    }
    private static void interrupted() throws IOException {
        if (Thread.currentThread().isInterrupted()) throw new IOException("ANALYSIS_INTERRUPTED");
    }
}
