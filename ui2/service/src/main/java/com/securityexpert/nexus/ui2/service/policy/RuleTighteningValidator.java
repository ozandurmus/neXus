package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Box;
import com.securityexpert.nexus.ui2.service.policy.PolicyRegion.Dim;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Flow;
import com.securityexpert.nexus.ui2.service.policy.RuleTightening.Proposed;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Tries to refute a proposal of {@link RuleTightening}. It reads only the proposal's written entries (the text a person would copy to
 * a rule), the observed relations and the original rule's resolved cells; it shares no grouping or aggregation code with the
 * synthesis and parses the entries itself, so a fault there cannot hide here.
 *
 * <ul>
 * <li>{@link #INSIDE_ORIGINAL}: every proposed rule lies inside the original rule (interval-box arithmetic, {@link PolicyRegion}).</li>
 * <li>{@link #NO_NEW_COMBINATION}: every combination a proposed rule allows was observed. The combinations of a rule are walked until
 * the first one that was not observed, so a wrong rule of any size ends after at most one step more than there are relations.</li>
 * <li>{@link #OBSERVED_KEPT}: every observed relation is allowed by some proposed rule.</li>
 * </ul>
 * A failed check carries a counterexample. An entry that cannot be read, or an exhausted budget, is INDETERMINATE, never PASS.
 */
final class RuleTighteningValidator {
    private RuleTighteningValidator() {}
    static final String PASS = "PASS", FAIL = "FAIL", INDETERMINATE = "INDETERMINATE";
    static final String INSIDE_ORIGINAL = "INSIDE_ORIGINAL_RULE", NO_NEW_COMBINATION = "NO_UNOBSERVED_COMBINATION", OBSERVED_KEPT = "OBSERVED_TRAFFIC_KEPT";
    /** The work one proposed rule may take to be shown inside the original rule. */
    private static final int WORK = 5_000_000;

    /** {@code counterexample} is null unless the result is FAIL (and always from {@link #validateCells}); {@code rule} is the 1-based proposed rule, 0 when none applies. */
    record Check(String name, String result, int rule, Flow counterexample) {}

    static List<Check> validate(List<Proposed> rules, Set<Flow> observed, Box original) {
        List<List<List<Range>>> parsed = new ArrayList<>();
        try {
            if (rules.isEmpty()) throw new IllegalArgumentException("no rule");
            for (Proposed rule : rules) {
                List<List<Range>> cells = new ArrayList<>(3);
                for (int cell = 0; cell < 3; cell++) cells.add(cell == 2 ? services(rule.service()) : addresses(cell == 0 ? rule.source() : rule.destination()));
                parsed.add(cells);
            }
        } catch (RuntimeException unreadable) {
            return List.of(new Check(INSIDE_ORIGINAL, INDETERMINATE, 0, null), new Check(NO_NEW_COMBINATION, INDETERMINATE, 0, null), new Check(OBSERVED_KEPT, INDETERMINATE, 0, null));
        }
        Set<Flow> allowed = new HashSet<>();
        Check combinations = combinations(parsed, observed, allowed);
        return List.of(inside(parsed, original), combinations, kept(parsed, observed, allowed, combinations));
    }

    /**
     * For a proposal that may open combinations nobody was seen using: every rule lies inside the original rule and every observed
     * relation is allowed by one. Read from the written entries, as {@link #validate} does.
     */
    static List<Check> validateOpening(List<Proposed> rules, Set<Flow> observed, Box original) {
        List<List<List<Range>>> parsed = new ArrayList<>();
        try {
            if (rules.isEmpty()) throw new IllegalArgumentException("no rule");
            for (Proposed rule : rules) parsed.add(List.of(addresses(rule.source()), addresses(rule.destination()), services(rule.service())));
        } catch (RuntimeException unreadable) {
            return List.of(new Check(INSIDE_ORIGINAL, INDETERMINATE, 0, null), new Check(OBSERVED_KEPT, INDETERMINATE, 0, null));
        }
        // No walk of the combinations, so each relation is looked up in the rules.
        return List.of(inside(parsed, original), kept(parsed, observed, Set.of(), new Check(NO_NEW_COMBINATION, INDETERMINATE, 0, null)));
    }

    /**
     * The same three checks for a proposal that narrows only the cells marked in {@code narrowed} (source, destination, service); the
     * entries of the other cells are not read, as those cells stay as in the original rule. The observed relations are projected here,
     * not taken from the synthesis: each kept cell becomes one constant, so a kept cell is never enumerated and the walk stays bounded
     * by the number of relations. No counterexample is given, because a kept cell has no value to show.
     */
    static List<Check> validateCells(List<Proposed> rules, boolean[] narrowed, Set<Flow> observed, Box original) {
        List<List<List<Range>>> parsed = new ArrayList<>();
        try {
            if (rules.isEmpty()) throw new IllegalArgumentException("no rule");
            for (Proposed rule : rules) {
                List<List<Range>> cells = new ArrayList<>(3);
                for (int cell = 0; cell < 3; cell++) cells.add(!narrowed[cell] ? List.of(new Range(0, 0))
                    : cell == 2 ? services(rule.service()) : addresses(cell == 0 ? rule.source() : rule.destination()));
                parsed.add(cells);
            }
        } catch (RuntimeException unreadable) {
            return List.of(new Check(INSIDE_ORIGINAL, INDETERMINATE, 0, null), new Check(NO_NEW_COMBINATION, INDETERMINATE, 0, null), new Check(OBSERVED_KEPT, INDETERMINATE, 0, null));
        }
        Set<Flow> projected = new HashSet<>();
        for (Flow flow : observed) projected.add(new Flow(narrowed[0] ? flow.source() : 0, narrowed[1] ? flow.destination() : 0, narrowed[2] ? flow.service() : 0));
        Set<Flow> allowed = new HashSet<>();
        Check walked = combinations(parsed, projected, allowed), held = kept(parsed, projected, allowed, walked);
        return List.of(insideCells(parsed, narrowed, original), new Check(walked.name(), walked.result(), walked.rule(), null),
            new Check(held.name(), held.result(), held.rule(), null));
    }

    private static Check insideCells(List<List<List<Range>>> rules, boolean[] narrowed, Box original) {
        for (int i = 0; i < rules.size(); i++) {
            var budget = new Budget(WORK);
            var cells = rules.get(i);
            List<Dim> dims = new ArrayList<>(original.dims());
            for (int cell = 0; cell < 3; cell++)
                if (narrowed[cell]) dims.set(cell, new Dim(false, cell == 2 ? families(cells.get(cell)) : Map.of("ipv4", cells.get(cell))));
            var outside = PolicyRegion.residual(new Box(dims), List.of(original), budget);
            if (outside.status() != PolicyRegion.Status.PROVEN) return new Check(INSIDE_ORIGINAL, INDETERMINATE, i + 1, null);
            if (!outside.covered()) return new Check(INSIDE_ORIGINAL, FAIL, i + 1, null);
        }
        return new Check(INSIDE_ORIGINAL, PASS, 0, null);
    }

    /** The number of source x destination x service combinations the proposed rules allow, counted per rule. */
    static BigInteger size(List<Proposed> rules) {
        BigInteger total = BigInteger.ZERO;
        for (Proposed rule : rules) total = total.add(values(addresses(rule.source())).multiply(values(addresses(rule.destination()))).multiply(values(services(rule.service()))));
        return total;
    }
    private static BigInteger values(List<Range> ranges) {
        BigInteger total = BigInteger.ZERO;
        for (Range r : ranges) total = total.add(BigInteger.valueOf(r.end() - r.start() + 1));
        return total;
    }

    private static Check inside(List<List<List<Range>>> rules, Box original) {
        for (int i = 0; i < rules.size(); i++) {
            var budget = new Budget(WORK);
            var cells = rules.get(i);
            var box = new Box(List.of(new Dim(false, Map.of("ipv4", cells.get(0))), new Dim(false, Map.of("ipv4", cells.get(1))),
                new Dim(false, families(cells.get(2))), original.dims().get(3)));
            var outside = PolicyRegion.residual(box, List.of(original), budget);
            if (outside.status() != PolicyRegion.Status.PROVEN) return new Check(INSIDE_ORIGINAL, INDETERMINATE, i + 1, null);
            if (!outside.covered()) return new Check(INSIDE_ORIGINAL, FAIL, i + 1, first(outside.boxes().get(0)));
        }
        return new Check(INSIDE_ORIGINAL, PASS, 0, null);
    }

    private static Check combinations(List<List<List<Range>>> rules, Set<Flow> observed, Set<Flow> allowed) {
        for (int i = 0; i < rules.size(); i++) {
            var cells = rules.get(i);
            for (Range s : cells.get(0)) for (long source = s.start(); source <= s.end(); source++)
                for (Range d : cells.get(1)) for (long destination = d.start(); destination <= d.end(); destination++)
                    for (Range v : cells.get(2)) for (long service = v.start(); service <= v.end(); service++) {
                        var flow = new Flow(source, destination, service);
                        if (!observed.contains(flow)) return new Check(NO_NEW_COMBINATION, FAIL, i + 1, flow);
                        allowed.add(flow);
                    }
        }
        return new Check(NO_NEW_COMBINATION, PASS, 0, null);
    }

    private static Check kept(List<List<List<Range>>> rules, Set<Flow> observed, Set<Flow> allowed, Check combinations) {
        // After a full walk the allowed set is complete; otherwise each relation is looked up in the rules.
        boolean complete = combinations.result().equals(PASS);
        Flow missing = null;
        for (Flow flow : observed) {
            boolean held = complete ? allowed.contains(flow) : rules.stream().anyMatch(c -> in(c.get(0), flow.source()) && in(c.get(1), flow.destination()) && in(c.get(2), flow.service()));
            if (!held && (missing == null || flow.compareTo(missing) < 0)) missing = flow;
        }
        return new Check(OBSERVED_KEPT, missing == null ? PASS : FAIL, 0, missing);
    }

    private static boolean in(List<Range> ranges, long value) {
        for (Range r : ranges) if (value >= r.start() && value <= r.end()) return true;
        return false;
    }

    private static Flow first(Box box) {
        var service = box.dims().get(2).ranges().entrySet().iterator().next();
        return new Flow(box.dims().get(0).ranges().get("ipv4").get(0).start(), box.dims().get(1).ranges().get("ipv4").get(0).start(),
            service.getValue().get(0).start() + (service.getKey().startsWith("udp") ? RuleTightening.UDP_OFFSET : 0));
    }

    private static Map<String, List<Range>> families(List<Range> services) {
        Map<String, List<Range>> out = new TreeMap<>();
        for (Range r : services) {
            boolean udp = r.start() >= RuleTightening.UDP_OFFSET;
            long offset = udp ? RuleTightening.UDP_OFFSET : 0;
            out.computeIfAbsent(udp ? "udp" : "tcp", k -> new ArrayList<>()).add(new Range(r.start() - offset, r.end() - offset));
        }
        return out;
    }

    private static List<Range> addresses(List<String> entries) {
        List<Range> out = new ArrayList<>();
        for (String entry : entries) {
            int slash = entry.indexOf('/');
            if (slash < 0) {
                int dash = entry.indexOf('-');
                long first = address(dash < 0 ? entry : entry.substring(0, dash)), last = dash < 0 ? first : address(entry.substring(dash + 1));
                if (last < first) throw new IllegalArgumentException("address entry");
                out.add(new Range(first, last));
                continue;
            }
            long prefix = number(entry.substring(slash + 1), 32), address = address(entry.substring(0, slash));
            long last = address + (1L << (32 - prefix)) - 1;
            if ((address & (last - address)) != 0) throw new IllegalArgumentException("address entry");
            out.add(new Range(address, last));
        }
        return sorted(out);
    }

    private static long address(String text) {
        String[] octets = text.split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException("address entry");
        long address = 0;
        for (String octet : octets) address = address * 256 + number(octet, 255);
        return address;
    }

    private static List<Range> services(List<String> entries) {
        List<Range> out = new ArrayList<>();
        for (String entry : entries) {
            boolean udp = entry.startsWith("udp/");
            if (!udp && !entry.startsWith("tcp/")) throw new IllegalArgumentException("service entry");
            String ports = entry.substring(4); int dash = ports.indexOf('-');
            long from = number(dash < 0 ? ports : ports.substring(0, dash), 65535), to = dash < 0 ? from : number(ports.substring(dash + 1), 65535);
            if (to < from) throw new IllegalArgumentException("service entry");
            long offset = udp ? RuleTightening.UDP_OFFSET : 0;
            out.add(new Range(from + offset, to + offset));
        }
        return sorted(out);
    }

    /** Ascending; an empty cell or two entries that overlap are refused, so no combination is counted twice within a rule. */
    private static List<Range> sorted(List<Range> ranges) {
        if (ranges.isEmpty()) throw new IllegalArgumentException("empty cell");
        ranges.sort(java.util.Comparator.comparingLong(Range::start));
        for (int i = 1; i < ranges.size(); i++) if (ranges.get(i).start() <= ranges.get(i - 1).end()) throw new IllegalArgumentException("overlapping entries");
        return ranges;
    }

    private static long number(String text, long max) {
        if (!text.matches("[0-9]{1,5}") || Long.parseLong(text) > max) throw new IllegalArgumentException("entry");
        return Long.parseLong(text);
    }
}
