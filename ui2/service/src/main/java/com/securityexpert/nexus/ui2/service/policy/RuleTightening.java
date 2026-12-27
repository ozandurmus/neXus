package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Relation-preserving rule synthesis (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md). Input: the distinct observed
 * (source, destination, service) relations of one broad rule. Output: rules whose combined match is exactly that relation set.
 *
 * <p>Unlike the per-cell evidence of {@link PolicyInsightsObservedNarrower}, a relation is never taken apart: two rules are joined
 * only when they are equal in two of the three cells, so the joined product is the exact union of the two and no combination that was
 * not observed can appear. The six orders in which the three cells can be joined are all tried and the smallest result wins, with a
 * fixed tie-break, so equal input gives equal output. The result is the smallest of these six, not a proven global minimum.
 *
 * <p>Pure: no store, no clock, no device. {@link RuleTighteningValidator} checks every result without using this class's logic.
 */
final class RuleTightening {
    private RuleTightening() {}

    /** One observed relation. Addresses are unsigned 32-bit IPv4 keys; a udp service is the port plus {@link #UDP_OFFSET}. */
    record Flow(long source, long destination, long service) implements Comparable<Flow> {
        private static final Comparator<Flow> ORDER = Comparator.comparingLong(Flow::source).thenComparingLong(Flow::destination).thenComparingLong(Flow::service);
        @Override public int compareTo(Flow other) { return ORDER.compare(this, other); }
        private long cell(int index) { return index == 0 ? source : index == 1 ? destination : service; }
    }
    static final long UDP_OFFSET = PolicyInsightsObservedNarrower.UDP_OFFSET;

    /**
     * What one run may use and propose. Passing a limit never widens a proposal: the run then proposes nothing.
     *
     * @param maxFlows distinct relations held in memory
     * @param maxRules rules one broad rule may be replaced by
     * @param maxEntries address ranges or port ranges in one cell of one proposed rule
     * @param minDays distinct days with traffic below which the evidence is called insufficient
     */
    record Limits(int maxFlows, int maxRules, int maxEntries, int minDays) {
        static final int MOST_RULES = 500;
        /** The longest list in one cell a person may ask for; longer lists are hard to review and to install. */
        static final int MOST_ENTRIES = 1000;
        /** The default rule limit is the most a result holds: a large exact result is proposed, not refused (2026-12-26). */
        static final Limits DEFAULT = new Limits(200_000, MOST_RULES, 200, LedgerEvidenceThresholds.DEFAULT_MIN_VALUE_SET_DAYS);
        Limits {
            if (maxFlows < 1 || maxRules < 1 || maxRules > MOST_RULES || maxEntries < 1 || maxEntries > MOST_ENTRIES || minDays < 1) throw new IllegalArgumentException("invalid limits");
        }
        Limits withMaxRules(int rules) { return new Limits(maxFlows, rules, maxEntries, minDays); }
        Limits withMaxEntries(int entries) { return new Limits(maxFlows, maxRules, entries, minDays); }
    }

    /**
     * One proposed rule. An address entry is one run of consecutive addresses, {@code 192.0.2.10-192.0.2.20}, or a single address
     * without a suffix; a service entry is {@code tcp/80-90} or {@code udp/53}.
     */
    record Proposed(List<String> source, List<String> destination, List<String> service) {
        Proposed { source = List.copyOf(source); destination = List.copyOf(destination); service = List.copyOf(service); }
        int entries() { return source.size() + destination.size() + service.size(); }
    }

    /** {@code rulesNeeded} and {@code entriesNeeded} say what the exact result takes; {@code rules} is empty when that passes a limit. */
    record Synthesis(boolean withinLimits, int rulesNeeded, int entriesNeeded, List<Proposed> rules) {}

    private record Block(List<List<Long>> cells) {}
    private record Pair(List<Long> first, List<Long> second) {}
    private static final int[][] ORDERS = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};

    static Synthesis synthesize(Collection<Flow> observed, Limits limits) {
        if (observed.isEmpty()) throw new IllegalArgumentException("no observed relation");
        if (observed.size() > limits.maxFlows()) throw new IllegalArgumentException("too many relations");
        List<Block> start = new ArrayList<>(observed.size());
        for (Flow f : new TreeSet<>(observed)) start.add(new Block(List.of(List.of(f.cell(0)), List.of(f.cell(1)), List.of(f.cell(2)))));
        List<Proposed> best = null; int bestEntries = 0;
        for (int[] order : ORDERS) {
            List<Block> blocks = start;
            for (int before = -1; before != blocks.size(); ) {
                before = blocks.size();
                for (int cell : order) blocks = join(blocks, cell);
            }
            if (best != null && blocks.size() > best.size()) continue;
            List<Proposed> rules = new ArrayList<>(blocks.size()); int entries = 0;
            for (Block block : blocks) {
                var rule = new Proposed(entries(block, 0), entries(block, 1), entries(block, 2));
                rules.add(rule); entries += rule.entries();
            }
            if (best == null || rules.size() < best.size() || entries < bestEntries) { best = rules; bestEntries = entries; }
        }
        int widest = 0;
        for (Proposed rule : best) widest = Math.max(widest, Math.max(rule.source().size(), Math.max(rule.destination().size(), rule.service().size())));
        boolean within = best.size() <= limits.maxRules() && widest <= limits.maxEntries();
        return new Synthesis(within, best.size(), widest, within ? List.copyOf(best) : List.of());
    }

    /**
     * The same synthesis as values: per rule the source, destination and service values, without limits. For the practical proposal,
     * whose destinations may stand for a written network and so have no address text.
     */
    static List<List<List<Long>>> blocks(Collection<Flow> observed) {
        List<Block> start = new ArrayList<>(observed.size());
        for (Flow f : new TreeSet<>(observed)) start.add(new Block(List.of(List.of(f.cell(0)), List.of(f.cell(1)), List.of(f.cell(2)))));
        List<Block> best = null; long bestRuns = 0;
        for (int[] order : ORDERS) {
            if (Thread.currentThread().isInterrupted()) throw new java.util.concurrent.CancellationException("ANALYSIS_INTERRUPTED");
            List<Block> blocks = start;
            for (int before = -1; before != blocks.size(); ) {
                before = blocks.size();
                for (int cell : order) blocks = join(blocks, cell);
            }
            long runs = 0;
            for (Block block : blocks) for (List<Long> cell : block.cells()) {
                long previous = -2;
                for (long value : cell) { if (value != previous + 1) runs++; previous = value; }
            }
            if (best == null || blocks.size() < best.size() || blocks.size() == best.size() && runs < bestRuns) { best = blocks; bestRuns = runs; }
        }
        return best.stream().map(Block::cells).toList();
    }

    /** All relations in one rule: the three lists of observed values. It allows every combination of them, observed or not. */
    static Proposed single(Collection<Flow> observed) {
        List<List<Long>> cells = new ArrayList<>();
        for (int cell = 0; cell < 3; cell++) {
            var values = new TreeSet<Long>();
            for (Flow f : observed) values.add(f.cell(cell));
            cells.add(List.copyOf(values));
        }
        var block = new Block(cells);
        return new Proposed(entries(block, 0), entries(block, 1), entries(block, 2));
    }

    /**
     * Joins the blocks that are equal in both other cells. The blocks always partition the relation set, so blocks equal in two cells
     * are disjoint in the third and their union is one product. First-seen order is kept.
     */
    private static List<Block> join(List<Block> blocks, int cell) {
        int one = cell == 0 ? 1 : 0, two = cell == 2 ? 1 : 2;
        Map<Pair, List<Block>> groups = new LinkedHashMap<>();
        for (Block b : blocks) groups.computeIfAbsent(new Pair(b.cells().get(one), b.cells().get(two)), k -> new ArrayList<>(1)).add(b);
        if (groups.size() == blocks.size()) return blocks;
        List<Block> out = new ArrayList<>(groups.size());
        for (List<Block> group : groups.values()) {
            if (group.size() == 1) { out.add(group.get(0)); continue; }
            List<Long> values = new ArrayList<>();
            for (Block b : group) values.addAll(b.cells().get(cell));
            values.sort(null);
            List<List<Long>> cells = new ArrayList<>(group.get(0).cells());
            cells.set(cell, List.copyOf(values));
            out.add(new Block(List.copyOf(cells)));
        }
        return out;
    }

    private static List<String> entries(Block block, int cell) {
        List<PolicyInsightsObservedNarrower.Range> ranges = new ArrayList<>();
        for (long value : block.cells().get(cell)) ranges.add(new PolicyInsightsObservedNarrower.Range(value, value));
        var dimension = PolicyInsightsObservedNarrower.Dimension.values()[cell];
        var merged = PolicyInsightsObservedNarrower.merge(ranges);
        return dimension == PolicyInsightsObservedNarrower.Dimension.SERVICE
            ? PolicyInsightsObservedNarrower.entries(dimension, merged) : addressRanges(merged);
    }

    /** Merged runs as they are written: no gap is bridged, and a run that happens to be a whole subnet is a range too. */
    private static List<String> addressRanges(List<PolicyInsightsObservedNarrower.Range> merged) {
        return merged.stream().map(r -> r.start() == r.end() ? RouObservedValueSets.dotted(r.start())
            : RouObservedValueSets.dotted(r.start()) + "-" + RouObservedValueSets.dotted(r.end())).toList();
    }
}
