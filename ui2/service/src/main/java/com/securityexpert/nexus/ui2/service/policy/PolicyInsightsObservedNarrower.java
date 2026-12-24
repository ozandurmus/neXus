package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Policy Insight I14 "Observed narrower" (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md, FROZEN, section 12 I14
 * row, sections 3 and 10; rules ROU-L9, ROU-L11; docs/design/POLICY_INSIGHTS_DESIGN_2026_11_24.md section 6.2 steps 2-5). A pure
 * evaluator: it reads the facts the caller already holds (the rule's permissiveness and ledger state, per cell the observed ranges
 * the ledger kept, the cell's current content and the existing objects that could be reused) and decides whether the rule yields
 * an I14 finding. It opens no store, reads no clock, contacts no device and writes nothing.
 *
 * <p>A rule is a candidate only when its permissiveness verdict is High (I6, PO 2026-10-20) and its ledger state is {@link
 * LedgerState#LOGGED}: {@code UNKNOWN}, {@code NOT_AUDITABLE}, {@code NOT_LOGGED}, {@code LOG_UNKNOWN} and {@code ASA} never
 * produce I14 (ROU-L9). Per cell (source, destination, service): fewer than the minimum days (default {@link #MIN_VALUE_SET_DAYS}, an operator setting) of observed values is
 * "under observation", never an insight; any set that was too diverse to keep inside the window makes the cell "too diverse"
 * (UNKNOWN, no proposal); otherwise the proposal is the existing objects that cover the observed values (design 6.2 step 2, greedy,
 * only objects inside the cell and strictly narrower than it), then the smallest prefixes or port ranges for what no object
 * covers (step 3). The proposal never contains an address or port outside the cell's own current content, and at most
 * {@link #MAX_REPLACEMENT_RULES} entries (step 5); above that the cell is "too diverse to replace".
 *
 * <p>The ledger keeps the observed values of each cell apart, so one rule written from the three proposals may allow combinations of
 * source, destination and service that were never seen. The finding is still given, and {@link Finding#mayAllowUnobserved} with
 * {@link #COMBINATIONS_WARNING} says so unless {@link #onlyObservedCombinations} proves otherwise
 * (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md section 6).
 *
 * <p>The finding is graded {@link #GRADE} (SUPPORTED, never PROVEN) and carries the contract wording {@link #EVIDENCE} and the
 * window sentence {@link #windowSentence}. The observed ranges are plain values: they exist only in this call and in the finding's
 * proposal entries, and a masked role never receives them (see {@link PolicyPrivacy}).
 */
final class PolicyInsightsObservedNarrower {
    private PolicyInsightsObservedNarrower() {}

    static final String TYPE = "I14", GRADE = "SUPPORTED";
    /**
     * Distinct days of observed values a cell needs before a proposal is offered: the default of the operator setting
     * {@code min_value_set_days} ({@link LedgerEvidenceThresholds}, ROU-L9); the evaluation takes the stored value as a parameter.
     */
    static final int MIN_VALUE_SET_DAYS = LedgerEvidenceThresholds.DEFAULT_MIN_VALUE_SET_DAYS;
    /** The window of the observed value sets in days (D15). */
    static final int WINDOW_DAYS = com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.VALUE_SET_RETENTION_DAYS;
    /** Design 6.2 step 5: a cell is replaced by at most this many entries (the default of the per-proposal setting). */
    static final int MAX_REPLACEMENT_RULES = 10;
    /** The contract wording of every I13 and I14 (amendment section 12). */
    static final String EVIDENCE = PolicyInsightsUnusedMember.EVIDENCE;
    /** The proposal of every I14; the entries themselves are the finding's cell results. */
    static final String PROPOSAL = "narrow the cell to the listed existing objects and the smallest prefixes or port ranges that cover the observed values";

    /** The window sentence of one finding, for example "Observed on 41 days of the last 90." */
    static String windowSentence(int days) { return "Observed on " + days + " days of the last " + WINDOW_DAYS + "."; }
    /** True for exactly the sentence {@link #windowSentence} writes (the masked projection lets only this shape pass). */
    static boolean isWindowSentence(String text) { return text.matches("Observed on [0-9]{1,3} days of the last " + WINDOW_DAYS + "\\."); }

    /** Why a package says "not evaluated" for some rules (closed texts; the package's counts say how many rules). */
    static final String UNDER_OBSERVATION_REASON = "These High-permissiveness rules have fewer days of observed values in the usage ledger"
        + " than the minimum set for observed-narrower; observed-narrower is not evaluated yet (under observation).";
    static final String TOO_DIVERSE_REASON = "The observed values of these rules were too diverse to keep, or included flows the ledger cannot match,"
        + " on some day of the window; no narrowing is proposed.";
    static final String TOO_DIVERSE_TO_REPLACE_REASON = "The observed values of these rules need more than " + MAX_REPLACEMENT_RULES
        + " replacement entries in a cell; too diverse to replace.";
    static final String CELL_NOT_RESOLVED_REASON = "A cell of these rules cannot be resolved to addresses or ports from the stored snapshot; observed-narrower is not evaluated.";
    /** The warning of a finding whose one rule is not proven to allow only observed combinations. */
    static final String COMBINATIONS_WARNING = "Warning: this one rule may also allow combinations of source, destination and service that were"
        + " never seen in the logs. The ledger does not keep which of them were used together.";
    static final String LEDGER_UNREADABLE = "The usage ledger could not be read; observed-narrower is not evaluated.";
    static final String VALUE_SET_UNREADABLE = "A stored observed value set could not be opened; observed-narrower is not evaluated for these rules.";
    static final String RULE_KEY_MISSING = "A usage ledger rule key cannot be built for these rules from the stored snapshot; observed-narrower is not evaluated for them.";
    /** Every evidence string of an I14 package; PolicyPrivacy passes these unchanged. */
    static final Set<String> TEXTS = Set.of(PROPOSAL, UNDER_OBSERVATION_REASON, TOO_DIVERSE_REASON, TOO_DIVERSE_TO_REPLACE_REASON,
        CELL_NOT_RESOLVED_REASON, LEDGER_UNREADABLE, VALUE_SET_UNREADABLE, RULE_KEY_MISSING, COMBINATIONS_WARNING);

    /** The ledger state of the rule's logging, as I13 judges it (ROU-L5, ROU-L9); only {@code LOGGED} can give an I14. */
    enum LedgerState { LOGGED, UNKNOWN, NOT_AUDITABLE, NOT_LOGGED, LOG_UNKNOWN, ASA }

    /** The three cells that carry an observed value set (the application column is not mapped yet). */
    enum Dimension { SOURCE, DESTINATION, SERVICE }

    /** What a cell comes to. {@code NARROWABLE} is the only state that carries a proposal. */
    enum CellState { NARROWABLE, NOT_BROADER, UNDER_OBSERVATION, TOO_DIVERSE, TOO_DIVERSE_TO_REPLACE, CELL_NOT_RESOLVED }

    /** What a rule comes to: {@code FINDING}, one of the closed reasons (counted by the package), or {@code NONE}. */
    enum Kind { FINDING, UNDER_OBSERVATION, TOO_DIVERSE, TOO_DIVERSE_TO_REPLACE, CELL_NOT_RESOLVED, NONE }

    /**
     * An inclusive range of one key space: IPv4 addresses as unsigned 32-bit numbers, or services as the port (tcp) and the port plus
     * {@link #UDP_OFFSET} (udp), the key space of the observed value sets.
     */
    record Range(long start, long end) {
        Range {
            if (start < 0 || end < start) throw new IllegalArgumentException("invalid range");
        }
        long size() { return end - start + 1; }
    }
    /** A udp service key is the port plus this offset. */
    static final long UDP_OFFSET = 65536L;
    static final long ADDRESS_MAX = 0xFFFFFFFFL, SERVICE_MAX = 2 * UDP_OFFSET - 1;

    /** An existing object (or group) of the snapshot, expanded to its ranges, that the proposal may reuse. */
    record Candidate(String objectId, List<Range> ranges) {
        Candidate { Objects.requireNonNull(objectId, "objectId"); ranges = merge(ranges); }
    }

    /**
     * One cell of one rule.
     *
     * @param dimension the cell
     * @param cellResolved false when the stored cell cannot be expanded (a dynamic object, a negated cell, a budget)
     * @param any true when the cell is {@code any} (its content is the whole key space)
     * @param content the cell's current content in ranges (ignored when {@code any})
     * @param currentEntries how many references the cell holds (for the reader)
     * @param observed the union of the observed ranges of the window's value sets that could be kept
     * @param observedDays distinct covered days with a stored value set for this cell (a too diverse set counts: it is a day observed)
     * @param tooDiverse true when any set of the window was too diverse to keep or could not hold every flow
     * @param candidates the existing objects that may be reused
     */
    record CellFacts(Dimension dimension, boolean cellResolved, boolean any, List<Range> content, int currentEntries, List<Range> observed,
            int observedDays, boolean tooDiverse, List<Candidate> candidates) {
        CellFacts {
            Objects.requireNonNull(dimension, "dimension");
            content = merge(content); observed = merge(observed); candidates = List.copyOf(candidates);
            if (observedDays < 0 || currentEntries < 0) throw new IllegalArgumentException("counts must not be negative");
        }
    }

    /** The facts of one rule. {@code permissiveness} is the stored verdict word ({@code High} is the only one that qualifies). */
    record RuleFacts(String ruleKey, String permissiveness, LedgerState state, List<CellFacts> cells) {
        RuleFacts {
            Objects.requireNonNull(ruleKey, "ruleKey"); Objects.requireNonNull(state, "state"); cells = List.copyOf(cells);
        }
    }

    /**
     * One cell's answer. {@code objectIds} and {@code entries} are the proposal (empty unless {@code NARROWABLE}); the counts are always
     * numbers: {@code observedEntries} the ranges the observed values come to inside the cell, {@code narrowToEntries} the proposal's
     * entries ({@code objectIds.size() + entries.size()}).
     */
    record CellResult(Dimension dimension, CellState state, int observedDays, int currentEntries, int observedEntries, int narrowToEntries,
            List<String> objectIds, List<String> entries) {}

    /** One I14 finding: the rule's window and the result of each of its cells. */
    record Finding(String type, String grade, String ruleKey, int observedDays, int windowDays, List<CellResult> cells, String evidence,
            String window, String proposal, boolean mayAllowUnobserved) {}

    /** The answer for one rule: a finding, or the closed reason there is none. */
    record Result(Kind kind, Finding finding) {
        static final Result NONE = new Result(Kind.NONE, null);
    }

    static Result evaluate(RuleFacts rule) {
        return evaluate(rule, MIN_VALUE_SET_DAYS);
    }

    /** {@link #evaluate(RuleFacts)} with the minimum days of the operator setting. */
    static Result evaluate(RuleFacts rule, int minValueSetDays) {
        if (rule == null) throw new IllegalArgumentException("rule is required");
        if (!"High".equals(rule.permissiveness()) || rule.state() != LedgerState.LOGGED) return Result.NONE;
        List<CellResult> cells = new ArrayList<>();
        for (CellFacts cell : rule.cells()) cells.add(evaluate(cell, minValueSetDays));
        List<CellResult> narrowable = cells.stream().filter(c -> c.state() == CellState.NARROWABLE).toList();
        if (!narrowable.isEmpty()) {
            int days = narrowable.stream().mapToInt(CellResult::observedDays).min().orElse(0);
            return new Result(Kind.FINDING, new Finding(TYPE, GRADE, rule.ruleKey(), days, WINDOW_DAYS, List.copyOf(cells), EVIDENCE, windowSentence(days), PROPOSAL,
                !onlyObservedCombinations(rule.cells(), cells)));
        }
        // No cell gives a proposal: the most informative closed reason of the cells (never silent when a cell is unknown).
        for (CellState reason : List.of(CellState.UNDER_OBSERVATION, CellState.TOO_DIVERSE, CellState.TOO_DIVERSE_TO_REPLACE, CellState.CELL_NOT_RESOLVED)) {
            if (cells.stream().anyMatch(c -> c.state() == reason)) return new Result(Kind.valueOf(reason.name()), null);
        }
        return Result.NONE;
    }

    /**
     * True only when one rule of the proposed and unchanged cells is proven to hold nothing but observed combinations: all three cells
     * are decided, at most one was observed with more than one value (counted before the cut to the cell's content: a flow outside it
     * may be the only one a value was seen in), and no reused object or unchanged cell holds a value that was not observed.
     */
    private static boolean onlyObservedCombinations(List<CellFacts> facts, List<CellResult> results) {
        if (facts.stream().map(CellFacts::dimension).distinct().count() != Dimension.values().length) return false;
        if (facts.stream().filter(c -> size(c.observed()) > 1).count() > 1) return false;
        for (int i = 0; i < facts.size(); i++) {
            CellFacts cell = facts.get(i);
            CellResult result = results.get(i);
            if (result.state() == CellState.NARROWABLE) {
                // The listed entries are observed values by construction; a reused object may hold more.
                for (Candidate c : cell.candidates()) {
                    if (result.objectIds().contains(c.objectId()) && !subset(c.ranges(), cell.observed())) return false;
                }
            } else if (result.state() != CellState.NOT_BROADER || !subset(universe(cell), cell.observed())) {
                return false;
            }
        }
        return true;
    }

    /** What the cell allows today. */
    private static List<Range> universe(CellFacts cell) {
        return cell.any() ? List.of(new Range(0, cell.dimension() == Dimension.SERVICE ? SERVICE_MAX : ADDRESS_MAX)) : cell.content();
    }

    private static CellResult evaluate(CellFacts cell, int minValueSetDays) {
        if (!cell.cellResolved()) return result(cell, CellState.CELL_NOT_RESOLVED, 0);
        if (cell.observedDays() < minValueSetDays) return result(cell, CellState.UNDER_OBSERVATION, 0);
        if (cell.tooDiverse()) return result(cell, CellState.TOO_DIVERSE, 0);
        List<Range> universe = universe(cell);
        // Never wider than the cell: what was observed outside the cell's current content is dropped (an older, wider cell).
        List<Range> observed = intersect(cell.observed(), universe);
        if (observed.isEmpty()) return result(cell, CellState.UNDER_OBSERVATION, 0);
        int observedEntries = entries(cell.dimension(), observed).size();
        if (size(observed) == size(universe)) return result(cell, CellState.NOT_BROADER, observedEntries);
        // Design 6.2 step 2: reuse existing objects first (inside the cell, narrower than it), the one covering the most observed values first.
        List<Candidate> usable = new ArrayList<>();
        for (Candidate c : cell.candidates()) {
            if (c.ranges().isEmpty() || size(c.ranges()) >= size(universe) || !subset(c.ranges(), universe)) continue;
            if (size(intersect(c.ranges(), observed)) > 0) usable.add(c);
        }
        List<String> objectIds = new ArrayList<>();
        List<Range> uncovered = observed, reused = new ArrayList<>();
        while (!uncovered.isEmpty()) {
            Candidate best = null; long bestCovered = 0;
            for (Candidate c : usable) {
                long covered = size(intersect(c.ranges(), uncovered));
                if (covered == 0) continue;
                if (best == null || covered > bestCovered || covered == bestCovered && betterTie(c, best)) { best = c; bestCovered = covered; }
            }
            if (best == null) break;
            objectIds.add(best.objectId());
            reused.addAll(best.ranges());
            uncovered = subtract(uncovered, best.ranges());
            usable.remove(best);
        }
        // Step 3: the smallest prefixes or port ranges for what no object covers. Always inside the cell: they are observed values of it.
        List<String> entries = entries(cell.dimension(), uncovered);
        int proposed = objectIds.size() + entries.size();
        if (proposed > MAX_REPLACEMENT_RULES) return result(cell, CellState.TOO_DIVERSE_TO_REPLACE, observedEntries);
        // A proposal that still covers the whole cell narrows nothing.
        if (size(union(reused, uncovered)) >= size(universe)) return result(cell, CellState.NOT_BROADER, observedEntries);
        return new CellResult(cell.dimension(), CellState.NARROWABLE, cell.observedDays(), cell.currentEntries(), observedEntries, proposed,
            List.copyOf(objectIds), List.copyOf(entries));
    }

    private static CellResult result(CellFacts cell, CellState state, int observedEntries) {
        return new CellResult(cell.dimension(), state, cell.observedDays(), cell.currentEntries(), observedEntries, 0, List.of(), List.of());
    }

    /** The smaller object wins a tie of covered size, then the lower object id (deterministic; the id is compared exactly, never normalised). */
    private static boolean betterTie(Candidate a, Candidate b) {
        return Comparator.comparingLong((Candidate c) -> size(c.ranges())).thenComparing(Candidate::objectId).compare(a, b) < 0;
    }

    // ---- range arithmetic (sorted, merged, inclusive; a range never overlaps or touches the next)

    static List<Range> merge(List<Range> ranges) {
        List<Range> sorted = new ArrayList<>(ranges);
        sorted.sort(Comparator.comparingLong(Range::start).thenComparingLong(Range::end));
        List<Range> out = new ArrayList<>();
        for (Range r : sorted) {
            if (!out.isEmpty() && r.start() <= out.get(out.size() - 1).end() + 1) {
                Range last = out.remove(out.size() - 1);
                out.add(new Range(last.start(), Math.max(last.end(), r.end())));
            } else out.add(r);
        }
        return List.copyOf(out);
    }

    static long size(List<Range> merged) {
        long total = 0;
        for (Range r : merged) total += r.size();
        return total;
    }

    static List<Range> intersect(List<Range> a, List<Range> b) {
        List<Range> out = new ArrayList<>();
        int i = 0, j = 0;
        while (i < a.size() && j < b.size()) {
            long start = Math.max(a.get(i).start(), b.get(j).start()), end = Math.min(a.get(i).end(), b.get(j).end());
            if (start <= end) out.add(new Range(start, end));
            if (a.get(i).end() < b.get(j).end()) i++; else j++;
        }
        return merge(out);
    }

    static List<Range> subtract(List<Range> a, List<Range> b) {
        List<Range> out = new ArrayList<>();
        for (Range r : a) {
            long from = r.start();
            for (Range cut : b) {
                if (cut.end() < from) continue;
                if (cut.start() > r.end()) break;
                if (cut.start() > from) out.add(new Range(from, cut.start() - 1));
                from = Math.max(from, cut.end() + 1);
                if (from > r.end()) break;
            }
            if (from <= r.end()) out.add(new Range(from, r.end()));
        }
        return merge(out);
    }

    static List<Range> union(List<Range> a, List<Range> b) {
        List<Range> all = new ArrayList<>(a);
        all.addAll(b);
        return merge(all);
    }

    /** True when every range of {@code inner} lies inside {@code outer}. */
    static boolean subset(List<Range> inner, List<Range> outer) {
        return subtract(inner, outer).isEmpty();
    }

    /** The smallest entries that write the ranges exactly: CIDR blocks for addresses, {@code tcp/80-90} and {@code udp/53} for services. */
    static List<String> entries(Dimension dimension, List<Range> merged) {
        List<String> out = new ArrayList<>();
        for (Range r : merged) {
            if (dimension == Dimension.SERVICE) {
                if (r.start() < UDP_OFFSET) out.add(port("tcp", r.start(), Math.min(r.end(), UDP_OFFSET - 1)));
                if (r.end() >= UDP_OFFSET) out.add(port("udp", Math.max(r.start(), UDP_OFFSET) - UDP_OFFSET, r.end() - UDP_OFFSET));
            } else RouObservedValueSets.blocks(r.start(), r.end(), out);
        }
        return out;
    }

    private static String port(String protocol, long from, long to) {
        return from == to ? protocol + "/" + from : protocol + "/" + from + "-" + to;
    }
}
