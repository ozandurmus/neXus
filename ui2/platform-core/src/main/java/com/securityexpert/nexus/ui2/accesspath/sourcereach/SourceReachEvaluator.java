package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PolicyObjects.Addresses;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PolicyObjects.Leaf;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PreparedPolicy.Decided;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PreparedPolicy.Match;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Cell;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Layer;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RuleRef;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.SourceAnswer;

/**
 * For each source: every enabled permit rule of the entry policy that matches it, every destination of those rules, and for
 * each destination what the rules of every other policy would decide for the same ports. Pure: no I/O, no clock, no state.
 */
public final class SourceReachEvaluator {

    /** The rows a caller that names no limit gets per source. */
    public static final int MAX_ROWS = 2000;
    public static final String SOURCE_NOT_READABLE = "SOURCE_NOT_READABLE";

    private static final Intervals MULTICAST = Intervals.network("224.0.0.0/4").orElseThrow();
    private static final Intervals FULL = Intervals.all(Intervals.ADDRESS_MAX);
    private static final Intervals EMPTY = Intervals.none(Intervals.ADDRESS_MAX);

    private SourceReachEvaluator() {
    }

    public static SourceReachResult evaluate(SourceReachInput input) {
        return evaluate(input, () -> { });
    }

    /**
     * The same answer; {@code checkpoint} is run before each policy is prepared and before each cell is computed, so a
     * caller with a time limit can end the computation by throwing from it.
     */
    public static SourceReachResult evaluate(SourceReachInput input, Runnable checkpoint) {
        Reach reach = reach(input, checkpoint);
        String entry = input.entry().snapshot().metadata().id();
        List<Second> others = input.others().stream()
                .filter(p -> !p.snapshot().metadata().id().equals(entry))
                .map(p -> {
                    checkpoint.run();
                    return new Second(p, input.asOf());
                }).toList();
        List<SourceAnswer> answers = new ArrayList<>();
        for (int s = 0; s < reach.sources().size(); s++) {
            SourceAnswer answer = reach.sources().get(s);
            List<Row> rows = new ArrayList<>();
            for (int r = 0; r < answer.rows().size(); r++) {
                Row row = answer.rows().get(r);
                Question question = reach.questions().get(s).get(r);
                rows.add(question == null ? row : new Row(row.entryRule(), row.sourceProven(), row.destination(),
                        row.addresses(), row.services(), row.state(), row.entry(),
                        others.stream().map(p -> p.cell(question, input.workLimit(), checkpoint)).toList(), row.needsUser()));
            }
            answers.add(new SourceAnswer(answer.source(), answer.problem(), answer.entryRules(),
                    answer.destinationAnyLeftOut(), rows, answer.rowsLeftOut(), answer.userEntryRules(),
                    answer.userDestinationAnyLeftOut(), answer.userRowsLeftOut()));
        }
        return new SourceReachResult(answers);
    }

    /**
     * The first half of {@link #evaluate}: the rows of each source with the entry policy's answer alone ({@code others} of
     * the input are not read), and per row what another policy is asked. A caller that compares the rows with one policy
     * after the other, or with some of them only, gets from {@link Second#cell} the cells {@link #evaluate} would.
     */
    public static Reach reach(SourceReachInput input, Runnable checkpoint) {
        checkpoint.run();
        PreparedPolicy entry = new PreparedPolicy(input.entry(), input.asOf());
        List<SourceAnswer> answers = new ArrayList<>();
        List<List<Question>> questions = new ArrayList<>();
        for (String text : input.sources()) {
            var source = Intervals.network(text);
            if (source.isEmpty()) {
                answers.add(new SourceAnswer(text, SOURCE_NOT_READABLE, 0, 0, List.of(), 0, 0, 0, 0));
                questions.add(List.of());
                continue;
            }
            Run run = new Run(input, entry, text.strip(), source.get(), checkpoint);
            answers.add(run.answer(text));
            questions.add(run.questions);
        }
        return new Reach(answers, questions);
    }

    /**
     * @param sources   one answer per source; a row's {@code others} is empty
     * @param questions per source, one per row in the rows' order; {@code null} for a row that is not compared
     */
    public record Reach(List<SourceAnswer> sources, List<List<Question>> questions) {
    }

    /** What one row asks of a second policy; where {@code reason} is given the answer is UNKNOWN for it. */
    public static final class Question {
        private final Intervals source;
        private final Intervals destination;
        private final PortSet ports;
        private final String reason;

        private Question(Intervals source, Intervals destination, PortSet ports, String reason) {
            this.source = source;
            this.destination = destination;
            this.ports = ports;
            this.reason = reason;
        }
    }

    /** A second policy, its rules read once. One instance is used by one thread at a time. */
    public static final class Second {
        private final PreparedPolicy policy;

        public Second(SourceReachInput.Policy policy, java.time.Instant asOf) {
            this.policy = new PreparedPolicy(policy, asOf);
        }

        public Cell cell(Question question, int workLimit, Runnable checkpoint) {
            return question.reason != null ? unknown(policy, question.reason)
                    : SourceReachEvaluator.cell(policy, question.source, question.destination, question.ports, workLimit,
                            checkpoint);
        }
    }

    private static Cell unknown(PreparedPolicy policy, String reason) {
        return new Cell(policy.id, policy.name, CellValue.UNKNOWN, SourceReachResult.BASIS, List.of(reason), List.of());
    }

    private static Cell cell(PreparedPolicy policy, Intervals source, Intervals destination, PortSet ports, int workLimit,
            Runnable checkpoint) {
        checkpoint.run();
        List<Decided> decided;
        List<List<Decided>> byLayer = policy.layers.size() > 1 ? new ArrayList<>() : null;
        try {
            decided = policy.decide(source, destination, ports, new PreparedPolicy.Budget(workLimit), byLayer);
        } catch (PreparedPolicy.WorkLimit limit) {
            return unknown(policy, PreparedPolicy.WORK_LIMIT);
        }
        Set<String> reasons = new LinkedHashSet<>();
        boolean passes = false;
        boolean dropped = false;
        for (Decided d : decided) {
            passes |= d.verdict() == PortVerdict.PASSES;
            dropped |= d.verdict() == PortVerdict.DROPPED;
            if (d.verdict() == PortVerdict.UNKNOWN) reasons.add(d.reason());
        }
        CellValue value = !reasons.isEmpty() ? CellValue.UNKNOWN : passes && dropped ? CellValue.PARTLY
                : passes ? CellValue.PASSES : CellValue.BLOCKED;
        return new Cell(policy.id, policy.name, value, SourceReachResult.BASIS, List.copyOf(reasons), results(decided),
                value == CellValue.UNKNOWN && byLayer != null ? layers(policy, byLayer) : List.of());
    }

    /** What each layer says, where the first layer that does not know comes after one that does; else nothing. */
    private static List<Layer> layers(PreparedPolicy policy, List<List<Decided>> byLayer) {
        int first = 0;
        while (first < byLayer.size()
                && byLayer.get(first).stream().noneMatch(d -> d.verdict() == PortVerdict.UNKNOWN)) {
            first++;
        }
        if (first == 0 || first == byLayer.size()) return List.of();
        List<Layer> out = new ArrayList<>();
        for (int i = 0; i < byLayer.size(); i++) {
            Set<RuleRef> permits = new LinkedHashSet<>();
            Set<RuleRef> drops = new LinkedHashSet<>();
            Set<String> unknown = new LinkedHashSet<>();
            boolean noRule = false;
            for (Decided d : byLayer.get(i)) {
                if (d.verdict() == PortVerdict.UNKNOWN) unknown.add(d.reason());
                else if (d.verdict() == PortVerdict.PASSES) {
                    if (d.rule() != null) permits.add(d.rule());
                } else if (d.rule() != null) drops.add(d.rule());
                else noRule = true;
            }
            if (byLayer.get(i).isEmpty()) continue;
            out.add(new Layer(i + 1, policy.layerNames.get(i), List.copyOf(permits), List.copyOf(drops), noRule,
                    List.copyOf(unknown)));
        }
        return out;
    }

    /** What an inline layer's rules are limited to by the rules above them. */
    private record Parent(Intervals source, Intervals certainSource, Addresses destination, List<Leaf> leaves, PortSet ports,
            boolean enumerable, boolean needsUser) {
    }

    /** One row before it is computed; {@code rank} is the order in which the row limit is spent. */
    private record Candidate(int rank, java.util.function.Supplier<Row> row, Question question) {
    }

    /** Proven by the source address first, then not proven for another reason, then needing a user. */
    private static final int PROVEN = 0;
    private static final int NOT_PROVEN = 1;
    private static final int NEEDS_USER = 2;

    private static final class Run {
        private final SourceReachInput input;
        private final PreparedPolicy entry;
        private final Intervals source;
        private final Intervals ownSubnets;
        private final Runnable checkpoint;
        private final List<Row> rows = new ArrayList<>();
        private final List<Question> questions = new ArrayList<>();
        private final List<Candidate> candidates = new ArrayList<>();
        private int entryRules;
        private int destinationAny;
        private int rowsLeftOut;
        private int userEntryRules;
        private int userDestinationAny;
        private int userRowsLeftOut;

        Run(SourceReachInput input, PreparedPolicy entry, String text, Intervals source, Runnable checkpoint) {
            this.checkpoint = checkpoint;
            this.input = input;
            this.entry = entry;
            this.source = source;
            List<Intervals> own = new ArrayList<>();
            if (text.indexOf('/') >= 0) own.add(source);
            for (String subnet : input.sourceSubnets()) {
                Intervals.network(subnet).filter(source::intersects).ifPresent(own::add);
            }
            this.ownSubnets = Intervals.union(Intervals.ADDRESS_MAX, own);
        }

        SourceAnswer answer(String text) {
            Parent top = new Parent(FULL, FULL, Addresses.exact(FULL), null, PortSet.ALL, true, false);
            for (PreparedPolicy.Layer layer : entry.layers) walk(layer.matches(), top, 0);
            compute();
            return new SourceAnswer(text, null, entryRules, destinationAny, rows, rowsLeftOut, userEntryRules,
                    userDestinationAny, userRowsLeftOut);
        }

        private static Intervals sources(List<PreparedPolicy.Box> boxes) {
            return Intervals.union(Intervals.ADDRESS_MAX, boxes.stream().map(PreparedPolicy.Box::source).toList());
        }

        private void walk(List<Match> layer, Parent parent, int depth) {
            for (Match match : layer) {
                if (match.action() != PreparedPolicy.Action.PERMIT && match.action() != PreparedPolicy.Action.APPLY) continue;
                Intervals possible = sources(match.possible()).intersect(parent.source());
                if (!possible.intersects(source)) continue;
                Intervals certain = sources(match.certain()).intersect(parent.certainSource());
                Addresses destination = match.destination();
                Addresses within = new Addresses(destination.lower().intersect(parent.destination().lower()),
                        destination.upper().intersect(parent.destination().upper()), destination.problems());
                PortSet ports = match.possiblePorts().intersect(parent.ports());
                boolean enumerable = match.services().enumerable() || parent.enumerable() && !parent.ports().isFull();
                if (enumerable && ports.opensNothing() && !ports.icmp()) continue;
                if (within.upper().isEmpty()) continue;
                boolean needsUser = parent.needsUser() || match.needsUser(source);
                List<Leaf> leaves = destination.lower().isFull() ? parent.leaves()
                        // A member-read bound only passes a rule over: the destinations of a row are what the rules say.
                        : entry.objects.unbounded().leaves(match.rule().destination());
                if (match.action() == PreparedPolicy.Action.APPLY) {
                    PreparedPolicy.Layer child = entry.inline.get(match.rule().id());
                    if (child != null && depth < 32) {
                        walk(child.matches(), new Parent(possible, certain, within, restrict(leaves, parent), ports, enumerable,
                                needsUser), depth + 1);
                    }
                    continue;
                }
                entryRules++;
                if (needsUser) userEntryRules++;
                if (leaves == null) {
                    destinationAny++;
                    if (needsUser) userDestinationAny++;
                    continue;
                }
                String why = enumerable ? null : match.services().problems().stream().findFirst()
                        .orElse(PolicyObjects.SERVICE_UNREADABLE);
                for (Leaf leaf : restrict(leaves, parent)) {
                    rows(match.ref(), certain.covers(source), needsUser, leaf, ports, why);
                }
            }
        }

        /** The leaves cut to what the rules above allow; {@code null} stays "any destination". */
        private static List<Leaf> restrict(List<Leaf> leaves, Parent parent) {
            if (leaves == null || parent.destination().lower().isFull()) return leaves;
            return leaves.stream().map(leaf -> new Leaf(leaf.name(), new Addresses(
                    leaf.addresses().lower().intersect(parent.destination().lower()),
                    leaf.addresses().upper().intersect(parent.destination().upper()), leaf.addresses().problems())))
                    .filter(leaf -> !leaf.addresses().upper().isEmpty()).toList();
        }

        private void rows(RuleRef rule, boolean proven, boolean needsUser, Leaf leaf, PortSet ports, String serviceProblem) {
            int rank = needsUser ? NEEDS_USER : proven ? PROVEN : NOT_PROVEN;
            Addresses addresses = leaf.addresses();
            boolean unreadable = addresses.upper().isFull() && !addresses.lower().isFull();
            List<String> services = serviceProblem == null ? texts(ports) : List.of();
            if (unreadable) {
                String reason = addresses.problems().stream().findFirst().orElse(PolicyObjects.UNRESOLVED_OBJECT);
                candidates.add(new Candidate(rank, () -> new Row(rule, proven, leaf.name(), "", services, RowState.COMPARED,
                        unknown(entry, reason), List.of(), needsUser), new Question(null, null, null, reason)));
                return;
            }
            Intervals set = addresses.upper();
            if (set.isEmpty()) return;
            Intervals multicast = set.intersect(MULTICAST);
            Intervals local = set.minus(multicast).intersect(ownSubnets);
            Intervals rest = set.minus(multicast).minus(local);
            boolean icmpOnly = serviceProblem == null && ports.opensNothing() && ports.icmp();
            if (!multicast.isEmpty()) state(rank, rule, proven, needsUser, leaf, multicast, services, RowState.MULTICAST);
            if (!local.isEmpty()) state(rank, rule, proven, needsUser, leaf, local, services, RowState.SOURCE_SUBNET);
            if (rest.isEmpty()) return;
            if (icmpOnly) {
                state(rank, rule, proven, needsUser, leaf, rest, services, RowState.ICMP_ONLY);
                return;
            }
            candidates.add(new Candidate(rank, () -> new Row(rule, proven, leaf.name(), rest.text(), services,
                    RowState.COMPARED, serviceProblem == null ? cell(entry, source, rest, ports, input.workLimit(), checkpoint)
                            : unknown(entry, serviceProblem), List.of(), needsUser),
                    new Question(source, rest, ports, serviceProblem)));
        }

        private void state(int rank, RuleRef rule, boolean proven, boolean needsUser, Leaf leaf, Intervals addresses,
                List<String> services, RowState state) {
            candidates.add(new Candidate(rank, () -> new Row(rule, proven, leaf.name(), addresses.text(), services, state,
                    null, List.of(), needsUser), null));
        }

        /** The rows by rank, each rank in rule order; a row beyond the limit is counted and not computed. */
        private void compute() {
            candidates.sort(java.util.Comparator.comparingInt(Candidate::rank));
            for (Candidate candidate : candidates) {
                if (rows.size() < input.rowLimit()) {
                    rows.add(candidate.row().get());
                    questions.add(candidate.question());
                } else if (candidate.rank() == NEEDS_USER) userRowsLeftOut++;
                else rowsLeftOut++;
            }
        }
    }

    private record Outcome(PortVerdict verdict, RuleRef rule, String reason) {
    }

    private record Key(Outcome outcome, Object group) {
    }

    private record Gathered(Intervals addresses, PortSet ports) {
        Gathered plus(Gathered more) {
            return new Gathered(addresses.union(more.addresses), ports.union(more.ports));
        }
    }

    /** The decided boxes as few results as say the same: first the addresses of equal ports, then the ports of equal addresses. */
    private static List<PortResult> results(List<Decided> decided) {
        Map<Key, Gathered> byPorts = new LinkedHashMap<>();
        for (Decided d : decided) {
            PortSet ports = d.piece().protocol().set(d.piece().ports());
            byPorts.merge(new Key(new Outcome(d.verdict(), d.rule(), d.reason()), ports),
                    new Gathered(d.piece().destination(), ports), Gathered::plus);
        }
        Map<Key, Gathered> byAddresses = new LinkedHashMap<>();
        byPorts.forEach((key, value) -> byAddresses.merge(new Key(key.outcome(), value.addresses()), value, Gathered::plus));
        List<PortResult> out = new ArrayList<>();
        byAddresses.forEach((key, value) -> out.add(new PortResult(key.outcome().verdict(), texts(value.ports()),
                value.addresses().text(), key.outcome().rule(), key.outcome().reason())));
        out.sort(java.util.Comparator.comparing(PortResult::verdict));
        return out;
    }

    /** {@code [any]}, or for example {@code [tcp/443, udp/53, icmp]}. */
    private static List<String> texts(PortSet ports) {
        if (ports.isFull()) return List.of("any");
        List<String> out = new ArrayList<>(ports.texts());
        if (ports.icmp()) out.add("icmp");
        return out;
    }
}
