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
                        others.stream().map(p -> p.cell(question, input.workLimit(), checkpoint)).toList()));
            }
            answers.add(new SourceAnswer(answer.source(), answer.problem(), answer.entryRules(),
                    answer.destinationAnyLeftOut(), rows, answer.rowsLeftOut()));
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
                answers.add(new SourceAnswer(text, SOURCE_NOT_READABLE, 0, 0, List.of(), 0));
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
        try {
            decided = policy.decide(source, destination, ports, new PreparedPolicy.Budget(workLimit));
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
        return new Cell(policy.id, policy.name, value, SourceReachResult.BASIS, List.copyOf(reasons), results(decided));
    }

    /** What an inline layer's rules are limited to by the rules above them. */
    private record Parent(Intervals source, Intervals certainSource, Addresses destination, List<Leaf> leaves, PortSet ports,
            boolean enumerable) {
    }

    private static final class Run {
        private final SourceReachInput input;
        private final PreparedPolicy entry;
        private final Intervals source;
        private final Intervals ownSubnets;
        private final Runnable checkpoint;
        private final List<Row> rows = new ArrayList<>();
        private final List<Question> questions = new ArrayList<>();
        private int entryRules;
        private int destinationAny;
        private int rowsLeftOut;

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
            Parent top = new Parent(FULL, FULL, Addresses.exact(FULL), null, PortSet.ALL, true);
            for (PreparedPolicy.Layer layer : entry.layers) walk(layer.matches(), top, 0);
            return new SourceAnswer(text, null, entryRules, destinationAny, rows, rowsLeftOut);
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
                List<Leaf> leaves = destination.lower().isFull() ? parent.leaves()
                        : entry.objects.leaves(match.rule().destination());
                if (match.action() == PreparedPolicy.Action.APPLY) {
                    PreparedPolicy.Layer child = entry.inline.get(match.rule().id());
                    if (child != null && depth < 32) {
                        walk(child.matches(), new Parent(possible, certain, within, restrict(leaves, parent), ports, enumerable),
                                depth + 1);
                    }
                    continue;
                }
                entryRules++;
                if (leaves == null) {
                    destinationAny++;
                    continue;
                }
                String why = enumerable ? null : match.services().problems().stream().findFirst()
                        .orElse(PolicyObjects.SERVICE_UNREADABLE);
                for (Leaf leaf : restrict(leaves, parent)) {
                    rows(match.ref(), certain.covers(source), leaf, ports, why);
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

        private void rows(RuleRef rule, boolean proven, Leaf leaf, PortSet ports, String serviceProblem) {
            Addresses addresses = leaf.addresses();
            boolean unreadable = addresses.upper().isFull() && !addresses.lower().isFull();
            List<String> services = serviceProblem == null ? texts(ports) : List.of();
            if (unreadable) {
                String reason = addresses.problems().stream().findFirst().orElse(PolicyObjects.UNRESOLVED_OBJECT);
                row(() -> new Row(rule, proven, leaf.name(), "", services, RowState.COMPARED, unknown(entry, reason),
                        List.of()), new Question(null, null, null, reason));
                return;
            }
            Intervals set = addresses.upper();
            if (set.isEmpty()) return;
            Intervals multicast = set.intersect(MULTICAST);
            Intervals local = set.minus(multicast).intersect(ownSubnets);
            Intervals rest = set.minus(multicast).minus(local);
            boolean icmpOnly = serviceProblem == null && ports.opensNothing() && ports.icmp();
            if (!multicast.isEmpty()) state(rule, proven, leaf, multicast, services, RowState.MULTICAST);
            if (!local.isEmpty()) state(rule, proven, leaf, local, services, RowState.SOURCE_SUBNET);
            if (rest.isEmpty()) return;
            if (icmpOnly) {
                state(rule, proven, leaf, rest, services, RowState.ICMP_ONLY);
                return;
            }
            row(() -> new Row(rule, proven, leaf.name(), rest.text(), services, RowState.COMPARED,
                    serviceProblem == null ? cell(entry, source, rest, ports, input.workLimit(), checkpoint)
                            : unknown(entry, serviceProblem), List.of()),
                    new Question(source, rest, ports, serviceProblem));
        }

        private void state(RuleRef rule, boolean proven, Leaf leaf, Intervals addresses, List<String> services, RowState state) {
            row(() -> new Row(rule, proven, leaf.name(), addresses.text(), services, state, null, List.of()), null);
        }

        /** A row beyond the limit is counted and not computed. */
        private void row(java.util.function.Supplier<Row> row, Question question) {
            if (rows.size() < input.rowLimit()) {
                rows.add(row.get());
                questions.add(question);
            } else rowsLeftOut++;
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
