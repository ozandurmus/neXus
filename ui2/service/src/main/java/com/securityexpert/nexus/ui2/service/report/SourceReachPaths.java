package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiPredicate;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.service.ipam.DcNetworkLookup;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower.End;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower.Walk;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower.Way;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;

/**
 * SRC-01's path answer (PO 2026-12-24): each destination of the source reach result, followed by the routes from the entry
 * firewall ({@link RouteFollower}). The policy answer stays the source reach cell of each crossed firewall; the walk only
 * says which cells count. The data center network table is a cross-check and never an answer by itself. No names and no
 * masking here: the report writes the words.
 */
final class SourceReachPaths {

    /** Port areas one end-to-end comparison holds before it is given up as unknown. */
    private static final int MAX_AREAS = 500;
    /** Ranges of one line asked of the data center table. */
    static final int TABLE_RANGES = 32;

    enum Result {
        WORKS, PARTLY, BLOCKED, NO_OTHER_FIREWALL, NOT_THROUGH_ENTRY, RULES_UNKNOWN, PATH_NOT_KNOWN, TO_BE_CHECKED,
        NOT_COMPUTED, NOT_COMPARED;

        String status() {
            return name().replace('_', ' ');
        }
    }

    /** Why a line has no walk. */
    enum Problem {
        NONE(""),
        NO_TOPOLOGY("no topology snapshot is held"),
        ENTRY_NOT_IN_TOPOLOGY("the entry firewall is not in the topology"),
        ENTRY_UNIT_UNPROVEN("the inventory does not show where the source enters the entry firewall"),
        DESTINATION_UNREADABLE("the destination addresses could not be read"),
        NOT_COMPUTED("the walk limit of one run was reached");

        final String words;

        Problem(String words) {
            this.words = words;
        }
    }

    /**
     * One destination row, or the part of it that the routes treat alike.
     *
     * @param addresses the part of the row's destination; empty when the row has none to follow
     * @param walk      {@code null} when the line was not walked: {@code problem} says why
     */
    record Line(int row, Intervals addresses, Walk walk, Problem problem) {
    }

    /** What one crossed firewall's cell says for the addresses of one line. */
    record Decision(String policyId, CellValue value, List<PortResult> ports, List<String> reasons) {

        /** The place of a switch in a way's decisions: it has no rules, so it decides nothing. */
        static final Decision NONE = new Decision(null, null, List.of(), List.of());
    }

    /** One route alternative with what each of its units decides. {@code at}: the unit that settles the result, or -1. */
    record Judged(Way way, List<Decision> decisions, Result result, int at, PortSet passing, List<String> reasons) {
    }

    private SourceReachPaths() {
    }

    // ------------------------------------------------------------------ following

    /**
     * The lines of one source's rows. {@code follower} is {@code null} without a topology; {@code entryUnits} are the
     * topology units the entry policy is installed on.
     */
    static List<Line> follow(RouteFollower follower, List<String> entryUnits, Intervals source, List<Row> rows,
            java.util.function.Function<String, Intervals> read) {
        Problem blocked = Problem.NONE;
        List<String> starts = List.of();
        if (follower == null) {
            blocked = Problem.NO_TOPOLOGY;
        } else if (entryUnits.isEmpty()) {
            blocked = Problem.ENTRY_NOT_IN_TOPOLOGY;
        } else {
            starts = follower.starts(source, entryUnits);
            if (starts.isEmpty()) blocked = Problem.ENTRY_UNIT_UNPROVEN;
        }
        Intervals none = Intervals.none(Intervals.ADDRESS_MAX);
        List<Line> out = new ArrayList<>();
        for (int i = 0; i < rows.size(); i++) {
            Row row = rows.get(i);
            Intervals set = row.addresses().isEmpty() ? none : read.apply(row.addresses());
            if (row.state() != RowState.COMPARED) {
                out.add(new Line(i, set, null, Problem.NONE));
            } else if (blocked != Problem.NONE) {
                out.add(new Line(i, set, null, blocked));
            } else if (set.isEmpty()) {
                out.add(new Line(i, set, null, Problem.DESTINATION_UNREADABLE));
            } else {
                var followed = follower.follow(source, starts, set);
                for (var part : followed.parts()) out.add(new Line(i, part.addresses(), part.walk(), Problem.NONE));
                if (!followed.notComputed().isEmpty()) {
                    out.add(new Line(i, followed.notComputed(), null, Problem.NOT_COMPUTED));
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ what one cell says for some addresses

    static Decision decision(String policyId, SourceReachResult.Cell cell, Intervals addresses,
            java.util.function.Function<String, Intervals> read) {
        if (cell.ports().isEmpty()) {
            return new Decision(policyId, CellValue.UNKNOWN, List.of(), cell.reasons());
        }
        List<PortResult> kept = cell.ports().stream()
                .filter(p -> addresses.isEmpty() || read.apply(p.addresses()).intersects(addresses)).toList();
        boolean passes = false;
        boolean drops = false;
        Set<String> reasons = new LinkedHashSet<>();
        for (PortResult result : kept) {
            passes |= result.verdict() == PortVerdict.PASSES;
            drops |= result.verdict() == PortVerdict.DROPPED;
            if (result.verdict() == PortVerdict.UNKNOWN) reasons.add(result.reason());
        }
        CellValue value = !reasons.isEmpty() || kept.isEmpty() ? CellValue.UNKNOWN
                : passes && drops ? CellValue.PARTLY : passes ? CellValue.PASSES : CellValue.BLOCKED;
        return new Decision(policyId, value, kept, List.copyOf(reasons));
    }

    static Decision unknown(String policyId, String reason) {
        return new Decision(policyId, CellValue.UNKNOWN, List.of(), List.of(reason));
    }

    // ------------------------------------------------------------------ one way

    private record Area(PortSet ports, Intervals addresses) {
    }

    /**
     * A firewall that drops everything settles the line, when the route to it is proven. Otherwise the walk must reach the
     * destination over proven routes before the rules can say that it works.
     */
    static Judged judge(Way way, List<Decision> decisions, Intervals addresses,
            java.util.function.Function<String, Intervals> read, java.util.function.Function<String, PortSet> ports) {
        int doubtful = -1;
        for (int i = 0; i < way.units().size() && doubtful < 0; i++) {
            if (!way.units().get(i).doubts().isEmpty()) doubtful = i;
        }
        for (int i = 0; i < decisions.size(); i++) {
            if (decisions.get(i).value() == CellValue.BLOCKED && (doubtful < 0 || i <= doubtful)) {
                return new Judged(way, decisions, Result.BLOCKED, i, PortSet.NONE, List.of());
            }
        }
        int last = way.units().size() - 1;
        if (doubtful >= 0 || last < 0 || way.end() != End.REACHED && way.end() != End.DISCARDED) {
            List<String> why = new ArrayList<>();
            if (doubtful >= 0) why.addAll(way.units().get(doubtful).doubts());
            else why.add(way.reason());
            return new Judged(way, decisions, Result.PATH_NOT_KNOWN, doubtful >= 0 ? doubtful : last, PortSet.NONE, why);
        }
        if (way.end() == End.DISCARDED) {
            return new Judged(way, decisions, Result.BLOCKED, last, PortSet.NONE, List.of(way.reason()));
        }
        List<Area> passing = null;
        PortSet dropped = PortSet.NONE;
        int firstDrop = -1;
        for (int i = 0; i < decisions.size(); i++) {
            if (way.units().get(i).routingOnly()) continue;
            Decision decision = decisions.get(i);
            if (decision.value() == CellValue.UNKNOWN) {
                return new Judged(way, decisions, Result.RULES_UNKNOWN, i, PortSet.NONE, decision.reasons());
            }
            List<Area> here = new ArrayList<>();
            for (PortResult result : decision.ports()) {
                PortSet set = union(result.ports(), ports);
                if (result.verdict() == PortVerdict.PASSES) {
                    Intervals where = read.apply(result.addresses());
                    here.add(new Area(set, addresses.isEmpty() ? where : where.intersect(addresses)));
                } else {
                    dropped = dropped.union(set);
                    if (firstDrop < 0) firstDrop = i;
                }
            }
            passing = passing == null ? here : both(passing, here);
            if (passing.size() > MAX_AREAS) {
                return new Judged(way, decisions, Result.RULES_UNKNOWN, i, PortSet.NONE, List.of("TOO_MANY_PORT_RESULTS"));
            }
        }
        PortSet through = PortSet.NONE;
        for (Area area : passing) through = through.union(area.ports());
        if (passing.isEmpty()) {
            return new Judged(way, decisions, Result.BLOCKED, firstDrop, PortSet.NONE, List.of());
        }
        return new Judged(way, decisions, firstDrop < 0 ? Result.WORKS : Result.PARTLY, firstDrop,
                through.intersect(dropped.complement()), List.of());
    }

    private static List<Area> both(List<Area> a, List<Area> b) {
        List<Area> out = new ArrayList<>();
        for (Area x : a) {
            for (Area y : b) {
                PortSet ports = x.ports().intersect(y.ports());
                Intervals addresses = x.addresses().intersect(y.addresses());
                if ((!ports.opensNothing() || ports.icmp()) && !addresses.isEmpty()) out.add(new Area(ports, addresses));
                if (out.size() > MAX_AREAS) return out;
            }
        }
        return out;
    }

    private static PortSet union(List<String> texts, java.util.function.Function<String, PortSet> ports) {
        PortSet out = PortSet.NONE;
        for (String text : texts) out = out.union(ports.apply(text));
        return out;
    }

    /** The result of several equal routes: only what holds on every one of them is stated. */
    static Result combine(List<Judged> ways) {
        Set<Result> results = new LinkedHashSet<>();
        ways.forEach(w -> results.add(w.result()));
        if (results.size() == 1) return results.iterator().next();
        for (Result first : List.of(Result.PATH_NOT_KNOWN, Result.RULES_UNKNOWN, Result.TO_BE_CHECKED)) {
            if (results.contains(first)) return first;
        }
        if (results.contains(Result.NOT_THROUGH_ENTRY)) return Result.TO_BE_CHECKED;
        return results.equals(Set.of(Result.WORKS, Result.NO_OTHER_FIREWALL)) ? Result.WORKS : Result.PARTLY;
    }

    // ------------------------------------------------------------------ the data center table

    /** @param answers what the table says, one entry per different answer */
    record TableCheck(List<Answer> answers, boolean contradicts, int rangesNotAsked) {
    }

    record Answer(DcNetworkLookup.Status status, String policyId) {
    }

    /**
     * The table against the walk of one line. It contradicts only a walk that reaches the destination network: the table
     * names a firewall and the last firewall of the walk is provably another, or the table says a switch stands in front
     * and the walk found the network connected to a firewall.
     *
     * @param lastFirewallHas   whether the last firewall of a way is of this policy
     * @param lastFirewallKnown whether the policy of the last firewall of a way is proven
     */
    static TableCheck check(DcNetworkLookup table, Intervals addresses, Walk walk,
            BiPredicate<Way, String> lastFirewallHas, java.util.function.Predicate<Way> lastFirewallKnown) {
        Set<Answer> answers = new LinkedHashSet<>();
        List<long[]> ranges = addresses.ranges();
        for (long[] range : ranges.subList(0, Math.min(ranges.size(), TABLE_RANGES))) {
            var resolution = table.resolve(new DcNetworkLookup.Range(range[0], range[1]));
            answers.add(new Answer(resolution.status(), resolution.policyId()));
        }
        boolean contradicts = false;
        if (walk != null) {
            for (Way way : walk.ways()) {
                if (way.end() != End.REACHED || way.units().isEmpty()
                        || way.units().stream().anyMatch(u -> !u.doubts().isEmpty())) {
                    continue;
                }
                for (Answer answer : answers) {
                    if (answer.status() == DcNetworkLookup.Status.SWITCH_NO_FIREWALL
                            && !way.units().get(way.units().size() - 1).routingOnly()) {
                        contradicts = true;
                    } else if (answer.status() == DcNetworkLookup.Status.POLICY && lastFirewallKnown.test(way)
                            && !lastFirewallHas.test(way, answer.policyId())) {
                        contradicts = true;
                    }
                }
            }
        }
        return new TableCheck(answers.stream()
                .sorted(Comparator.comparing((Answer a) -> a.status()).thenComparing(a -> Objects.toString(a.policyId(), "")))
                .toList(), contradicts, Math.max(0, ranges.size() - TABLE_RANGES));
    }

    // ------------------------------------------------------------------ which policy a unit runs

    /**
     * The stored policies installed on a unit: a target names one of its members in the unit's context. One unit with none
     * or several is not decided here.
     */
    static Map<String, List<String>> unitPolicies(TopologyGraph graph,
            List<com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata> firewalls,
            java.util.function.Function<String, com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun> runs) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (TopologyGraph.Node node : graph.nodes()) {
            if (node.kind() == TopologyGraph.NodeKind.CLOUD) continue;
            Set<String> found = new LinkedHashSet<>();
            for (var policy : firewalls) {
                for (var target : policy.targets()) {
                    if (node.members().stream().noneMatch(m -> m.deviceId().equals(target.deviceId()))) continue;
                    var run = runs.apply(target.deviceId());
                    if (run != null && SourceReachReportBuilder.sameContext(policy.vendor(), run, node.context(),
                            target.context())) {
                        found.add(policy.id());
                    }
                }
            }
            out.put(node.nodeId(), List.copyOf(found));
        }
        return out;
    }

    /** The oldest route evidence among the units, by the run of each unit's routing member; {@code null}: not known. */
    static Instant routesCollected(TopologyGraph.Node node) {
        var active = node.activeMemberDeviceId();
        return node.members().stream()
                .filter(m -> active.isEmpty() || active.get().equals(m.deviceId()))
                .flatMap(m -> m.collectedAt().stream()).min(Comparator.naturalOrder()).orElse(null);
    }
}
