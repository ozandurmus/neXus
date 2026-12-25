package com.securityexpert.nexus.ui2.service.report;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.service.ipam.DcNetworkLookup;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower.End;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower.Way;
import com.securityexpert.nexus.ui2.service.report.SourceReachPaths.Decision;
import com.securityexpert.nexus.ui2.service.report.SourceReachPaths.Judged;
import com.securityexpert.nexus.ui2.service.report.SourceReachPaths.Line;
import com.securityexpert.nexus.ui2.service.report.SourceReachPaths.Problem;
import com.securityexpert.nexus.ui2.service.report.SourceReachPaths.Result;

/**
 * Which firewalls a destination sits behind (PO 2026-12-24), and what that makes of its line; the report and the screen read
 * the same answer. The route walk says it. Only where the walk leaves the known topology (or there is none to walk) the
 * others are asked, in this order: the interface network of exactly one policy's targets; the data center network table;
 * Tufin's path, which is Tufin's opinion and is never fed back into the walk. Two sources that disagree make the line to be
 * checked with both answers; none is picked. One instance serves one run and collects what is still to ask in Tufin.
 */
final class SourceReachFirewalls {

    /** A unit id of a firewall named by a source other than the walk: the policy stands for it. */
    static final String POLICY_UNIT = "policy:";
    /** Tufin runs of one answer; each takes the access path report's limit of accesses. */
    static final int MAX_RUNS = 5;

    /** One access as the access path report asks it; {@code service} is {@code any}, {@code tcp:<port>} or {@code udp:<port>}. */
    record Access(String source, String destination, String service) {

        String line() {
            return source + " " + destination + " " + service.replace(':', ' ');
        }
    }

    enum Kind { FIREWALLS, NO_OTHER, NOT_THROUGH_ENTRY, TO_BE_CHECKED, NOT_KNOWN }

    /**
     * The firewalls of one line. {@code policies}: the ones beside the entry firewall, the destination's own last;
     * {@code words}: which they are and who says so, with the names as this view writes them; empty for a proven walk,
     * whose units the writer names.
     */
    /**
     * {@code untied}: Tufin names a firewall that is no stored policy's, so what every stored policy says does not answer
     * for the row.
     */
    record Finding(Kind kind, List<String> policies, By by, String words, boolean untied) {

        Finding(Kind kind, List<String> policies, By by, String words) {
            this(kind, policies, by, words, false);
        }
    }

    enum By { ROUTE_WALK, STORED, TUFIN }

    /** @param judged one per route alternative, with what its units decide; empty when nothing was walked or named */
    record Resolved(Result result, List<Judged> judged, Finding finding, boolean leftTopology,
            SourceReachPaths.TableCheck check) {
    }

    private final Map<String, List<String>> unitPolicies;
    private final Map<String, String> unitWhy;
    private final Map<String, String> policyWhy;
    private final List<SourceReachReportBuilder.Network> networks;
    private final DcNetworkLookup table;
    private final SourceReachTufin tufin;
    private final Map<String, String> labels;
    private final SourceReachReportBuilder.Masking mask;
    private final Set<Access> wanted = new LinkedHashSet<>();
    /** Policies an answer that comes in parts has not compared yet. */
    private Set<String> notEvaluated = Set.of();

    void notEvaluated(Set<String> policies) {
        notEvaluated = policies;
    }

    SourceReachFirewalls(SourceReachPaths.UnitPolicies unitPolicies, List<SourceReachReportBuilder.Network> networks,
            DcNetworkLookup table, SourceReachTufin tufin, Map<String, String> labels, SourceReachReportBuilder.Masking mask) {
        this.unitPolicies = unitPolicies.byUnit();
        this.unitWhy = unitPolicies.unitWhy();
        this.policyWhy = unitPolicies.policyWhy();
        this.networks = networks;
        this.table = table;
        this.tufin = tufin;
        this.labels = labels;
        this.mask = mask;
    }

    /** The words of a line that has no walk; a virtual entry firewall that ties to no unit says why. */
    String problemWords(Problem problem, String entry) {
        String why = problem == Problem.ENTRY_NOT_IN_TOPOLOGY ? policyWhy.get(entry) : null;
        return why == null ? problem.words : problem.words + ": " + why;
    }

    /** Why a unit of this line's walk has no policy, where a virtual system's name is the reason; empty: it is not. */
    List<String> unitReasons(Line line, String entry) {
        if (line.walk() == null) return List.of();
        return line.walk().ways().stream().flatMap(w -> w.units().stream())
                .filter(u -> !u.routingOnly() && policyOf(u.nodeId(), entry) == null)
                .map(u -> unitWhy.get(u.nodeId())).filter(Objects::nonNull).distinct().toList();
    }

    /** The accesses the lines resolved so far need from Tufin and have not asked it for. */
    List<Access> unasked() {
        return wanted.stream().filter(a -> !tufin.asked(a)).toList();
    }

    /** {@link #unasked} as request lists of the access path report, at most {@link #MAX_RUNS}. */
    List<String> requests() {
        List<Access> open = unasked();
        List<String> out = new ArrayList<>();
        int limit = AccessPathInput.MAX_PAIRS;
        for (int from = 0; from < open.size() && out.size() < MAX_RUNS; from += limit) {
            out.add(open.subList(from, Math.min(from + limit, open.size())).stream().map(Access::line)
                    .collect(Collectors.joining("\n")));
        }
        return out;
    }

    /** Accesses beyond what the runs of one answer take. */
    int beyondLimit() {
        return Math.max(0, unasked().size() - MAX_RUNS * AccessPathInput.MAX_PAIRS);
    }

    /** Run ids as written by the store, comma separated; {@code null}: not that, or more than {@link #MAX_RUNS}. */
    static List<String> runIds(String text) {
        Set<String> out = new LinkedHashSet<>();
        for (String part : text.split(",")) {
            String id = part.strip();
            try {
                if (!id.equals(UUID.fromString(id).toString())) return null;
            } catch (IllegalArgumentException notAnId) {
                return null;
            }
            out.add(id);
        }
        return out.size() > MAX_RUNS ? null : List.copyOf(out);
    }

    // ------------------------------------------------------------------ one line

    /** @param source one of the addresses or networks of the pasted list that share this line */
    Resolved resolve(SourceReachReportBuilder.Group group, String source, Line line) {
        String entry = group.entry().metadata().id();
        Row row = group.rows().get(line.row());
        if (row.state() != RowState.COMPARED) {
            return new Resolved(Result.NOT_COMPARED, List.of(), new Finding(Kind.NOT_KNOWN, List.of(), By.STORED, "not compared"),
                    false, null);
        }
        List<Judged> walked = line.walk() == null ? List.of()
                : line.walk().ways().stream().map(way -> judge(way, entry, row, line.addresses())).toList();
        boolean leaves = line.walk() == null ? leaves(line.problem())
                : walked.stream().anyMatch(SourceReachFirewalls::leaves);
        if (!leaves) return byWalk(entry, line, walked);

        Finding found = find(entry, source, row, line.addresses());
        List<String> crossed = crossed(entry, walked);
        // What Tufin names must hold the firewalls the routes are proven to cross.
        if (found.by() == By.TUFIN && (found.kind() == Kind.FIREWALLS || found.kind() == Kind.NO_OTHER)
                && !found.policies().containsAll(crossed)) {
            found = new Finding(Kind.TO_BE_CHECKED, found.policies(), By.TUFIN,
                    "the routes cross " + names(crossed) + "; " + found.words());
        }
        Result without = line.walk() == null ? Result.PATH_NOT_KNOWN : SourceReachPaths.combine(walked);
        if (found.kind() == Kind.NOT_KNOWN) return new Resolved(without, walked, found, true, null);
        if (found.kind() == Kind.TO_BE_CHECKED) return new Resolved(Result.TO_BE_CHECKED, walked, found, true, null);
        if (found.kind() == Kind.NOT_THROUGH_ENTRY) {
            return new Resolved(Result.NOT_THROUGH_ENTRY, walked, found, true, null);
        }

        List<Judged> judged = new ArrayList<>();
        if (line.walk() == null) {
            judged.add(extended(new Way(List.of(named(entry)), End.REACHED, "", false), found.policies(), entry, row,
                    line.addresses()));
        } else {
            for (Judged way : walked) {
                judged.add(leaves(way) ? extended(way.way(), found.policies(), entry, row, line.addresses()) : way);
            }
        }
        Result result = SourceReachPaths.combine(judged);
        if (result == Result.WORKS && found.kind() == Kind.NO_OTHER && crossed.isEmpty()) result = Result.NO_OTHER_FIREWALL;
        if (result == Result.WORKS && line.walk() != null && line.walk().returnDiffers()) result = Result.TO_BE_CHECKED;
        return new Resolved(result, judged, found, true, null);
    }

    /**
     * Every policy beside the entry one whose cell {@link #resolve} could read for this line, whatever the cells say: the
     * ones of the units on the walked ways and, where a way may leave the known topology, the ones named for it. Ask a
     * separate instance: it collects Tufin accesses as resolving does.
     */
    Set<String> mayAsk(String entry, String source, Row row, Line line) {
        Set<String> out = new LinkedHashSet<>();
        boolean leaves = line.walk() == null && leaves(line.problem());
        if (line.walk() != null) {
            for (Way way : line.walk().ways()) {
                for (var unit : way.units()) {
                    String policy = unit.routingOnly() ? null : policyOf(unit.nodeId(), entry);
                    if (policy != null) out.add(policy);
                }
                leaves |= way.end() == End.LEAVES_TOPOLOGY && way.units().stream().allMatch(u -> u.doubts().isEmpty());
            }
        }
        if (leaves) out.addAll(find(entry, source, row, line.addresses()).policies());
        out.remove(entry);
        return out;
    }

    private static boolean leaves(Problem problem) {
        return problem == Problem.NO_TOPOLOGY || problem == Problem.ENTRY_NOT_IN_TOPOLOGY
                || problem == Problem.ENTRY_UNIT_UNPROVEN;
    }

    private static boolean leaves(Judged way) {
        return way.way().end() == End.LEAVES_TOPOLOGY && way.result() == Result.PATH_NOT_KNOWN
                && way.way().units().stream().allMatch(u -> u.doubts().isEmpty());
    }

    /** The walk stays in the known topology: it alone says the firewalls; the table is only its cross-check. */
    private Resolved byWalk(String entry, Line line, List<Judged> walked) {
        if (line.walk() == null) {
            Result result = line.problem() == Problem.NOT_COMPUTED ? Result.NOT_COMPUTED : Result.PATH_NOT_KNOWN;
            return new Resolved(result, walked, new Finding(Kind.NOT_KNOWN, List.of(), By.ROUTE_WALK, "not known"), false, null);
        }
        Result result = SourceReachPaths.combine(walked);
        if (line.walk().returnDiffers() && result == Result.WORKS) result = Result.TO_BE_CHECKED;
        SourceReachPaths.TableCheck check = check(line.addresses(), line.walk());
        if (check != null && check.contradicts()) result = Result.TO_BE_CHECKED;

        boolean proven = walked.stream().allMatch(j -> (j.way().end() == End.REACHED || j.way().end() == End.DISCARDED)
                && j.way().units().stream().allMatch(u -> u.doubts().isEmpty()));
        List<String> crossed = crossed(entry, walked);
        Finding finding = !proven ? new Finding(Kind.NOT_KNOWN, crossed, By.ROUTE_WALK, "not known")
                : new Finding(check != null && check.contradicts() ? Kind.TO_BE_CHECKED : Kind.FIREWALLS, crossed,
                        By.ROUTE_WALK, "");
        return new Resolved(result, walked, finding, false, check);
    }

    /** The policies of the firewalls on the proven part of the ways, beside the entry firewall's. */
    private List<String> crossed(String entry, List<Judged> walked) {
        Set<String> out = new LinkedHashSet<>();
        for (Judged way : walked) {
            for (var unit : way.way().units()) {
                if (unit.routingOnly() || !unit.doubts().isEmpty()) continue;
                String policy = policyOf(unit.nodeId(), entry);
                if (policy != null && !policy.equals(entry)) out.add(policy);
            }
        }
        return List.copyOf(out);
    }

    private static RouteFollower.Unit named(String policyId) {
        return new RouteFollower.Unit(POLICY_UNIT + policyId, false, List.of(), List.of());
    }

    /** The way with the named firewalls it does not cross yet put at its end. */
    private Judged extended(Way way, List<String> policies, String entry, Row row, Intervals addresses) {
        List<RouteFollower.Unit> units = new ArrayList<>(way.units());
        Set<String> there = new LinkedHashSet<>();
        units.stream().filter(u -> !u.routingOnly()).forEach(u -> there.add(policyOf(u.nodeId(), entry)));
        policies.stream().filter(p -> !there.contains(p)).forEach(p -> units.add(named(p)));
        return judge(new Way(units, End.REACHED, way.reason(), false), entry, row, addresses);
    }

    private Judged judge(Way way, String entry, Row row, Intervals addresses) {
        List<Decision> decisions = way.units().stream()
                .map(unit -> unit.routingOnly() ? Decision.NONE : decide(unit.nodeId(), entry, row, addresses)).toList();
        return SourceReachPaths.judge(way, decisions, addresses, SourceReachReportBuilder::intervals,
                SourceReachReportBuilder::ports);
    }

    /** The entry policy was chosen or proven for the request; on the units it is installed on it is theirs. */
    String policyOf(String nodeId, String entry) {
        if (nodeId.startsWith(POLICY_UNIT)) return nodeId.substring(POLICY_UNIT.length());
        List<String> policies = unitPolicies.getOrDefault(nodeId, List.of());
        return policies.size() == 1 ? policies.get(0) : policies.contains(entry) ? entry : null;
    }

    private Decision decide(String nodeId, String entry, Row row, Intervals addresses) {
        String policy = policyOf(nodeId, entry);
        if (policy == null) {
            String why = unitWhy.get(nodeId);
            return SourceReachPaths.unknown(null, !unitPolicies.getOrDefault(nodeId, List.of()).isEmpty()
                    ? "several stored policies name this firewall"
                    : "no stored policy is proven for this firewall" + (why == null ? "" : ": " + why));
        }
        SourceReachResult.Cell cell = policy.equals(entry) ? row.entry()
                : row.others().stream().filter(c -> c.policyId().equals(policy)).findFirst().orElse(null);
        return cell == null ? SourceReachPaths.unknown(policy,
                notEvaluated.contains(policy) ? "its policy is not evaluated yet" : "its policy could not be read")
                : SourceReachPaths.decision(policy, cell, addresses, SourceReachReportBuilder::intervals);
    }

    // ------------------------------------------------------------------ beyond the walk

    private static final String TUFIN = "Tufin's opinion: ";

    private Finding find(String entry, String source, Row row, Intervals addresses) {
        if (addresses.isEmpty()) return unknown("the destination addresses could not be read");
        String byInterface = SourceReachReportBuilder.behind(networks, addresses.text());
        DcNetworkLookup.Resolution listed = listed(addresses);
        boolean noFirewall = listed != null && listed.status() == DcNetworkLookup.Status.SWITCH_NO_FIREWALL;
        String byTable = listed != null && listed.status() == DcNetworkLookup.Status.POLICY ? listed.policyId() : null;
        if (byInterface != null && (noFirewall || byTable != null && !byTable.equals(byInterface))) {
            return new Finding(Kind.TO_BE_CHECKED, others(entry, byInterface), By.STORED, "the interface network says "
                    + name(entry, byInterface) + "; the data center network table says "
                    + (noFirewall ? "switch, no firewall" : name(entry, byTable)));
        }
        if (byInterface != null) {
            return new Finding(Kind.FIREWALLS, others(entry, byInterface), By.STORED,
                    name(entry, byInterface) + ", by the interface network");
        }
        if (byTable != null) {
            return new Finding(Kind.FIREWALLS, others(entry, byTable), By.STORED,
                    name(entry, byTable) + ", by the data center network table");
        }
        if (noFirewall) {
            return new Finding(Kind.NO_OTHER, List.of(), By.STORED,
                    "no other firewall (switch), by the data center network table");
        }
        return askTufin(entry, source, row, addresses);
    }

    /** One address per destination network and the lowest port of the rule. */
    private Finding askTufin(String entry, String source, Row row, Intervals addresses) {
        String service = lowestService(row.services());
        if (service == null) return unknown("no TCP or UDP port to ask Tufin");
        if (addresses.ranges().size() > SourceReachPaths.TABLE_RANGES) return unknown("too many networks to ask Tufin");
        String from = address(Intervals.network(source).orElseThrow().ranges().get(0));
        List<SourceReachTufin.Said> said = new ArrayList<>();
        boolean unasked = false;
        for (long[] range : addresses.ranges()) {
            Access access = new Access(from, address(range), service);
            wanted.add(access);
            SourceReachTufin.Said answer = tufin.said(access, entry);
            if (answer == null) unasked = true;
            else said.add(answer);
        }
        if (unasked) return unknown("not asked in Tufin");
        for (SourceReachTufin.Said answer : said) {
            if (answer.kind() == SourceReachTufin.Kind.NOT_KNOWN) {
                if (answer.unmatched().isEmpty()) return unknown(answer.why());
                String passes = answer.policies().isEmpty() ? "" : "; its path passes " + names(answer.policies());
                Finding found = unknown(answer.why() + passes + "; not tied to a stored policy: " + answer.unmatched()
                        .stream().map(n -> mask.firewall(n, null, null)).collect(Collectors.joining(", ")));
                return new Finding(found.kind(), found.policies(), found.by(), found.words(), true);
            }
        }
        var first = said.get(0);
        for (SourceReachTufin.Said answer : said) {
            if (answer.kind() == SourceReachTufin.Kind.TO_BE_CHECKED) {
                return new Finding(Kind.TO_BE_CHECKED, List.of(), By.TUFIN, TUFIN + answer.why());
            }
            if (answer.kind() != first.kind() || !Set.copyOf(answer.policies()).equals(Set.copyOf(first.policies()))) {
                return new Finding(Kind.TO_BE_CHECKED, List.of(), By.TUFIN,
                        TUFIN + "the destination networks are answered differently");
            }
        }
        if (first.kind() == SourceReachTufin.Kind.NOT_THROUGH_ENTRY) {
            return new Finding(Kind.NOT_THROUGH_ENTRY, List.of(), By.TUFIN, TUFIN + "does not pass the entry firewall");
        }
        return first.policies().isEmpty()
                ? new Finding(Kind.NO_OTHER, List.of(), By.TUFIN, TUFIN + "no other firewall")
                : new Finding(Kind.FIREWALLS, first.policies(), By.TUFIN, TUFIN + "passes " + names(first.policies()));
    }

    private static Finding unknown(String why) {
        return new Finding(Kind.NOT_KNOWN, List.of(), By.STORED, "not known: " + why);
    }

    private static List<String> others(String entry, String policy) {
        return policy.equals(entry) ? List.of() : List.of(policy);
    }

    private String name(String entry, String policy) {
        return policy.equals(entry) ? "the entry firewall" : labels.getOrDefault(policy, "a policy that is not stored");
    }

    private String names(List<String> policies) {
        return policies.stream().map(p -> labels.getOrDefault(p, "a policy that is not stored"))
                .collect(Collectors.joining(", "));
    }

    /** The table's one answer for all of the line; {@code null} when it names no one firewall and no switch. */
    private DcNetworkLookup.Resolution listed(Intervals addresses) {
        if (table == null || addresses.ranges().size() > SourceReachPaths.TABLE_RANGES) return null;
        DcNetworkLookup.Resolution first = null;
        for (long[] range : addresses.ranges()) {
            var found = table.resolve(new DcNetworkLookup.Range(range[0], range[1]));
            if (found.status() != DcNetworkLookup.Status.POLICY
                    && found.status() != DcNetworkLookup.Status.SWITCH_NO_FIREWALL) {
                return null;
            }
            if (first != null && (found.status() != first.status() || !Objects.equals(found.policyId(), first.policyId()))) {
                return null;
            }
            first = found;
        }
        return first;
    }

    private SourceReachPaths.TableCheck check(Intervals addresses, RouteFollower.Walk walk) {
        if (table == null || addresses.isEmpty()) return null;
        java.util.function.Function<Way, List<String>> last = way -> way.units().stream().filter(u -> !u.routingOnly())
                .reduce((first, second) -> second).map(u -> unitPolicies.getOrDefault(u.nodeId(), List.of()))
                .orElse(List.of());
        return SourceReachPaths.check(table, addresses, walk, (way, policy) -> last.apply(way).contains(policy),
                way -> !last.apply(way).isEmpty());
    }

    // ------------------------------------------------------------------ what is asked

    /** An address inside the network: not its first one where it has more than two. */
    static String address(long[] range) {
        return Intervals.addressText(range[1] - range[0] > 1 ? range[0] + 1 : range[0]);
    }

    /** The lowest TCP or UDP port the rule names; {@code null}: none. A rule of every service is asked as every service. */
    static String lowestService(List<String> services) {
        if (services.contains("any")) return "any";
        long best = Long.MAX_VALUE;
        String protocol = null;
        for (String text : services) {
            if (!text.startsWith("tcp/") && !text.startsWith("udp/")) continue;
            long port = Math.max(1, Long.parseLong(text.substring(4).split("-", 2)[0]));
            String of = text.substring(0, 3);
            if (port < best || port == best && "tcp".equals(of)) {
                best = port;
                protocol = of;
            }
        }
        return protocol == null ? null : protocol + ":" + best;
    }
}
