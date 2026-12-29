package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore.PairOutcome;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore.StoredPair;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathQueryService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The path check (PO 2026-12-15, parity plan section 3.4): the paths Tufin found for the pairs of a finished access path run
 * beside the paths Overwatch finds for them now. Overwatch owns the path and Tufin is a second opinion: nothing here asks
 * Tufin or a device, and no Tufin answer reaches the path query. Only outcomes are stored.
 */
public final class PathComparisonService {

    static final int LISTED = 50;
    static final List<String> NOT_COMPARED = List.of("L2_HOP_PLACEMENT", "L4_TRANSLATION");
    private static final Pattern SERVICE = Pattern.compile("(tcp|udp):([0-9]{1,5})");

    private final AccessPathStore runs;
    private final PathComparisonStore store;
    private final Function<PathQueryService.Request, PathQueryService.Outcome> query;
    private final Supplier<Optional<TopologyGraph>> topology;
    private final PathFirewallRules rules;
    private final Function<String, Optional<String>> hostnames;
    private final Function<Set<String>, Map<String, List<NextHopKnowledge.Holder>>> holders;
    private final AccessPathMasking masking;

    public PathComparisonService(AccessPathStore runs, PathComparisonStore store,
            Function<PathQueryService.Request, PathQueryService.Outcome> query, Supplier<Optional<TopologyGraph>> topology,
            PathFirewallRules rules, Function<String, Optional<String>> hostnames,
            Function<Set<String>, Map<String, List<NextHopKnowledge.Holder>>> holders, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips) {
        this.runs = Objects.requireNonNull(runs, "runs");
        this.store = Objects.requireNonNull(store, "store");
        this.query = Objects.requireNonNull(query, "query");
        this.topology = Objects.requireNonNull(topology, "topology");
        this.rules = Objects.requireNonNull(rules, "rules");
        this.hostnames = Objects.requireNonNull(hostnames, "hostnames");
        this.holders = Objects.requireNonNull(holders, "holders");
        this.masking = new AccessPathMasking(names, ips);
    }

    /** The Tufin runs that can be compared and the comparisons made so far. */
    Map<String, Object> list(boolean masked) {
        requireMaskers(masked);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("runs", store.finishedRuns(LISTED).stream().map(r -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("runId", r.runId());
            row.put("queryName", masked ? masking.queryName(r.queryName()) : r.queryName());
            row.put("state", r.state());
            row.put("finishedAt", text(r.finishedAt()));
            row.put("pairs", r.pairsTotal());
            row.put("pairsWithTufinAnswer", r.pairsAnswered());
            return row;
        }).toList());
        body.put("comparisons", store.comparisons(LISTED).stream().map(c -> {
            Map<String, Object> row = head(c);
            row.put("outcomes", outcomes(store.pairs(c.comparisonId()).stream().map(StoredPair::outcome).toList()));
            return row;
        }).toList());
        return body;
    }

    /** Compares every pair of a finished Tufin run, stores the outcomes and answers with them. */
    Map<String, Object> compare(String actor, String runId, boolean masked) {
        requireMaskers(masked);
        AccessPathStore.Run run = runs.run(runId).filter(r -> "TUFIN".equals(r.source()))
                .orElseThrow(() -> new AccessPathService.Refusal(404, "RUN_NOT_FOUND", "No such Tufin run."));
        if ("QUEUED".equals(run.state()) || "RUNNING".equals(run.state())) {
            throw new AccessPathService.Refusal(409, "RUN_NOT_FINISHED", "The Tufin run has not finished yet.");
        }
        List<AccessPathStore.Pair> pairs = runs.pairs(runId, 0, AccessPathInput.MAX_PAIRS);
        Function<TopologyGraph.Node, Map<String, String>> policyRules = rules.forRun();
        Computed computed = compute(pairs, policyRules);
        // A topology rebuild during the run changes every node id: the run is made once more on the new one.
        if (computed.changed()) computed = compute(pairs, policyRules);
        return comparison(store.save(actor, runId, computed.outcomes()), masked);
    }

    private record Computed(List<PairOutcome> outcomes, boolean changed) {
    }

    private Computed compute(List<AccessPathStore.Pair> pairs, Function<TopologyGraph.Node, Map<String, String>> policyRules) {
        TopologyGraph graph = topology.get().orElseThrow(() -> new AccessPathService.Refusal(409, "TOPOLOGY_NOT_BUILT",
                "The network topology is not built yet."));
        Map<String, PathComparator.Firewall> firewalls = PathComparator.firewalls(graph, policyRules);
        PathComparator.Correlation correlation = PathComparator.correlate(pairs, firewalls.values());
        Function<TopologyGraph.Node, Optional<PathFirewallRules.BoundPolicy>> policies = rules.boundForRun();
        Instant newest = firewalls.values().stream().map(PathComparator.Firewall::routesAt).filter(Objects::nonNull)
                .max(Instant::compareTo).orElse(null);
        List<PairOutcome> outcomes = new ArrayList<>();
        boolean changed = false;
        for (AccessPathStore.Pair pair : pairs) {
            if (!"DONE".equals(pair.state()) && !"FAILED".equals(pair.state())) {
                outcomes.add(PathComparator.notEvaluable(pair, PathComparator.TUFIN_NOT_ASKED));
                continue;
            }
            Matcher service = SERVICE.matcher(pair.service() == null ? "" : pair.service());
            if (!service.matches()) {
                outcomes.add(PathComparator.notEvaluable(pair, PathComparator.SERVICE_NOT_COMPARABLE));
                continue;
            }
            PathQueryService.Outcome answer;
            try {
                answer = query.apply(new PathQueryService.Request(pair.sourceIp(), pair.destinationIp(), service.group(1),
                        Integer.parseInt(service.group(2)), Optional.empty(), Optional.empty(), false));
            } catch (IllegalArgumentException notAPathQuestion) {
                outcomes.add(PathComparator.notEvaluable(pair, PathComparator.FLOW_NOT_QUERYABLE));
                continue;
            }
            if (!(answer instanceof PathQueryService.Computed found)
                    || !found.result().topologySnapshotId().equals(graph.snapshotId())) {
                changed = true;
                outcomes.add(PathComparator.notEvaluable(pair, PathComparator.TOPOLOGY_CHANGED));
                continue;
            }
            outcomes.add(PathComparator.compare(pair, found.result(), graph, firewalls, correlation, newest, policies));
        }
        return new Computed(outcomes, changed);
    }

    /** One stored comparison: the summary first, then what changed since the one before, then the pairs. */
    Map<String, Object> comparison(String comparisonId, boolean masked) {
        requireMaskers(masked);
        PathComparisonStore.Comparison comparison = store.comparison(comparisonId)
                .orElseThrow(() -> new AccessPathService.Refusal(404, "COMPARISON_NOT_FOUND", "No such comparison."));
        List<StoredPair> pairs = store.pairs(comparisonId);
        Map<String, Object> body = head(comparison);
        body.put("notCompared", NOT_COMPARED);
        List<PairOutcome> outcomes = pairs.stream().map(StoredPair::outcome).toList();
        Map<String, Object> summary = summary(outcomes);
        summary.put("whatToReadNext", whatToReadNext(outcomes, masked));
        summary.put("oldPolicies", oldPolicies(outcomes, comparison.createdAt(), masked));
        summary.put("startProblems", startProblems(pairs, masked));
        body.put("summary", summary);
        body.put("changes", store.previous(comparisonId).map(p -> changes(p, pairs, masked)).orElse(null));
        body.put("pairs", pairs.stream().map(p -> pairRow(p, masked)).toList());
        return body;
    }

    // ------------------------------------------------------------------ rows

    private static Map<String, Object> head(PathComparisonStore.Comparison c) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("comparisonId", c.comparisonId());
        row.put("runId", c.runId());
        row.put("createdAt", text(c.createdAt()));
        return row;
    }

    private static Map<String, Integer> outcomes(List<PairOutcome> pairs) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        PathComparator.OUTCOMES.forEach(o -> counts.put(o, 0));
        pairs.forEach(p -> counts.merge(p.outcome(), 1, Integer::sum));
        return counts;
    }

    private static int count(List<PairOutcome> pairs, Predicate<PairOutcome> of) {
        return (int) pairs.stream().filter(of).count();
    }

    private static Map<String, Object> share(int count, int of) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", count);
        out.put("of", of);
        return out;
    }

    static Map<String, Object> summary(List<PairOutcome> pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pairs", pairs.size());
        out.put("outcomes", outcomes(pairs));
        Map<String, Map<String, Integer>> reasons = new LinkedHashMap<>();
        PathComparator.OUTCOMES.forEach(o -> reasons.put(o, new TreeMap<>()));
        pairs.forEach(p -> reasons.get(p.outcome()).merge(p.reason(), 1, Integer::sum));
        reasons.values().removeIf(Map::isEmpty);
        out.put("reasons", reasons);
        out.put("ambiguousStart", ambiguousStart(pairs));
        int both = count(pairs, p -> p.overwatchDecided() && p.tufinDecided()
                && !PathComparator.NOT_EVALUABLE.equals(p.verdictLevel()));
        out.put("bothDecided", share(both, pairs.size()));
        out.put("sameVerdictWhereBothDecide",
                share(count(pairs, p -> PathComparator.MATCH.equals(p.verdictLevel())), both));
        out.put("overwatchDecided", share(count(pairs, PairOutcome::overwatchDecided), pairs.size()));
        // Never counted as plain: these decisions rest on a fabric without a route having been set aside. Only a
        // comparison where that happened carries the key.
        if (pairs.stream().anyMatch(PathComparisonService::assumed)) {
            out.put("decidedWithAnAssumption", share(count(pairs, p -> p.overwatchDecided() && assumed(p)),
                    count(pairs, PairOutcome::overwatchDecided)));
        }
        out.put("tufinDecided", share(count(pairs, PairOutcome::tufinDecided), pairs.size()));
        Map<String, Object> levels = new LinkedHashMap<>();
        levels.put("L1_HOP_SEQUENCE", level(pairs, PairOutcome::pathLevel, PairOutcome::pathReason));
        levels.put("L3_DECIDING_RULE", level(pairs, PairOutcome::ruleLevel, PairOutcome::ruleReason));
        levels.put("L5_VERDICT", level(pairs, PairOutcome::verdictLevel, p -> null));
        out.put("levels", levels);
        out.put("stoppedBeforeAnUnreadDevice", count(pairs, p -> "YES".equals(p.stopNextUnread())));
        out.put("tufinAnswersMoreThanADayOlderThanOurEvidence", count(pairs, PairOutcome::answerOld));
        return out;
    }

    /** The pairs with an ambiguous start and, separately, the ends of their start candidates' branches. */
    private static Map<String, Object> ambiguousStart(List<PairOutcome> pairs) {
        List<PathComparator.BranchEnd> ends = pairs.stream()
                .flatMap(p -> PathComparator.startCandidates(p).stream()).flatMap(c -> c.ends().stream()).toList();
        Map<String, Integer> byReason = new TreeMap<>();
        ends.forEach(e -> byReason.merge(e.reason(), 1, Integer::sum));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pairs", count(pairs, p -> !PathComparator.startCandidates(p).isEmpty()));
        out.put("branchEnds", ends.size());
        out.put("branchEndReasons", byReason);
        out.put("branchEndsBeforeAnUnreadDevice",
                (int) ends.stream().filter(e -> "YES".equals(e.nextHopIsUnreadDevice())).count());
        return out;
    }

    private static boolean assumed(PairOutcome pair) {
        return !PathComparator.setAsideFabrics(pair).isEmpty();
    }

    private static Map<String, Object> level(List<PairOutcome> pairs, Function<PairOutcome, String> outcome,
            Function<PairOutcome, String> reason) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String value : List.of(PathComparator.MATCH, PathComparator.MISMATCH, PathComparator.NOT_EVALUABLE)) {
            out.put(value, count(pairs, p -> value.equals(outcome.apply(p))));
        }
        Map<String, Integer> open = new TreeMap<>();
        pairs.stream().filter(p -> PathComparator.NOT_EVALUABLE.equals(outcome.apply(p)) && reason.apply(p) != null)
                .forEach(p -> open.merge(reason.apply(p), 1, Integer::sum));
        out.put("notEvaluableReasons", open);
        return out;
    }

    // ------------------------------------------------------------------ what keeps the pairs undecided

    private record NextKey(PathComparator.UnitRef unit, String address) {
    }

    /**
     * The pairs that stopped before an unread next hop, by the last unit and that address, most pairs first. A pair of a
     * comparison made before the next hop was kept is counted in {@code pairsNotRecorded}, never guessed.
     */
    private Map<String, Object> whatToReadNext(List<PairOutcome> pairs, boolean masked) {
        List<PairOutcome> stopped = pairs.stream().filter(p -> "YES".equals(p.stopNextUnread())).toList();
        TopologyGraph graph = stopped.isEmpty() ? null : topology.get().orElse(null);
        Map<NextKey, Integer> groups = new LinkedHashMap<>();
        int notRecorded = 0;
        for (PairOutcome pair : stopped) {
            var facts = PathComparator.stopFacts(pair).filter(f -> f.stopFacts().nextHopRef() != null);
            if (facts.isEmpty()) {
                notRecorded++;
                continue;
            }
            PathComparator.UnitRef unit = facts.get().unit();
            groups.merge(new NextKey(unit, address(graph, unit, facts.get().stopFacts().nextHopRef())), 1, Integer::sum);
        }
        Set<String> addresses = new LinkedHashSet<>();
        groups.keySet().stream().map(NextKey::address).filter(Objects::nonNull).forEach(addresses::add);
        Map<String, List<NextHopKnowledge.Holder>> held = addresses.isEmpty() ? Map.of() : holders.apply(addresses);
        List<Map<String, Object>> rows = new ArrayList<>();
        int behindUnread = 0;
        for (var group : groups.entrySet().stream()
                .sorted(Map.Entry.<NextKey, Integer>comparingByValue().reversed()).toList()) {
            String address = group.getKey().address();
            List<NextHopKnowledge.Holder> at = address == null ? List.of() : held.getOrDefault(address, List.of());
            List<Map<String, Object>> devices = at.stream().map(h -> holder(h, graph, masked)).toList();
            String known = address == null ? "ADDRESS_NOT_IN_STORED_ROUTES"
                    : at.size() > 1 ? "SEVERAL_DEVICES"
                    : at.size() == 1 ? "DEVICE"
                    : inKnownNetwork(graph, address) ? "KNOWN_NETWORK_NO_DEVICE" : "NOTHING_KNOWN";
            if (!devices.isEmpty() && devices.stream().noneMatch(d -> Boolean.TRUE.equals(d.get("routesRead")))) {
                behindUnread += group.getValue();
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("lastNode", unit(group.getKey().unit(), masked));
            row.put("nextHop", address == null || !masked ? address : masking.address(address));
            row.put("known", known);
            row.put("devices", devices);
            row.put("pairs", group.getValue());
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pairs", stopped.size());
        out.put("pairsNotRecorded", notRecorded);
        out.put("pairsBehindAnUnreadDevice", behindUnread);
        out.put("rows", rows);
        return out;
    }

    private Map<String, Object> holder(NextHopKnowledge.Holder holder, TopologyGraph graph, boolean masked) {
        boolean read = graph != null && graph.nodes().stream().anyMatch(n -> !n.routes().isEmpty()
                && n.members().stream().anyMatch(m -> m.deviceId().equals(holder.deviceId())));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("deviceId", holder.deviceId());
        out.put("name", name(holder.deviceId(), masked));
        out.put("vendor", holder.vendor());
        out.put("routesRead", read);
        out.put("notReadReason", read ? null : holder.notReadReason());
        out.put("lastJobReason", read ? null : holder.lastJobReason());
        return out;
    }

    /** The next hop among the routes the snapshot holds for this unit now, else {@code null}. */
    private static String address(TopologyGraph graph, PathComparator.UnitRef unit, String ref) {
        if (graph == null || unit == null || unit.deviceId() == null) return null;
        return graph.nodes().stream()
                .filter(n -> Objects.equals(n.context(), unit.context())
                        && n.members().stream().anyMatch(m -> m.deviceId().equals(unit.deviceId())))
                .flatMap(n -> n.routes().stream()).flatMap(r -> r.nextHop().stream())
                .filter(hop -> PathComparator.addressRef(hop).equals(ref)).findFirst().orElse(null);
    }

    private static boolean inKnownNetwork(TopologyGraph graph, String address) {
        return graph != null && Ipv4Prefix.parseHost(address).map(host -> graph.segments().stream()
                .anyMatch(s -> s.network().filter(n -> n.contains(host.host())).isPresent())).orElse(false);
    }

    private record PolicyKey(PathComparator.UnitRef unit, String policyId, String collectedAt, long limitSeconds,
            String cause) {
    }

    /** The bound policies that made pairs stale, most pairs first; the age is the one at the comparison. */
    private Map<String, Object> oldPolicies(List<PairOutcome> pairs, Instant comparedAt, boolean masked) {
        List<PairOutcome> stale = pairs.stream()
                .filter(p -> PathReasons.STALE_OR_OUT_OF_SYNC_POLICY.equals(p.reason())).toList();
        Map<PolicyKey, Integer> groups = new LinkedHashMap<>();
        int notRecorded = 0;
        for (PairOutcome pair : stale) {
            List<PathComparator.StalePolicy> found = PathComparator.stopFacts(pair)
                    .map(f -> f.stopFacts().stalePolicies()).orElse(List.of());
            if (found.isEmpty()) notRecorded++;
            found.stream().map(s -> new PolicyKey(s.unit(), s.policyId(), s.collectedAt(), s.limitSeconds(), s.cause()))
                    .distinct().forEach(key -> groups.merge(key, 1, Integer::sum));
        }
        List<Map<String, Object>> rows = groups.entrySet().stream()
                .sorted(Map.Entry.<PolicyKey, Integer>comparingByValue().reversed()).map(group -> {
                    PolicyKey key = group.getKey();
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("unit", unit(key.unit(), masked));
                    row.put("policyId", key.policyId());
                    row.put("cause", key.cause());
                    row.put("collectedAt", key.collectedAt());
                    row.put("ageSeconds", key.collectedAt() == null || comparedAt == null ? null
                            : Duration.between(Instant.parse(key.collectedAt()), comparedAt).toSeconds());
                    row.put("limitSeconds", key.limitSeconds());
                    row.put("pairs", group.getValue());
                    return row;
                }).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pairs", stale.size());
        out.put("pairsNotRecorded", notRecorded);
        out.put("rows", rows);
        return out;
    }

    /** A source network and why its pairs had no start or several. {@code network}: the address itself when none is known. */
    private record StartKey(String network, boolean known, String cause) {
    }

    private static final class StartGroup {
        private final Set<String> mapReasons = new TreeSet<>();
        private final Set<PathComparator.UnitRef> candidates = new LinkedHashSet<>();
        private int pairs;
    }

    /**
     * The pairs that never started, by source network and cause, most pairs first. The candidates of an ambiguous start are
     * every unit any of the group's pairs could start at; none is preferred.
     */
    private Map<String, Object> startProblems(List<StoredPair> pairs, boolean masked) {
        List<StoredPair> open = pairs.stream()
                .filter(p -> PathReasons.AMBIGUOUS_INGRESS.equals(p.outcome().reason())
                        || PathReasons.INGRESS_NOT_FOUND.equals(p.outcome().reason()))
                .toList();
        Map<StartKey, StartGroup> groups = new LinkedHashMap<>();
        int notRecorded = 0;
        for (StoredPair pair : open) {
            var facts = PathComparator.startFacts(pair.outcome());
            if (facts.isEmpty()) {
                notRecorded++;
                continue;
            }
            Integer length = facts.get().prefixLength();
            String network = length == null ? pair.sourceIp() : Ipv4Prefix.parseHost(pair.sourceIp())
                    .map(h -> new Ipv4Prefix(h.host(), length).toString()).orElse(pair.sourceIp());
            StartGroup group = groups.computeIfAbsent(new StartKey(network, length != null, facts.get().cause()),
                    k -> new StartGroup());
            group.mapReasons.addAll(facts.get().mapReasons());
            PathComparator.startCandidates(pair.outcome()).stream().map(PathComparator.StartCandidate::unit)
                    .filter(Objects::nonNull).forEach(group.candidates::add);
            group.pairs++;
        }
        List<Map<String, Object>> rows = groups.entrySet().stream()
                .sorted(Comparator.comparingInt((Map.Entry<StartKey, StartGroup> e) -> e.getValue().pairs).reversed())
                .map(e -> {
                    StartKey key = e.getKey();
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("sourceNetwork", !masked ? key.network()
                            : key.known() ? masking.network(key.network()) : masking.address(key.network()));
                    row.put("networkKnown", key.known());
                    row.put("cause", key.cause());
                    row.put("mapReasons", List.copyOf(e.getValue().mapReasons));
                    row.put("candidates", e.getValue().candidates.stream().map(c -> unit(c, masked)).toList());
                    row.put("pairs", e.getValue().pairs);
                    return row;
                }).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pairs", open.size());
        out.put("pairsNotRecorded", notRecorded);
        out.put("rows", rows);
        return out;
    }

    /** A pair is the same pair in two comparisons by its source, destination and service, whichever Tufin run it came from. */
    private Map<String, Object> changes(PathComparisonStore.Comparison previous, List<StoredPair> now, boolean masked) {
        // A run may hold the same flow on two lines: they are matched in pair order.
        Map<List<String>, Deque<StoredPair>> before = new LinkedHashMap<>();
        store.pairs(previous.comparisonId())
                .forEach(p -> before.computeIfAbsent(flow(p), k -> new ArrayDeque<>()).add(p));
        List<Map<String, Object>> changed = new ArrayList<>();
        int added = 0;
        int lost = 0;
        for (StoredPair pair : now) {
            Deque<StoredPair> same = before.get(flow(pair));
            StoredPair old = same == null ? null : same.poll();
            if (old == null) {
                added++;
                continue;
            }
            PairOutcome was = old.outcome();
            PairOutcome is = pair.outcome();
            if (was.outcome().equals(is.outcome()) && was.reason().equals(is.reason())
                    && was.pathLevel().equals(is.pathLevel()) && was.ruleLevel().equals(is.ruleLevel())
                    && was.verdictLevel().equals(is.verdictLevel())) {
                continue;
            }
            if (PathComparator.MATCH.equals(was.outcome()) && PathComparator.MISMATCH.equals(is.outcome())) lost++;
            Map<String, Object> row = flowRow(pair, masked);
            row.put("was", Map.of("outcome", was.outcome(), "reason", was.reason()));
            row.put("is", Map.of("outcome", is.outcome(), "reason", is.reason()));
            changed.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("since", head(previous));
        out.put("changedPairs", changed.size());
        out.put("matchToMismatch", lost);
        out.put("pairsNotInTheEarlierOne", added);
        out.put("earlierPairsNotInThisOne", before.values().stream().mapToInt(Collection::size).sum());
        out.put("changed", changed);
        return out;
    }

    private static List<String> flow(StoredPair pair) {
        return List.of(pair.sourceIp(), pair.destinationIp(), Objects.toString(pair.service(), ""));
    }

    private Map<String, Object> flowRow(StoredPair pair, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("pairNo", pair.outcome().pairNo());
        row.put("source", masked ? masking.address(pair.sourceIp()) : pair.sourceIp());
        row.put("destination", masked ? masking.address(pair.destinationIp()) : pair.destinationIp());
        row.put("service", pair.service());
        return row;
    }

    private Map<String, Object> pairRow(StoredPair pair, boolean masked) {
        PairOutcome o = pair.outcome();
        Map<String, Object> row = flowRow(pair, masked);
        row.put("outcome", o.outcome());
        row.put("reason", o.reason());
        row.put("overwatchVerdict", o.overwatchVerdict());
        row.put("tufinVerdict", o.tufinVerdict());
        row.put("levels", Map.of("L1", o.pathLevel(), "L3", o.ruleLevel(), "L5", o.verdictLevel()));
        row.put("L1Reason", o.pathReason());
        row.put("L3Reason", o.ruleReason());
        Map<String, Object> stopped = null;
        if (o.stopNextUnread() != null) {
            stopped = new LinkedHashMap<>();
            Map<String, Object> node = o.stopNodeKind() == null ? null : unit(
                    new PathComparator.UnitRef(o.stopNodeKind(), o.stopDeviceId(), o.stopContext()), masked);
            // A switch or a fabric is named by lastNode only: it is never a firewall.
            boolean firewall = o.stopNodeKind() == null || PathComparator.FIREWALL.equals(o.stopNodeKind());
            stopped.put("lastFirewall", firewall ? name(o.stopDeviceId(), masked) : null);
            stopped.put("lastNode", node);
            stopped.put("context", o.stopContext());
            stopped.put("nextHopIsUnreadDevice", o.stopNextUnread());
        }
        row.put("stoppedAt", stopped);
        List<PathComparator.StartCandidate> candidates = PathComparator.startCandidates(o);
        row.put("startCandidates", candidates.isEmpty() ? null
                : candidates.stream().map(c -> candidate(c, masked)).toList());
        if (assumed(o)) {
            row.put("decidedWithAnAssumption", o.overwatchDecided());
            row.put("assumption", Map.of("code", PathReasons.INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE,
                    "setAside", PathComparator.setAsideFabrics(o).stream().map(c -> unit(c.unit(), masked)).toList()));
        }
        row.put("tufinAnswerOld", o.answerOld());
        row.put("tufinLeftOutIdentityRules", o.userRulesLeftOut());
        return row;
    }

    private String name(String deviceId, boolean masked) {
        String name = deviceId == null ? null : hostnames.apply(deviceId).orElse(null);
        return masked ? masking.device(name) : name;
    }

    /** A firewall, switch, fabric or load balancer: its kind, opaque device id and name. */
    private Map<String, Object> unit(PathComparator.UnitRef unit, boolean masked) {
        if (unit == null) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", unit.kind());
        out.put("deviceId", unit.deviceId());
        out.put("name", name(unit.deviceId(), masked));
        out.put("context", unit.context());
        return out;
    }

    private Map<String, Object> candidate(PathComparator.StartCandidate candidate, boolean masked) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodeId", candidate.nodeId());
        out.put("start", unit(candidate.unit(), masked));
        out.put("ends", candidate.ends().stream().map(e -> {
            Map<String, Object> end = new LinkedHashMap<>();
            end.put("verdict", e.verdict());
            end.put("reason", e.reason());
            end.put("at", unit(e.at(), masked));
            end.put("nextHopIsUnreadDevice", e.nextHopIsUnreadDevice());
            return end;
        }).toList());
        return out;
    }

    private static String text(Instant at) {
        return at == null ? null : at.toString();
    }

    private void requireMaskers(boolean masked) {
        if (masked && !masking.available()) {
            throw new AccessPathService.Refusal(503, "MASKING_UNAVAILABLE", "The masked view is not available.");
        }
    }
}
