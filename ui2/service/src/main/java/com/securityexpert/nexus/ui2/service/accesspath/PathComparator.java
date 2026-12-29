package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEvaluator;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore.PairOutcome;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathPolicyBinder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.StartGaps;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * Compares one stored Tufin answer with the Overwatch path of the same source, destination and service, at the levels of
 * PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md section 3.4: L1 the firewalls crossed in order, L3 the deciding rule
 * per firewall, L5 the verdict. L2 (interfaces) and L4 (translation) are not compared. Pure: no I/O, no clock, no state.
 *
 * <ul>
 *   <li>An Overwatch UNKNOWN is never a mismatch: the pair is {@code OVERWATCH_UNDECIDED}.</li>
 *   <li>A firewall of Tufin is one of Overwatch only by {@link TufinFirewallTie}, when the policy of exactly that
 *       Overwatch firewall holds its rules. A device name is never compared. Tufin stores no interface address, so shared
 *       rules are the only proof.</li>
 *   <li>A UID that is not in UUID form and differs only in braces or letter case is reported, not treated as equal.</li>
 * </ul>
 */
final class PathComparator {

    static final String MATCH = "MATCH";
    static final String MISMATCH = "MISMATCH";
    static final String NOT_EVALUABLE = "NOT_EVALUABLE";
    static final String OVERWATCH_UNDECIDED = "OVERWATCH_UNDECIDED";
    static final String TUFIN_UNDECIDED = "TUFIN_UNDECIDED";
    static final List<String> OUTCOMES = List.of(MATCH, MISMATCH, OVERWATCH_UNDECIDED, TUFIN_UNDECIDED, NOT_EVALUABLE);

    // ---- reasons of a pair ---------------------------------------------------------------------------------------
    static final String ALL_LEVELS_MATCH = "ALL_COMPARED_LEVELS_MATCH";
    static final String VERDICT_MATCHES_LEVELS_OPEN = "VERDICT_MATCHES_SOME_LEVELS_NOT_EVALUABLE";
    static final String VERDICT_DIFFERS = "VERDICT_DIFFERS";
    static final String HOP_SEQUENCE_DIFFERS = "HOP_SEQUENCE_DIFFERS";
    static final String RULE_DIFFERS = "DECIDING_RULE_DIFFERS";
    static final String ACTION_DIFFERS = "RULE_ACTION_DIFFERS";
    static final String SERVICE_NOT_COMPARABLE = "SERVICE_ANY_NOT_COMPARABLE";
    static final String FLOW_NOT_QUERYABLE = "FLOW_NOT_QUERYABLE";
    static final String TUFIN_NOT_ASKED = "TUFIN_NOT_ASKED";
    static final String TOPOLOGY_CHANGED = "TOPOLOGY_CHANGED_DURING_RUN";
    static final String TUFIN_READ_FAILED = "TUFIN_READ_FAILED";
    static final String TUFIN_PATH_INCOMPLETE = "TUFIN_PATH_INCOMPLETE";
    static final String TUFIN_NO_ROUTE = "TUFIN_NO_ROUTE";
    static final String TUFIN_VERDICT_UNKNOWN = "TUFIN_VERDICT_UNKNOWN";
    static final String TUFIN_DETAIL_UNREADABLE = "TUFIN_ANSWER_NOT_READABLE";

    // ---- reasons of a level --------------------------------------------------------------------------------------
    static final String FIREWALL_NO_RULE_UID = "FIREWALL_HAS_NO_RULE_UID";
    static final String FIREWALL_NOT_IN_OVERWATCH = "FIREWALL_NOT_CORRELATED";
    static final String FIREWALL_SEVERAL = "FIREWALL_SEVERAL_CANDIDATES";
    static final String RULE_UID_FORM = "RULE_UID_FORM_DIFFERS";
    static final String OVERWATCH_RULE_NOT_KNOWN = "OVERWATCH_RULE_NOT_KNOWN";
    static final String TUFIN_NO_DECIDING_RULE = "TUFIN_NO_DECIDING_RULE";
    static final String NO_COMMON_FIREWALL = "NO_FIREWALL_TO_COMPARE";
    static final String PAIR_NOT_COMPARED = "PAIR_NOT_COMPARED";

    static final Duration OLD_AFTER = Duration.ofDays(1);

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private PathComparator() {
    }

    /**
     * A firewall of Overwatch: a cluster or a device in one context. {@code ruleKeyByRuleId}: of the policy it is bound to,
     * what Tufin's rows are compared with (the rule UID; for Palo Alto the rule name);
     * {@code routesAt}: the newest inventory read of its members ({@code null}: none).
     */
    record Firewall(String key, boolean cluster, String deviceId, String context, boolean paloAlto,
            Map<String, String> ruleKeyByRuleId, Instant routesAt) {
        TufinFirewallTie.Rules rules() {
            Set<String> keys = Set.copyOf(ruleKeyByRuleId.values());
            return TufinFirewallTie.Rules.of(paloAlto, paloAlto ? Set.of() : keys, paloAlto ? keys : Set.of());
        }
    }

    /** The Overwatch firewalls of one topology snapshot by node id; the routing instances of one firewall share one value. */
    static Map<String, Firewall> firewalls(TopologyGraph graph, Function<TopologyGraph.Node, Map<String, String>> rules) {
        Map<String, Firewall> byKey = new LinkedHashMap<>();
        Map<String, String> keyByNode = new LinkedHashMap<>();
        for (TopologyGraph.Node node : graph.nodes()) {
            // A switch, fabric or load balancer is not a firewall: it has no policy, and Tufin's route lists firewalls only.
            if (node.kind() == TopologyGraph.NodeKind.CLOUD || node.kind().routingOnly()
                    || node.members().isEmpty()) continue;
            List<String> members = node.members().stream().map(TopologyGraph.Member::deviceId).sorted().toList();
            String key = node.clusterMemberRef().map(ref -> "c:" + ref).orElseGet(() -> "d:" + members.get(0)) + "|"
                    + node.context();
            keyByNode.put(node.nodeId(), key);
            Instant routesAt = node.members().stream().flatMap(m -> m.collectedAt().stream()).max(Instant::compareTo)
                    .orElse(null);
            Firewall found = new Firewall(key, node.clusterMemberRef().isPresent(),
                    node.activeMemberDeviceId().orElse(members.get(0)), node.context(),
                    TopologyInput.VENDOR_PALO_ALTO.equals(node.vendor()), rules.apply(node), routesAt);
            byKey.merge(key, found, (a, b) -> {
                Map<String, String> both = new LinkedHashMap<>(a.ruleKeyByRuleId());
                both.putAll(b.ruleKeyByRuleId());
                return new Firewall(a.key(), a.cluster() || b.cluster(), a.deviceId(), a.context(), a.paloAlto(), both,
                        newest(a.routesAt(), b.routesAt()));
            });
        }
        Map<String, Firewall> out = new LinkedHashMap<>();
        keyByNode.forEach((node, key) -> out.put(node, byKey.get(key)));
        return out;
    }

    // ------------------------------------------------------------------ the Tufin answer

    record Passed(String name, boolean mandatory) {
    }

    /** The firewalls of each route of a Tufin answer, in hop order. {@code null} from {@link #answer}: not readable. */
    record TufinAnswer(List<List<Passed>> routes, boolean incomplete) {
    }

    static TufinAnswer answer(String detailJson) {
        if (detailJson == null) return null;
        JsonNode root;
        try {
            root = MAPPER.readTree(detailJson);
        } catch (IOException unreadable) {
            return null;
        }
        if (root == null || !root.path("routes").isArray()) return null;
        List<List<Passed>> routes = new ArrayList<>();
        for (JsonNode route : root.path("routes")) {
            Map<String, Boolean> mandatory = new LinkedHashMap<>();
            for (JsonNode firewall : route.path("firewalls")) {
                mandatory.put(firewall.path("name").asText(), firewall.path("mandatory").asBoolean());
            }
            List<Passed> passed = new ArrayList<>();
            for (JsonNode hop : route.path("hops")) {
                String name = hop.path("name").asText();
                if (mandatory.containsKey(name)) passed.add(new Passed(name, mandatory.get(name)));
            }
            routes.add(passed);
        }
        return new TufinAnswer(routes, root.path("pathIncomplete").asBoolean());
    }

    // ------------------------------------------------------------------ which firewall is which

    record Correlation(Map<String, String> keyByName, Map<String, String> reasonByName) {
        String reason(String name) {
            return reasonByName.getOrDefault(name, FIREWALL_NOT_IN_OVERWATCH);
        }
    }

    /** Over every pair of the run: each Tufin firewall name is one Overwatch firewall, or a reason why it is none. */
    static Correlation correlate(List<AccessPathStore.Pair> pairs, Collection<Firewall> firewalls) {
        List<List<Passed>> routes = new ArrayList<>();
        for (AccessPathStore.Pair pair : pairs) {
            TufinAnswer answer = answer(pair.detailJson());
            if (answer != null) routes.addAll(answer.routes());
        }
        Map<String, Firewall> byKey = new LinkedHashMap<>();
        firewalls.forEach(f -> byKey.put(f.key(), f));
        Map<String, String> keyByName = new LinkedHashMap<>();
        Map<String, String> reasonByName = new LinkedHashMap<>();
        TufinFirewallTie.named(pairs).forEach((name, of) -> {
            if (of.empty()) {
                reasonByName.put(name, FIREWALL_NO_RULE_UID);
                return;
            }
            List<Firewall> holders = byKey.values().stream().filter(f -> f.rules().holds(of)).toList();
            if (holders.size() == 1) {
                keyByName.put(name, holders.get(0).key());
            } else if (holders.size() > 1) {
                reasonByName.put(name, FIREWALL_SEVERAL);
            } else {
                boolean otherForm = !of.paloAlto() && byKey.values().stream().filter(f -> !f.paloAlto())
                        .anyMatch(f -> forms(f.rules().uids()).containsAll(forms(of.uids())));
                reasonByName.put(name, otherForm ? RULE_UID_FORM : FIREWALL_NOT_IN_OVERWATCH);
            }
        });
        // Several Tufin names on one Overwatch firewall are its cluster members only when Tufin itself shows them as
        // alternatives of one route; otherwise two firewalls that share a policy could be taken for one.
        Map<String, List<String>> namesByKey = new LinkedHashMap<>();
        keyByName.forEach((name, key) -> namesByKey.computeIfAbsent(key, k -> new ArrayList<>()).add(name));
        namesByKey.forEach((key, names) -> {
            if (names.size() > 1 && !(byKey.get(key).cluster() && alternatives(names, routes))) {
                names.forEach(name -> {
                    keyByName.remove(name);
                    reasonByName.put(name, FIREWALL_SEVERAL);
                });
            }
        });
        return new Correlation(keyByName, reasonByName);
    }

    private static boolean alternatives(List<String> names, List<List<Passed>> routes) {
        for (int i = 0; i < names.size(); i++) {
            for (int j = i + 1; j < names.size(); j++) {
                boolean together = false;
                for (List<Passed> route : routes) {
                    Boolean first = mandatory(route, names.get(i));
                    Boolean second = mandatory(route, names.get(j));
                    if (first == null || second == null) continue;
                    if (first || second) return false;
                    together = true;
                }
                if (!together) return false;
            }
        }
        return true;
    }

    private static Boolean mandatory(List<Passed> route, String name) {
        return route.stream().filter(p -> p.name().equals(name)).map(Passed::mandatory).findFirst().orElse(null);
    }

    private static Set<String> forms(Set<Object> uids) {
        Set<String> out = new LinkedHashSet<>();
        uids.forEach(u -> out.add(form(u.toString())));
        return out;
    }

    /** Only to say why two UIDs are not equal; never to treat them as equal. */
    private static String form(String uid) {
        return uid.replace("{", "").replace("}", "").toLowerCase(Locale.ROOT);
    }

    // ------------------------------------------------------------------ one pair

    /** A pair that no path query was asked for. */
    static PairOutcome notEvaluable(AccessPathStore.Pair pair, String reason) {
        Tufin tufin = tufin(pair, answer(pair.detailJson()));
        return new PairOutcome(pair.pairNo(), NOT_EVALUABLE, reason, NOT_EVALUABLE, PAIR_NOT_COMPARED, NOT_EVALUABLE,
                PAIR_NOT_COMPARED, NOT_EVALUABLE, null, pair.verdict(), false, tufin.verdict() != null, null, null, null, false,
                pair.excludedUserRules() > 0, null, null);
    }

    /** Tufin's side of one pair: the decided verdict ({@code ALLOWED} or {@code DENIED}), else why there is none. */
    private record Tufin(String verdict, String reason) {
    }

    private static Tufin tufin(AccessPathStore.Pair pair, TufinAnswer answer) {
        if ("FAILED".equals(pair.state())) return new Tufin(null, TUFIN_READ_FAILED);
        if (answer == null) return new Tufin(null, TUFIN_DETAIL_UNREADABLE);
        if (answer.incomplete()) return new Tufin(null, TUFIN_PATH_INCOMPLETE);
        return switch (pair.verdict() == null ? "" : pair.verdict()) {
            case "BLOCKED" -> new Tufin(PathReasons.DENIED, null);
            case "OPEN_ROUTE" -> new Tufin(PathReasons.ALLOWED, null);
            case "NO_ROUTE" -> new Tufin(null, TUFIN_NO_ROUTE);
            default -> new Tufin(null, TUFIN_VERDICT_UNKNOWN);
        };
    }

    private record Level(String outcome, String reason) {
        private static final Level MATCHED = new Level(MATCH, null);

        private static Level open(String reason) {
            return new Level(NOT_EVALUABLE, reason);
        }
    }

    /**
     * {@code byNode}: the firewalls of the snapshot the result was computed on; {@code newestEvidence}: the newest inventory
     * read of the whole estate, used when the walk has no hop. {@code graph}: the snapshot itself, for the start candidates.
     * {@code policies}: the policy a node is bound to, to say which old policy kept a pair undecided.
     */
    static PairOutcome compare(AccessPathStore.Pair pair, PathResult result, TopologyGraph graph,
            Map<String, Firewall> byNode, Correlation correlation, Instant newestEvidence,
            Function<TopologyGraph.Node, Optional<PathFirewallRules.BoundPolicy>> policies) {
        TufinAnswer answer = answer(pair.detailJson());
        Tufin tufin = tufin(pair, answer);
        boolean ours = PathReasons.ALLOWED.equals(result.verdict()) || PathReasons.DENIED.equals(result.verdict());
        boolean theirs = tufin.verdict() != null;
        boolean old = old(pair.readAt(), result, byNode, newestEvidence);
        // An ambiguous start: every candidate's end is named and none of them speaks for the pair.
        boolean ambiguous = !ours && PathReasons.AMBIGUOUS_INGRESS.equals(result.reason());
        Stop stop = ours || ambiguous ? Stop.NONE : stop(result, byNode);
        Level path = Level.open(PAIR_NOT_COMPARED);
        Level rule = Level.open(PAIR_NOT_COMPARED);
        Level verdict = Level.open(PAIR_NOT_COMPARED);
        String outcome;
        String reason;
        if (!ours) {
            outcome = OVERWATCH_UNDECIDED;
            reason = ambiguous ? PathReasons.AMBIGUOUS_INGRESS : stop.reason();
        } else if (!theirs) {
            outcome = TUFIN_UNDECIDED;
            reason = tufin.reason();
        } else {
            verdict = tufin.verdict().equals(result.verdict()) ? Level.MATCHED : new Level(MISMATCH, VERDICT_DIFFERS);
            path = path(answer, result, byNode, correlation);
            rule = rules(pair, answer, result, byNode, correlation);
            if (MISMATCH.equals(verdict.outcome())) {
                outcome = MISMATCH;
                reason = VERDICT_DIFFERS;
            } else if (MISMATCH.equals(path.outcome())) {
                outcome = MISMATCH;
                reason = path.reason();
            } else if (MISMATCH.equals(rule.outcome())) {
                outcome = MISMATCH;
                reason = rule.reason();
            } else {
                outcome = MATCH;
                reason = MATCH.equals(path.outcome()) && MATCH.equals(rule.outcome()) ? ALL_LEVELS_MATCH
                        : VERDICT_MATCHES_LEVELS_OPEN;
            }
        }
        return new PairOutcome(pair.pairNo(), outcome, reason, path.outcome(), path.reason(), rule.outcome(), rule.reason(),
                verdict.outcome(), result.verdict(), pair.verdict(), ours, theirs, stop.deviceId(), stop.context(),
                stop.nextUnread(), old, pair.excludedUserRules() > 0, stop.kind(),
                startJson(ambiguous ? candidates(result, graph, byNode) : List.of(), setAside(result, graph),
                        stopFacts(reason, stop, result, graph, byNode, policies),
                        startFacts(reason, pair.sourceIp(), graph)));
    }

    private static String startJson(List<StartCandidate> ambiguous, List<StartCandidate> setAside,
            Optional<StartCandidate> facts, Optional<StartCandidate> start) {
        List<StartCandidate> all = new ArrayList<>(ambiguous);
        all.addAll(setAside);
        facts.ifPresent(all::add);
        start.ifPresent(all::add);
        return all.isEmpty() ? null : json(all);
    }

    /** The fabrics the answer set aside, at the start or for the reply: the assumption this pair's answer rests on. */
    private static List<StartCandidate> setAside(PathResult result, TopologyGraph graph) {
        List<PathResult.SetAside> found = new ArrayList<>(result.ingress().setAside());
        result.branches().forEach(b -> found.addAll(b.returnPath().setAside()));
        Map<String, StartCandidate> out = new LinkedHashMap<>();
        for (PathResult.SetAside fabric : found) {
            out.put(fabric.nodeId(), new StartCandidate(fabric.nodeId(), new UnitRef(FABRIC, fabric.unit().deviceId(),
                    graph.node(fabric.nodeId()).map(TopologyGraph.Node::context).orElse(null)), List.of(), true, null, null));
        }
        return List.copyOf(out.values());
    }

    // ---- L1 -----------------------------------------------------------------------------------------------------

    private record Crossed(String key, boolean mandatory) {
    }

    private static Level path(TufinAnswer answer, PathResult result, Map<String, Firewall> byNode, Correlation correlation) {
        if (answer.routes().isEmpty()) return Level.open(TUFIN_NO_ROUTE);
        if (result.branches().isEmpty()) return Level.open(NO_COMMON_FIREWALL);
        List<List<Crossed>> theirs = new ArrayList<>();
        for (List<Passed> route : answer.routes()) {
            List<Crossed> crossed = new ArrayList<>();
            for (Passed passed : route) {
                String key = correlation.keyByName().get(passed.name());
                if (key == null) return Level.open(correlation.reason(passed.name()));
                int last = crossed.size() - 1;
                if (last >= 0 && crossed.get(last).key().equals(key)) {
                    crossed.set(last, new Crossed(key, crossed.get(last).mandatory() || passed.mandatory()));
                } else {
                    crossed.add(new Crossed(key, passed.mandatory()));
                }
            }
            theirs.add(crossed);
        }
        for (List<Crossed> route : theirs) {
            boolean followed = result.branches().stream().anyMatch(branch -> follows(sequence(branch, byNode), route,
                    PathReasons.BLOCKED.equals(branch.termination())));
            if (!followed) return new Level(MISMATCH, HOP_SEQUENCE_DIFFERS);
        }
        return Level.MATCHED;
    }

    private static List<String> sequence(PathResult.Branch branch, Map<String, Firewall> byNode) {
        List<String> out = new ArrayList<>();
        for (PathResult.Hop hop : branch.hops()) {
            if (hop.routingUnit().isPresent()) continue; // Tufin's route lists firewalls only
            Firewall firewall = byNode.get(hop.nodeId());
            String key = firewall == null ? hop.nodeId() : firewall.key();
            if (out.isEmpty() || !out.get(out.size() - 1).equals(key)) out.add(key);
        }
        return out;
    }

    /**
     * True when the branch is this route: every firewall of the branch in the route's order and no mandatory one of the route
     * left out. A blocked branch ends at its blocking firewall, so what Tufin lists behind it is not expected.
     */
    private static boolean follows(List<String> ours, List<Crossed> route, boolean blocked) {
        int next = 0;
        for (String key : ours) {
            int at = next;
            while (at < route.size() && !route.get(at).key().equals(key)) {
                if (route.get(at).mandatory()) return false;
                at++;
            }
            if (at == route.size()) return false;
            next = at + 1;
        }
        return blocked || route.subList(next, route.size()).stream().noneMatch(Crossed::mandatory);
    }

    // ---- L3 -----------------------------------------------------------------------------------------------------

    /** {@code key}: the rule UID, for Palo Alto the rule name; empty when Tufin gave none. */
    private record Decider(String key, boolean permits) {
    }

    /** The last rule reached in each list of a firewall, when it takes all of the traffic asked about. */
    private static List<Decider> deciders(AccessPathStore.Pair pair, Set<String> names, boolean paloAlto) {
        Map<List<String>, AccessPathStore.RuleRow> last = new LinkedHashMap<>();
        for (AccessPathStore.RuleRow row : pair.rules()) {
            if (names.contains(row.firewall())) {
                last.put(List.of(row.firewall(), Objects.toString(row.listName(), "")), row);
            }
        }
        List<Decider> out = new ArrayList<>();
        for (AccessPathStore.RuleRow row : last.values()) {
            boolean permits = "PERMITS".equals(row.note()) || "PERMITS_ALL".equals(row.note());
            if ((permits || "BLOCKS_REMAINING".equals(row.note())) && anyApplication(row.applicationsJson())) {
                String key = paloAlto ? row.ruleName() : row.ruleUid();
                out.add(new Decider(key == null ? "" : key, permits));
            }
        }
        return out;
    }

    private static boolean anyApplication(String applicationsJson) {
        try {
            List<String> names = new ArrayList<>();
            MAPPER.readTree(applicationsJson == null ? "[]" : applicationsJson).forEach(a -> names.add(a.path("name").asText()));
            return AccessPathEvaluator.isAll(names);
        } catch (IOException unreadable) {
            return false;
        }
    }

    private static Level rules(AccessPathStore.Pair pair, TufinAnswer answer, PathResult result,
            Map<String, Firewall> byNode, Correlation correlation) {
        String open = null;
        for (List<Passed> route : answer.routes()) {
            for (Passed passed : route) {
                if (open == null && !correlation.keyByName().containsKey(passed.name())) {
                    open = correlation.reason(passed.name());
                }
            }
        }
        int compared = 0;
        boolean tiedByName = false;
        for (PathResult.Branch branch : result.branches()) {
            for (PathResult.Hop hop : branch.hops()) {
                Firewall firewall = byNode.get(hop.nodeId());
                if (firewall == null) continue;
                Set<String> names = new LinkedHashSet<>();
                correlation.keyByName().forEach((name, key) -> {
                    if (key.equals(firewall.key()) && answer.routes().stream()
                            .anyMatch(r -> mandatory(r, name) != null)) {
                        names.add(name);
                    }
                });
                if (names.isEmpty()) continue;
                Level level = rule(hop, firewall, deciders(pair, names, firewall.paloAlto()));
                if (MISMATCH.equals(level.outcome())) return level;
                if (MATCH.equals(level.outcome())) {
                    compared++;
                    tiedByName |= hop.notes().contains(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME);
                }
                else if (open == null) open = level.reason();
            }
        }
        if (open != null) return Level.open(open);
        if (compared == 0) return Level.open(NO_COMMON_FIREWALL);
        // A matched level names no reason, except that one of its policies was tied by a virtual system's name.
        return tiedByName ? new Level(MATCH, PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME) : Level.MATCHED;
    }

    private static Level rule(PathResult.Hop hop, Firewall firewall, List<Decider> theirs) {
        Optional<PathResult.Security> security = hop.security();
        String ours = security.flatMap(PathResult.Security::decidingRule).map(r -> r.get("ruleId"))
                .map(id -> firewall.ruleKeyByRuleId().get(String.valueOf(id))).orElse(null);
        if (ours == null) return Level.open(OVERWATCH_RULE_NOT_KNOWN);
        if (theirs.isEmpty()) return Level.open(TUFIN_NO_DECIDING_RULE);
        boolean permits = PathReasons.ALLOWED.equals(security.get().verdict());
        boolean paloAlto = firewall.paloAlto();
        List<Decider> same = theirs.stream().filter(d -> paloAlto ? d.key().equals(ours)
                : TufinFirewallTie.uid(d.key()).equals(TufinFirewallTie.uid(ours))).toList();
        if (!same.isEmpty()) {
            return same.stream().anyMatch(d -> d.permits() == permits) ? Level.MATCHED : new Level(MISMATCH, ACTION_DIFFERS);
        }
        if (theirs.stream().anyMatch(d -> d.key().isEmpty())) return Level.open(FIREWALL_NO_RULE_UID);
        if (!paloAlto && theirs.stream().anyMatch(d -> form(d.key()).equals(form(ours)))) return Level.open(RULE_UID_FORM);
        return new Level(MISMATCH, RULE_DIFFERS);
    }

    // ---- where the Overwatch walk stopped -----------------------------------------------------------------------

    static final String FIREWALL = "FIREWALL";
    static final String SWITCH = "SWITCH";
    static final String FABRIC = "FABRIC";
    static final String LOAD_BALANCER = "LOAD_BALANCER";
    /** A start candidate the walk did not trace: there is no branch to say where it ends. */
    static final String NOT_TRACED = "NOT_TRACED";

    /** {@code nextUnread}: {@code YES} when the route goes on to an address no enrolled and read device holds. */
    private record Stop(String reason, String deviceId, String context, String kind, String nextUnread, UnitRef unit,
            String nextHop) {
        private static final Stop NONE = new Stop(null, null, null, null, null, null, null);
    }

    /** A unit of the snapshot by what is stored of it: its kind and opaque device id, never a name. */
    record UnitRef(String kind, String deviceId, String context) {
    }

    /** Where one branch of a start candidate ends; {@code at} is {@code null} when the branch has no hop. */
    record BranchEnd(String verdict, String reason, UnitRef at, String nextHopIsUnreadDevice) {
    }

    /**
     * {@code setAside}: a fabric without a route that was not taken as a start (PO 2026-12-26); it has no ends. Stored only
     * when true, so a comparison without the assumption is stored as before.
     */
    record StartCandidate(String nodeId, UnitRef unit, List<BranchEnd> ends,
            @JsonInclude(JsonInclude.Include.NON_DEFAULT) boolean setAside,
            @JsonInclude(JsonInclude.Include.NON_NULL) StopFacts stopFacts,
            @JsonInclude(JsonInclude.Include.NON_NULL) StartFacts startFacts) {
    }

    /**
     * Why a pair had no start or several, as the graph of the comparison held it: closed codes and a prefix length, so the
     * source network is read from the pair's own source address. {@code prefixLength} {@code null}: no network is known.
     */
    record StartFacts(String cause, List<String> mapReasons, Integer prefixLength) {
    }

    static final String NOT_IN_A_STORED_NETWORK = "NOT_IN_A_STORED_NETWORK";
    static final String NETWORK_ON_NO_UNIT = "NETWORK_ON_NO_UNIT";
    static final String SEVERAL_NETWORKS = "SEVERAL_NETWORKS";
    static final String SEVERAL_UNITS_BEHIND = "SEVERAL_UNITS_BEHIND";
    static final String CAUSE_NOT_SAID = "CAUSE_NOT_SAID";

    private static Optional<StartCandidate> startFacts(String reason, String source, TopologyGraph graph) {
        boolean notFound = PathReasons.INGRESS_NOT_FOUND.equals(reason);
        if (!notFound && !PathReasons.AMBIGUOUS_INGRESS.equals(reason)) return Optional.empty();
        StartFacts facts = Ipv4Prefix.parseHost(source).map(host -> {
            StartGaps.Found found = StartGaps.of(graph, host.host());
            if (!notFound) {
                return found.attached().isPresent() ? facts(SEVERAL_NETWORKS, List.of(), found.attached())
                        : facts(SEVERAL_UNITS_BEHIND, List.of(), found.routed());
            }
            // An attached network holds the source and the engine still found no start: not explained, never guessed.
            if (found.attached().isPresent()) return facts(CAUSE_NOT_SAID, List.of(), found.attached());
            Set<String> why = new LinkedHashSet<>(found.unattachedReasons());
            why.addAll(found.unplacedReasons());
            return facts(found.unattached().isPresent() ? NETWORK_ON_NO_UNIT : NOT_IN_A_STORED_NETWORK,
                    List.copyOf(why), found.unattached());
        }).orElseGet(() -> facts(CAUSE_NOT_SAID, List.of(), Optional.empty()));
        return Optional.of(new StartCandidate("", null, List.of(), false, null, facts));
    }

    private static StartFacts facts(String cause, List<String> mapReasons, Optional<Ipv4Prefix> network) {
        return new StartFacts(cause, mapReasons, network.map(Ipv4Prefix::length).orElse(null));
    }

    /**
     * What the two lists of the summary need of a pair and no column holds; kept as one entry of the stored JSON that is
     * neither a start candidate nor a set-aside fabric. Closed codes and opaque ids only: {@code nextHopRef} is a digest
     * that names an address only where the stored routes of the unit still hold it. {@code null}: not a stop before an
     * unread next hop.
     */
    record StopFacts(String nextHopRef, List<StalePolicy> stalePolicies) {
    }

    /** {@code policyId} and {@code collectedAt} are {@code null} when not known; {@code limitSeconds}: the limit in force. */
    record StalePolicy(UnitRef unit, String policyId, String collectedAt, long limitSeconds, String cause) {
    }

    static final String OLDER_THAN_LIMIT = "OLDER_THAN_LIMIT";
    static final String MANAGER_OUT_OF_SYNC = "MANAGER_OUT_OF_SYNC";
    static final String COLLECTION_TIME_UNREADABLE = "COLLECTION_TIME_UNREADABLE";
    static final String POLICY_NOT_IDENTIFIED = "POLICY_NOT_IDENTIFIED";

    static String addressRef(String address) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(("next-hop|" + address).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static Optional<StartCandidate> stopFacts(String reason, Stop stop, PathResult result, TopologyGraph graph,
            Map<String, Firewall> byNode, Function<TopologyGraph.Node, Optional<PathFirewallRules.BoundPolicy>> policies) {
        String ref = "YES".equals(stop.nextUnread()) && stop.nextHop() != null ? addressRef(stop.nextHop()) : null;
        Map<String, StalePolicy> stale = new LinkedHashMap<>();
        if (PathReasons.STALE_OR_OUT_OF_SYNC_POLICY.equals(reason)) {
            result.branches().stream().flatMap(b -> b.hops().stream()).filter(PathResult.Hop::policyStale)
                    .forEach(hop -> stale.computeIfAbsent(hop.nodeId(), id -> stalePolicy(hop, graph, byNode, policies)));
        }
        if (ref == null && stale.isEmpty()) return Optional.empty();
        return Optional.of(new StartCandidate("", stop.unit(), List.of(), false,
                new StopFacts(ref, List.copyOf(stale.values())), null));
    }

    private static StalePolicy stalePolicy(PathResult.Hop hop, TopologyGraph graph, Map<String, Firewall> byNode,
            Function<TopologyGraph.Node, Optional<PathFirewallRules.BoundPolicy>> policies) {
        Firewall firewall = byNode.get(hop.nodeId());
        UnitRef unit = firewall != null ? new UnitRef(FIREWALL, firewall.deviceId(), firewall.context()) : unit(hop);
        Optional<PathFirewallRules.BoundPolicy> bound = graph.node(hop.nodeId()).flatMap(policies);
        Instant collected = hop.policyCollectedAt().orElse(null);
        String cause = bound.map(PathFirewallRules.BoundPolicy::outOfSync).orElse(false) ? MANAGER_OUT_OF_SYNC
                : collected == null ? COLLECTION_TIME_UNREADABLE : OLDER_THAN_LIMIT;
        return new StalePolicy(unit, bound.map(PathFirewallRules.BoundPolicy::policyId).orElse(null),
                collected == null ? null : collected.toString(), PathPolicyBinder.MAX_POLICY_AGE.toSeconds(), cause);
    }

    private static Stop stop(PathResult result, Map<String, Firewall> byNode) {
        List<PathResult.Branch> open = result.branches().stream()
                .filter(b -> !PathReasons.ALLOWED.equals(b.verdict()) && !PathReasons.DENIED.equals(b.verdict())).toList();
        // A walk that left the known network says most about what is missing.
        PathResult.Branch branch = open.stream()
                .filter(b -> PathReasons.EXITS_KNOWN_TOPOLOGY.equals(b.termination())).findFirst()
                .orElse(open.isEmpty() ? null : open.get(0));
        if (branch == null || branch.hops().isEmpty()) {
            return new Stop(result.reason(), null, null, null, "NOT_KNOWN", null, null);
        }
        BranchEnd end = end(branch, byNode);
        String nextHop = branch.hops().get(branch.hops().size() - 1).route().flatMap(PathResult.RouteUsed::nextHop)
                .orElse(null);
        if (LOAD_BALANCER.equals(end.at().kind())) {
            // The stored stop-node kinds (V454) have no load balancer: it is not named rather than called something else.
            return new Stop(end.reason(), null, null, null, end.nextHopIsUnreadDevice(), end.at(), nextHop);
        }
        return new Stop(end.reason(), end.at().deviceId(), end.at().context(), end.at().kind(), end.nextHopIsUnreadDevice(),
                end.at(), nextHop);
    }

    private static BranchEnd end(PathResult.Branch branch, Map<String, Firewall> byNode) {
        String reason = branch.reason();
        String nextUnread = "NOT_KNOWN";
        if (branch.hops().isEmpty()) return new BranchEnd(branch.verdict(), reason, null, nextUnread);
        PathResult.Hop last = branch.hops().get(branch.hops().size() - 1);
        PathResult.Hop at = last;
        if (PathReasons.EXITS_KNOWN_TOPOLOGY.equals(branch.termination())) {
            if (last.route().flatMap(PathResult.RouteUsed::nextHop).isPresent()) nextUnread = "YES";
        } else if (PathReasons.DELIVERED.equals(branch.termination()) || PathReasons.BLOCKED.equals(branch.termination())) {
            // The walk did not stop early: the first hop that could not be decided is where it is open.
            nextUnread = "NO";
            at = branch.hops().stream().filter(h -> PathReasons.UNKNOWN.equals(h.ownVerdict())).findFirst().orElse(last);
            if (PathReasons.UNKNOWN_HOP.equals(reason) || PathReasons.DENIED_AFTER_UNKNOWN_HOP.equals(reason)) {
                reason = at.reason();
            }
        }
        Firewall firewall = byNode.get(at.nodeId());
        UnitRef unit = firewall != null ? new UnitRef(FIREWALL, firewall.deviceId(), firewall.context()) : unit(at);
        return new BranchEnd(branch.verdict(), reason, unit, nextUnread);
    }

    private static UnitRef unit(PathResult.Hop hop) {
        return new UnitRef(kind(hop.nodeKind()), hop.deviceId().orElse(null), hop.context());
    }

    private static String kind(String nodeKind) {
        if (TopologyGraph.NodeKind.ROUTER.name().equals(nodeKind)) return SWITCH;
        if (TopologyGraph.NodeKind.FABRIC_VRF.name().equals(nodeKind)) return FABRIC;
        if (TopologyGraph.NodeKind.LOAD_BALANCER.name().equals(nodeKind)) return LOAD_BALANCER;
        return FIREWALL;
    }

    /** Every start candidate in the answer's order, each with the distinct ends of the branches that begin at it. */
    private static List<StartCandidate> candidates(PathResult result, TopologyGraph graph, Map<String, Firewall> byNode) {
        List<StartCandidate> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (PathResult.IngressCandidate candidate : result.ingress().candidates()) {
            if (!seen.add(candidate.nodeId())) continue;
            List<PathResult.Branch> own = result.branches().stream()
                    .filter(b -> !b.hops().isEmpty() && b.hops().get(0).nodeId().equals(candidate.nodeId())).toList();
            Set<BranchEnd> ends = new LinkedHashSet<>();
            own.forEach(b -> ends.add(end(b, byNode)));
            if (ends.isEmpty()) ends.add(new BranchEnd(PathReasons.UNKNOWN, NOT_TRACED, null, "NOT_KNOWN"));
            Firewall firewall = byNode.get(candidate.nodeId());
            // A traced candidate is what its first hop says; one that was not traced is read from the snapshot.
            UnitRef unit = firewall != null ? new UnitRef(FIREWALL, firewall.deviceId(), firewall.context())
                    : own.isEmpty() ? graph.node(candidate.nodeId()).map(n -> new UnitRef(kind(n.kind().name()),
                            n.activeMemberDeviceId().orElse(null), n.context())).orElse(null)
                    : unit(own.get(0).hops().get(0));
            out.add(new StartCandidate(candidate.nodeId(), unit, List.copyOf(ends), false, null, null));
        }
        return out;
    }

    private static String json(List<StartCandidate> candidates) {
        try {
            return MAPPER.writeValueAsString(candidates);
        } catch (IOException impossible) {
            throw new UncheckedIOException(impossible);
        }
    }

    /** The start candidates of a pair; empty when the start was not ambiguous. */
    static List<StartCandidate> startCandidates(PairOutcome pair) {
        return stored(pair).stream().filter(c -> !c.setAside() && c.stopFacts() == null && c.startFacts() == null)
                .toList();
    }

    /** The fabrics a pair's answer set aside; empty when it rests on no such assumption. */
    static List<StartCandidate> setAsideFabrics(PairOutcome pair) {
        return stored(pair).stream().filter(StartCandidate::setAside).toList();
    }

    /** The kept facts of a stopped pair; empty for a comparison made before they were kept. */
    static Optional<StartCandidate> stopFacts(PairOutcome pair) {
        return stored(pair).stream().filter(c -> c.stopFacts() != null).findFirst();
    }

    /** Why the pair had no start or several; empty for a comparison made before this was kept. */
    static Optional<StartFacts> startFacts(PairOutcome pair) {
        return stored(pair).stream().map(StartCandidate::startFacts).filter(Objects::nonNull).findFirst();
    }

    private static List<StartCandidate> stored(PairOutcome pair) {
        if (pair.startCandidates() == null) return List.of();
        try {
            return List.of(MAPPER.readValue(pair.startCandidates(), StartCandidate[].class));
        } catch (IOException unreadable) {
            throw new UncheckedIOException(unreadable);
        }
    }

    // ---- age ----------------------------------------------------------------------------------------------------

    private static Instant newest(Instant a, Instant b) {
        return a == null ? b : b == null || a.isAfter(b) ? a : b;
    }

    /** True when the routes or policies this walk used were read more than a day after the Tufin answer. */
    private static boolean old(Instant answeredAt, PathResult result, Map<String, Firewall> byNode, Instant newestEvidence) {
        Instant ours = null;
        for (PathResult.Branch branch : result.branches()) {
            for (PathResult.Hop hop : branch.hops()) {
                Firewall firewall = byNode.get(hop.nodeId());
                ours = newest(ours, newest(hop.policyCollectedAt().orElse(null), firewall == null ? null : firewall.routesAt()));
            }
        }
        if (ours == null) ours = newestEvidence;
        return answeredAt != null && ours != null && ours.isAfter(answeredAt.plus(OLD_AFTER));
    }
}
