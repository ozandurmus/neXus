package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Hit;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Match;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Packet;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricFilterMatch.Ports;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Clause;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/**
 * What the contracts of one VRF let through between one source group and one destination group (ACI-contracts amendment
 * 2026-12-25 §4 and §5, lane L2). Pure; APIC intent, never the rules on a leaf. Both the first packet and the reply must
 * pass. Where a value is unknown, every reading of it is evaluated and only a common answer is used.
 *
 * <p>It answers from the rules that were read. {@link FabricContractProof} applies the rule of proof of §2 (taboo,
 * inheritance, labels, ESGs and the other unread constructs) and the age of the evidence: no answer may be shown before
 * those are applied.</p>
 */
final class FabricContractDecision {
    private FabricContractDecision() {
    }

    enum Answer { PERMITTED, BLOCKED, PARTLY, UNKNOWN }

    /**
     * The two groups asked about; the same key twice is the same-group question.
     *
     * @param intraContractsAbsent true only when intra-group contracts are proven absent (§5.1)
     */
    record Pair(String vrfKey, String vrfEnforcement, String source, String destination, boolean intraContractsAbsent) {
    }

    /**
     * A rule that decides a packet.
     *
     * @param contractKey null for a rule no contract states: the implicit deny, isolation, the preferred group
     * @param graph       the permit belongs to a redirecting service graph subject
     */
    record Decider(boolean permit, int priority, String contractKey, String subjectKey, boolean graph) {
    }

    /**
     * @param reason null when permitted
     * @param first  what decides the first packet; empty when the answer is unknown or needs no rule
     * @param reply  the same for the reply
     */
    record Decision(Answer answer, String reason, Set<Decider> first, Set<Decider> reply) {
        static Decision of(Answer answer, String reason) {
            return new Decision(answer, reason, Set.of(), Set.of());
        }

        static Decision unknown(String reason) {
            return of(Answer.UNKNOWN, reason);
        }
    }

    // Zoning-rule priorities (§5.11); the lower number wins.
    private static final int ISOLATION_DENY = 2;
    private static final int DENY_HIGHEST = 7;
    private static final int DENY_LOWEST = 17;
    private static final int PREFERRED_DENY_SOURCE = 18;
    private static final int PREFERRED_DENY_DESTINATION = 19;
    private static final int PREFERRED_PERMIT = 20;
    private static final int IMPLICIT_DENY = 21;

    /** One reading of everything that is not known. */
    private record Reading(boolean inIsConsumerToProvider, boolean preferredGroup, boolean sourceIncluded,
            boolean destinationIncluded, boolean denyHighest) {
        boolean sameButLevel(Reading o) {
            return inIsConsumerToProvider == o.inIsConsumerToProvider && preferredGroup == o.preferredGroup
                    && sourceIncluded == o.sourceIncluded && destinationIncluded == o.destinationIncluded;
        }
    }

    private record Rule(int priority, boolean permit, Match match, Ports free, String contractKey, String subjectKey,
            boolean graph, String filterKey) {
        Decider decider() {
            return new Decider(permit, priority, contractKey, subjectKey, graph);
        }
    }

    /** {@code unknown} set: the packet's fate is not known. Else {@code permit} with the deciding rules. */
    private record Verdict(String unknown, boolean permit, Set<Decider> deciders) {
    }

    /** {@code relations}: those of the two groups and of vzAny, each with a read contract. */
    private record Context(FabricModel.Policy policy, Group source, Group destination, Set<String> wide,
            List<FabricModel.Relation> relations) {
    }

    static Decision decide(FabricModel.Policy policy, Pair pair, Tuple tuple) {
        boolean same = pair.source().equals(pair.destination());
        Group source = group(policy, pair.vrfKey(), pair.source());
        Group destination = group(policy, pair.vrfKey(), pair.destination());
        if ("unenforced".equals(pair.vrfEnforcement())) {
            // §5.6: any-to-any; whether isolation inside one group survives it was not found.
            return !same || source != null && "unenforced".equals(source.isolation())
                    ? Decision.of(Answer.PERMITTED, null) : Decision.unknown(FABRIC_CONTRACT_NOT_EVALUABLE);
        }
        if (!"enforced".equals(pair.vrfEnforcement()) || source == null || destination == null) {
            return Decision.unknown(FABRIC_CONTRACT_NOT_EVALUABLE);
        }
        if (same) {
            return sameGroup(source, pair.intraContractsAbsent());
        }
        if (!policy.contractsRead() || !policy.complete()) {
            return Decision.unknown(FABRIC_CONTRACT_NOT_READ);
        }
        List<Group> wideGroups = policy.groups().stream()
                .filter(g -> g.kind() == GroupKind.VZANY && g.vrfKey().equals(pair.vrfKey())).toList();
        Set<String> wide = wideGroups.stream().map(Group::key).collect(Collectors.toSet());
        Set<String> asked = new LinkedHashSet<>(wide);
        asked.add(source.key());
        asked.add(destination.key());
        List<FabricModel.Relation> relations = policy.relations().stream()
                .filter(r -> asked.contains(r.groupKey())).toList();
        if (relations.stream()
                .anyMatch(r -> r.contractKey() == null || !policy.contracts().containsKey(r.contractKey()))) {
            return Decision.unknown(FABRIC_CONTRACT_NOT_READ);
        }
        Set<String> contracts = relations.stream().map(FabricModel.Relation::contractKey).collect(Collectors.toSet());
        List<Clause> clauses = policy.clauses().stream().filter(c -> contracts.contains(c.contractKey())).toList();

        boolean terms = clauses.stream().anyMatch(c -> !"BOTH".equals(c.direction()));
        boolean levels = clauses.stream()
                .anyMatch(c -> !c.graph() && !"permit".equals(c.action()) && !"default".equals(c.priorityOverride()));
        List<String> switches = wideGroups.stream().map(Group::preferred).distinct().toList();
        Context context = new Context(policy, source, destination, wide, relations);
        List<Reading> readings = new ArrayList<>();
        List<Decision> decisions = new ArrayList<>();
        for (boolean in : choices(terms ? null : "yes")) {
            for (boolean preferred : choices(switches.size() == 1 ? switches.get(0) : null)) {
                for (boolean from : choices(preferred ? source.preferred() : "no")) {
                    for (boolean to : choices(preferred ? destination.preferred() : "no")) {
                        for (boolean highest : choices(levels ? null : "no")) {
                            Reading reading = new Reading(in, preferred, from, to, highest);
                            readings.add(reading);
                            decisions.add(decide(context, reading, tuple));
                        }
                    }
                }
            }
        }
        return agreed(readings, decisions);
    }

    /** yes and no are read as stored; anything else is both. */
    private static List<Boolean> choices(String stored) {
        if ("yes".equals(stored)) {
            return List.of(true);
        }
        return "no".equals(stored) ? List.of(false) : List.of(true, false);
    }

    private static Decision agreed(List<Reading> readings, List<Decision> decisions) {
        Decision one = decisions.get(0);
        if (decisions.stream().allMatch(d -> d.answer() == one.answer())) {
            if (one.answer() == Answer.UNKNOWN) {
                return one;
            }
            Set<Decider> first = new LinkedHashSet<>();
            Set<Decider> reply = new LinkedHashSet<>();
            decisions.forEach(d -> {
                first.addAll(d.first());
                reply.addAll(d.reply());
            });
            return new Decision(one.answer(), one.reason(), first, reply);
        }
        for (int i = 0; i < readings.size(); i++) {
            for (int j = i + 1; j < readings.size(); j++) {
                if (readings.get(i).sameButLevel(readings.get(j))
                        && decisions.get(i).answer() != decisions.get(j).answer()) {
                    return Decision.unknown(FABRIC_CONTRACT_PRIORITY_UNPROVEN);
                }
            }
        }
        return Decision.unknown(FABRIC_CONTRACT_NOT_EVALUABLE);
    }

    static Group group(FabricModel.Policy policy, String vrfKey, String key) {
        return policy.groups().stream()
                .filter(g -> g.kind() != GroupKind.VZANY && g.key().equals(key) && Objects.equals(g.vrfKey(), vrfKey))
                .findFirst().orElse(null);
    }

    /** §5.1 and §5.5: two endpoints of one group. */
    private static Decision sameGroup(Group group, boolean intraContractsAbsent) {
        boolean isolated = "enforced".equals(group.isolation());
        if (group.kind() != GroupKind.EPG || !isolated && !"unenforced".equals(group.isolation())) {
            return Decision.unknown(FABRIC_CONTRACT_NOT_EVALUABLE);
        }
        if (!intraContractsAbsent) {
            return Decision.unknown(FABRIC_CONTRACT_NOT_READ);
        }
        if (!isolated) {
            return Decision.of(Answer.PERMITTED, null);
        }
        return new Decision(Answer.BLOCKED, FABRIC_CONTRACT_NO_PERMIT,
                Set.of(new Decider(false, ISOLATION_DENY, null, null, false)), Set.of());
    }

    /**
     * Both packets for every value of the free client port: it is the first packet's source port and the reply's
     * destination port, so the two are decided together.
     */
    private static Decision decide(Context context, Reading reading, Tuple tuple) {
        List<Rule> forward = rules(context, reading, context.source(), context.destination(),
                new Packet(tuple.protocol(), null, tuple.destinationPort(), true));
        List<Rule> back = rules(context, reading, context.destination(), context.source(),
                new Packet(tuple.protocol(), tuple.destinationPort(), null, false));
        TreeSet<Integer> starts = new TreeSet<>(Set.of(Ports.ALL.from()));
        for (List<Rule> rules : List.of(forward, back)) {
            for (Rule rule : rules) {
                starts.add(rule.free().from());
                if (rule.free().to() < Ports.ALL.to()) {
                    starts.add(rule.free().to() + 1);
                }
            }
        }
        boolean passes = false;
        boolean dropped = false;
        boolean unanswered = false;
        boolean onlyByDeny = true;
        Set<Decider> first = new LinkedHashSet<>();
        Set<Decider> reply = new LinkedHashSet<>();
        for (int port : starts) {
            Verdict out = verdict(forward, port);
            if (out.unknown() != null) {
                return Decision.unknown(out.unknown());
            }
            first.addAll(out.deciders());
            if (!out.permit()) {
                dropped = true;
                onlyByDeny &= out.deciders().stream().allMatch(d -> d.contractKey() != null);
                continue;
            }
            Verdict in = verdict(back, port);
            if (in.unknown() != null) {
                return Decision.unknown(in.unknown());
            }
            reply.addAll(in.deciders());
            passes |= in.permit();
            unanswered |= !in.permit();
        }
        if (passes && !dropped && !unanswered) {
            return new Decision(Answer.PERMITTED, null, first, reply);
        }
        if (!passes && !unanswered) {
            return new Decision(Answer.BLOCKED, onlyByDeny ? FABRIC_CONTRACT_DENY : FABRIC_CONTRACT_NO_PERMIT,
                    first, Set.of());
        }
        return new Decision(Answer.PARTLY,
                passes && dropped ? FABRIC_CONTRACT_SOURCE_PORT_ONLY : FABRIC_CONTRACT_RETURN_BLOCKED, first, reply);
    }

    /** §4 step 5: the highest matching rule decides, deny before permit; a "maybe" at or above it may overturn it. */
    private static Verdict verdict(List<Rule> rules, int port) {
        List<Rule> matching = rules.stream().filter(r -> r.free().contains(port)).toList();
        int priority = matching.stream().filter(r -> r.match() == Match.YES).mapToInt(Rule::priority).min()
                .orElse(IMPLICIT_DENY);
        List<Rule> top = matching.stream().filter(r -> r.match() == Match.YES && r.priority() == priority).toList();
        boolean permit = !top.isEmpty() && top.stream().allMatch(Rule::permit);
        if (matching.stream().anyMatch(r -> r.match() == Match.MAYBE && r.priority() <= priority && r.permit() != permit)) {
            return new Verdict(FABRIC_CONTRACT_NOT_EVALUABLE, false, Set.of());
        }
        List<Rule> deciding = top.stream().filter(r -> r.permit() == permit).toList();
        if (permit && deciding.stream().anyMatch(Rule::graph)) {
            // §5.11: redirect wins over a permit of the same filter; different filters are not ordered.
            Set<String> redirected = deciding.stream().filter(Rule::graph).map(r -> String.valueOf(r.filterKey()))
                    .collect(Collectors.toSet());
            if (deciding.stream().anyMatch(r -> !r.graph() && !redirected.contains(String.valueOf(r.filterKey())))) {
                return new Verdict(FABRIC_CONTRACT_PRIORITY_UNPROVEN, false, Set.of());
            }
            deciding = deciding.stream().filter(Rule::graph).toList();
        }
        Set<Decider> deciders = deciding.stream().map(Rule::decider).collect(Collectors.toCollection(LinkedHashSet::new));
        if (deciders.isEmpty()) {
            deciders.add(new Decider(false, IMPLICIT_DENY, null, null, false));
        }
        return new Verdict(null, permit, deciders);
    }

    /** §4 step 3: the zoning rules for packets from one group to the other. */
    private static List<Rule> rules(Context context, Reading reading, Group from, Group to, Packet packet) {
        List<Rule> rules = new ArrayList<>();
        for (FabricModel.Relation consumer : context.relations()) {
            if (consumer.provides()) {
                continue;
            }
            for (FabricModel.Relation provider : context.relations()) {
                if (!provider.provides() || !consumer.contractKey().equals(provider.contractKey())) {
                    continue;
                }
                Boolean fromWide = side(context, consumer, from);
                Boolean toWide = side(context, provider, to);
                if (fromWide != null && toWide != null) {
                    contract(context, reading, consumer.contractKey(), fromWide, toWide, false, packet, rules);
                }
                fromWide = side(context, provider, from);
                toWide = side(context, consumer, to);
                if (fromWide != null && toWide != null) {
                    contract(context, reading, consumer.contractKey(), fromWide, toWide, true, packet, rules);
                }
            }
        }
        // §5.5: the direction of the packet says which group is the source.
        boolean sourceIncluded = from == context.source() ? reading.sourceIncluded() : reading.destinationIncluded();
        boolean destinationIncluded = to == context.destination() ? reading.destinationIncluded() : reading.sourceIncluded();
        if (reading.preferredGroup()) {
            boolean permit = sourceIncluded && destinationIncluded;
            int priority = permit ? PREFERRED_PERMIT
                    : sourceIncluded ? PREFERRED_DENY_DESTINATION : PREFERRED_DENY_SOURCE;
            rules.add(new Rule(priority, permit, Match.YES, Ports.ALL, null, null, false, null));
        }
        return rules;
    }

    /** Whether the relation stands for the group: false as its own, true through the VRF-wide group, null not at all. */
    private static Boolean side(Context context, FabricModel.Relation relation, Group group) {
        if (relation.groupKey().equals(group.key())) {
            return false;
        }
        return context.wide().contains(relation.groupKey()) ? true : null;
    }

    private static void contract(Context context, Reading reading, String contractKey, boolean fromWide, boolean toWide,
            boolean providerToConsumer, Packet packet, List<Rule> rules) {
        FabricModel.Policy policy = context.policy();
        Match covers = covers(policy.contracts().get(contractKey).scope(), context.source(), context.destination());
        if (covers == Match.NO) {
            return;
        }
        List<Clause> clauses = policy.clauses().stream().filter(c -> contractKey.equals(c.contractKey())
                && applies(c.direction(), reading, providerToConsumer)).toList();
        for (Clause clause : clauses) {
            boolean redirect = clauses.stream().anyMatch(g -> g.graph() && g.subjectKey().equals(clause.subjectKey())
                    && mayRedirect(policy, g.graphKey()));
            if (clause.graph()) {
                if (clauses.stream().noneMatch(f -> !f.graph() && f.subjectKey().equals(clause.subjectKey()))) {
                    rules.add(new Rule(priority(fromWide, toWide, true), true, Match.MAYBE, Ports.ALL, contractKey,
                            clause.subjectKey(), redirect, null));
                }
                continue;
            }
            for (Hit hit : hits(policy, clause, packet, providerToConsumer)) {
                if (hit.match() == Match.NO) {
                    continue;
                }
                int level = priority(fromWide, toWide, hit.specific());
                Match match = covers == Match.MAYBE ? Match.MAYBE : hit.match();
                boolean known = "permit".equals(clause.action()) || "deny".equals(clause.action());
                if (!"deny".equals(clause.action())) {
                    rules.add(new Rule(level, true, known ? match : Match.MAYBE, hit.free(), contractKey,
                            clause.subjectKey(), redirect, clause.filterKey()));
                }
                if (!"permit".equals(clause.action())) {
                    int deny = "default".equals(clause.priorityOverride()) ? level
                            : reading.denyHighest() ? Math.min(level, DENY_HIGHEST) : Math.max(level, DENY_LOWEST);
                    rules.add(new Rule(deny, false, known ? match : Match.MAYBE, hit.free(), contractKey,
                            clause.subjectKey(), false, clause.filterKey()));
                }
            }
        }
    }

    /** §5.8 and §5.9: which subjects' filters are deployed in this direction. */
    private static boolean applies(String direction, Reading reading, boolean providerToConsumer) {
        if ("BOTH".equals(direction)) {
            return true;
        }
        boolean consumerToProvider = "IN".equals(direction) == reading.inIsConsumerToProvider();
        return consumerToProvider != providerToConsumer;
    }

    /** Ports are swapped only for the provider-to-consumer rule of an "apply both directions" subject. */
    private static List<Hit> hits(FabricModel.Policy policy, Clause clause, Packet packet, boolean providerToConsumer) {
        List<FabricModel.FilterEntry> entries = clause.filterKey() == null ? List.of()
                : policy.filters().getOrDefault(clause.filterKey(), List.of());
        boolean reversible = providerToConsumer && "BOTH".equals(clause.direction());
        if (!reversible || "no".equals(clause.reversePorts())) {
            return FabricFilterMatch.filter(entries, packet, false, providerToConsumer);
        }
        List<Hit> swapped = FabricFilterMatch.filter(entries, packet, true, providerToConsumer);
        if ("yes".equals(clause.reversePorts())) {
            return swapped;
        }
        List<Hit> written = FabricFilterMatch.filter(entries, packet, false, providerToConsumer);
        List<Hit> either = new ArrayList<>();
        for (int i = 0; i < written.size(); i++) {
            Hit a = written.get(i);
            Hit b = swapped.get(i);
            either.add(a.equals(b) ? a : new Hit(Match.MAYBE, Ports.ALL,
                    a.match() == Match.NO ? b.specific() : a.specific()));
        }
        return either;
    }

    /** §5.7: a scope that cannot be decided leaves the contract's rules possible, never proven. */
    private static Match covers(String scope, Group source, Group destination) {
        if ("context".equals(scope) || "global".equals(scope)) {
            return Match.YES;
        }
        if ("tenant".equals(scope) && source.tenantKey() != null && destination.tenantKey() != null) {
            return source.tenantKey().equals(destination.tenantKey()) ? Match.YES : Match.NO;
        }
        return Match.MAYBE;
    }

    private static int priority(boolean fromWide, boolean toWide, boolean specific) {
        if (fromWide && toWide) {
            return specific ? 17 : IMPLICIT_DENY;
        }
        if (fromWide) {
            return specific ? 14 : 16;
        }
        if (toWide) {
            return specific ? 13 : 15;
        }
        return specific ? 7 : 9;
    }

    /** False only for a graph proven to be routed without redirect. */
    private static boolean mayRedirect(FabricModel.Policy policy, String graphKey) {
        FabricModel.Graph graph = graphKey == null ? null : policy.graphs().get(graphKey);
        return graph == null || graph.nodes().isEmpty()
                || !graph.nodes().stream().allMatch(n -> "unspecified".equals(n.routing()));
    }
}
