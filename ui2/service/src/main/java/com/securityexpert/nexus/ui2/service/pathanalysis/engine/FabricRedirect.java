package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Clause;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.FilterEntry;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Relation;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/**
 * Whether the APIC's contracts and service graphs send one packet to a service device (ACI-nodes amendment 2026-12-24,
 * DRAFT; TOPOLOGY_SOURCES_DESIGN_2026_11_14.md §4.4). Pure. It is APIC intent, never proof of forwarding, and it decides
 * no traffic: contracts are read only to find a redirect.
 *
 * <p>Only one shape resolves: a one-node routed redirect graph on a both-directions subject with reversed filter ports,
 * between two groups of one VRF, with one exact device selection per connector and an applied instance. The contract is
 * reached either directly (the source group consumes, the destination group provides) or through the VRF-wide group on
 * both sides (amendment section 4a), where a more specific contract wins. Every other matching shape is UNKNOWN with its
 * own reason.</p>
 */
final class FabricRedirect {
    private FabricRedirect() {
    }

    /** The addresses each side of the redirect is reached at, per candidate graph, and what stays unproven. */
    record Binding(Set<String> consumer, Set<String> provider, Set<String> taints) {
    }

    /** {@code unknown} set: the walk ends. No bindings: the fabric routes the packet. Otherwise every binding applies. */
    record Outcome(String unknown, List<Binding> bindings) {
        static final Outcome NONE = new Outcome(null, List.of());

        static Outcome unknown(String reason) {
            return new Outcome(reason, List.of());
        }

        boolean redirect() {
            return unknown == null && !bindings.isEmpty();
        }
    }

    private enum Match { YES, NO, MAYBE }

    static Outcome evaluate(FabricModel.VrfPolicy vrf, Tuple tuple) {
        FabricModel.Policy policy = vrf.policy();
        if (!policy.contractsRead()) {
            return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
        }
        if (policy.clauses().stream().noneMatch(Clause::graph)) {
            return Outcome.NONE;
        }
        if (!policy.complete()) {
            return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
        }
        Optional<Ipv4Prefix.HostAddress> source = Ipv4Prefix.parseHost(tuple.source());
        Optional<Ipv4Prefix.HostAddress> destination = Ipv4Prefix.parseHost(tuple.destination());
        if (source.isEmpty() || destination.isEmpty()) {
            return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
        }
        // Membership by address is inferred: every group the address could belong to must give the same answer.
        Set<Outcome> outcomes = new LinkedHashSet<>();
        List<Optional<String>> sources = classify(vrf, source.get().host());
        List<Optional<String>> destinations = classify(vrf, destination.get().host());
        // "No group" beside a default external EPG is still an address of that EPG; alone, it is in no group at all.
        boolean sourceGrouped = sources.stream().anyMatch(Optional::isPresent);
        boolean destinationGrouped = destinations.stream().anyMatch(Optional::isPresent);
        for (Optional<String> s : sources) {
            for (Optional<String> d : destinations) {
                outcomes.add(pair(vrf, s, d, sourceGrouped && destinationGrouped, tuple));
            }
        }
        if (outcomes.size() == 1) {
            return outcomes.iterator().next();
        }
        Set<String> reasons = outcomes.stream().map(Outcome::unknown).filter(Objects::nonNull).collect(Collectors.toSet());
        return Outcome.unknown(reasons.size() == 1 && outcomes.stream().allMatch(o -> o.unknown() != null)
                ? reasons.iterator().next() : FABRIC_REDIRECT_SELECTOR_AMBIGUOUS);
    }

    /**
     * The groups an address may belong to: every EPG of the bridge domain holding it, whatever subnets an EPG has of its
     * own, else the external EPGs (longest prefix; {@code 0.0.0.0/0} only beside "no group"). Empty optional = no group
     * of its own. The redirect walk does not know the side of an address, so this stays the order it always had.
     */
    private static List<Optional<String>> classify(FabricModel.VrfPolicy vrf, long address) {
        List<Optional<String>> out = new ArrayList<>(FabricGroupCandidates
                .bridgeDomainEpgs(vrf.policy(), vrf.vrfKey(), address).stream().map(Optional::of).toList());
        if (!out.isEmpty()) {
            return out;
        }
        List<Group> externals = vrf.policy().groups().stream()
                .filter(g -> g.kind() == GroupKind.EXTERNAL_EPG && g.vrfKey().equals(vrf.vrfKey())).toList();
        out.addAll(longestExternal(externals, address));
        boolean onlyDefault = externals.stream().filter(g -> out.contains(Optional.of(g.key())))
                .allMatch(g -> length(g, address) == 0);
        if (out.isEmpty() || onlyDefault) {
            out.add(Optional.empty());
        }
        return out;
    }

    private static List<Optional<String>> longestExternal(List<Group> externals, long address) {
        int best = -1;
        Set<String> keys = new TreeSet<>();
        for (Group g : externals) {
            int length = length(g, address);
            if (length > best) {
                best = length;
                keys.clear();
            }
            if (length == best && length >= 0) {
                keys.add(g.key());
            }
        }
        return keys.stream().map(Optional::of).toList();
    }

    /** The longest of the group's prefixes holding the address, or -1. */
    private static int length(Group group, long address) {
        return group.networks().stream().map(Ipv4Prefix::parse).flatMap(Optional::stream).filter(p -> p.contains(address))
                .mapToInt(Ipv4Prefix::length).max().orElse(-1);
    }

    /** {@code termDependent}: the two readings of a one-direction term disagree. */
    private record Candidate(String contract, List<Clause> subject, Match match, boolean termDependent) {
    }

    private static Outcome pair(FabricModel.VrfPolicy vrf, Optional<String> s, Optional<String> d, boolean grouped,
            Tuple tuple) {
        FabricModel.Policy policy = vrf.policy();
        Set<String> wide = policy.groups().stream()
                .filter(g -> g.kind() == GroupKind.VZANY && g.vrfKey().equals(vrf.vrfKey())).map(Group::key)
                .collect(Collectors.toSet());
        Set<String> graphContracts = policy.clauses().stream().filter(Clause::graph).map(Clause::contractKey)
                .collect(Collectors.toSet());
        if (s.isPresent() && s.equals(d)) {
            Set<String> provided = contracts(policy, Set.of(s.get()), true);
            boolean own = contracts(policy, Set.of(s.get()), false).stream()
                    .anyMatch(c -> provided.contains(c) && graphContracts.contains(c));
            return own ? Outcome.unknown(FABRIC_POLICY_NOT_MODELLED) : Outcome.NONE;
        }
        Set<String> consumers = new LinkedHashSet<>(wide);
        s.ifPresent(consumers::add);
        Set<String> providers = new LinkedHashSet<>(wide);
        d.ifPresent(providers::add);
        if (policy.relations().stream().anyMatch(r -> r.contractKey() == null
                && (consumers.contains(r.groupKey()) || providers.contains(r.groupKey())))) {
            return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
        }
        Set<String> applying = contracts(policy, consumers, false);
        applying.retainAll(contracts(policy, providers, true));

        List<Candidate> candidates = new ArrayList<>();
        List<Candidate> others = new ArrayList<>();
        for (String contract : applying) {
            if (!policy.contracts().containsKey(contract)) {
                return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
            }
            for (List<Clause> subject : subjects(policy, contract)) {
                // Which term is consumer-to-provider is not stated (contracts amendment §5.9): both readings are taken.
                Match in = match(policy, subject, Set.of("BOTH", "IN"), tuple);
                Match out = match(policy, subject, Set.of("BOTH", "OUT"), tuple);
                if (in == Match.NO && out == Match.NO) {
                    continue;
                }
                (subject.stream().anyMatch(Clause::graph) ? candidates : others)
                        .add(new Candidate(contract, subject, in == out ? in : Match.MAYBE, in != out));
            }
        }
        if (candidates.isEmpty()) {
            // The same contract the other way round: the packet may be the reverse direction of a redirected flow.
            Set<String> reverse = contracts(policy, providers, false);
            reverse.retainAll(contracts(policy, consumers, true));
            boolean redirected = reverse.stream().flatMap(c -> subjects(policy, c).stream())
                    .filter(subject -> subject.stream().anyMatch(Clause::graph))
                    .anyMatch(subject -> protocolMayMatch(policy, subject, tuple));
            return redirected ? Outcome.unknown(FABRIC_REDIRECT_DIRECTION_UNPROVEN) : Outcome.NONE;
        }
        if (candidates.stream().anyMatch(c -> c.match() == Match.MAYBE)) {
            return Outcome.unknown(candidates.stream().anyMatch(Candidate::termDependent)
                    ? FABRIC_REDIRECT_DIRECTION_UNPROVEN : FABRIC_REDIRECT_NOT_EVALUABLE);
        }
        Set<String> ownConsumer = s.map(k -> contracts(policy, Set.of(k), false)).orElse(Set.of());
        Set<String> ownProvider = d.map(k -> contracts(policy, Set.of(k), true)).orElse(Set.of());
        if (candidates.stream().allMatch(c -> ownConsumer.contains(c.contract()) && ownProvider.contains(c.contract()))) {
            if (!others.isEmpty()) {
                return Outcome.unknown(FABRIC_CONTRACT_PRIORITY_UNPROVEN);
            }
        } else {
            // Through the VRF-wide group: only consumed and provided by it, and only between two groups of the VRF.
            Set<String> vrfWide = contracts(policy, wide, false);
            vrfWide.retainAll(contracts(policy, wide, true));
            if (!grouped || candidates.stream().anyMatch(c -> !vrfWide.contains(c.contract())
                    || ownConsumer.contains(c.contract()) && ownProvider.contains(c.contract()))) {
                return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
            }
            // A contract naming either group itself outranks the VRF-wide one (amendment section 4a).
            // The other way round it also installs rules for this direction, on source ports that are not known.
            Set<String> reverseConsumer = d.map(k -> contracts(policy, Set.of(k), false)).orElse(Set.of());
            Set<String> reverseProvider = s.map(k -> contracts(policy, Set.of(k), true)).orElse(Set.of());
            Set<String> reverse = contracts(policy, providers, false);
            reverse.retainAll(contracts(policy, consumers, true));
            reverse.removeIf(c -> !reverseConsumer.contains(c) && !reverseProvider.contains(c)
                    || candidates.stream().anyMatch(x -> x.contract().equals(c)));
            if (!policy.contracts().keySet().containsAll(reverse)) {
                return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
            }
            if (reverse.stream().flatMap(c -> subjects(policy, c).stream())
                    .anyMatch(subject -> protocolMayMatch(policy, subject, tuple))) {
                return Outcome.unknown(FABRIC_CONTRACT_PRIORITY_UNPROVEN);
            }
            List<Candidate> specific = others.stream()
                    .filter(c -> ownConsumer.contains(c.contract()) || ownProvider.contains(c.contract())).toList();
            if (!specific.isEmpty()) {
                return specificWins(policy, specific, tuple) ? Outcome.NONE
                        : Outcome.unknown(FABRIC_CONTRACT_PRIORITY_UNPROVEN);
            }
            if (!others.isEmpty()) {
                return Outcome.unknown(FABRIC_CONTRACT_PRIORITY_UNPROVEN); // the same level: not settled
            }
        }
        if (preferred(policy, s) && preferred(policy, d)) {
            return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
        }
        List<Binding> bindings = new ArrayList<>();
        for (Candidate candidate : candidates) {
            FabricModel.Contract contract = policy.contracts().get(candidate.contract());
            if (candidate.subject().stream().anyMatch(c -> "deny".equals(c.action()))
                    || !appliesInVrf(contract)) {
                return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
            }
            if (candidate.subject().stream().anyMatch(c -> !"BOTH".equals(c.direction()) || !"yes".equals(c.reversePorts()))) {
                return Outcome.unknown(FABRIC_REDIRECT_DIRECTION_UNPROVEN);
            }
            for (String graph : candidate.subject().stream().filter(Clause::graph).map(Clause::graphKey)
                    .collect(Collectors.toCollection(LinkedHashSet::new))) {
                Outcome one = graph(policy, candidate.contract(), graph);
                if (one.unknown() != null) {
                    return one;
                }
                bindings.add(one.bindings().isEmpty() ? null : one.bindings().get(0));
            }
        }
        if (bindings.stream().allMatch(Objects::isNull)) {
            return Outcome.NONE; // routed service graphs without redirect: the routes already say where it goes
        }
        if (bindings.stream().anyMatch(Objects::isNull)) {
            return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
        }
        return new Outcome(null, bindings.stream().distinct().toList());
    }

    /**
     * Whether the more specific contracts certainly take the packet past the VRF-wide redirect: nothing among them denies,
     * and one permits it in both directions with a scope that applies inside the VRF.
     */
    private static boolean specificWins(FabricModel.Policy policy, List<Candidate> specific, Tuple tuple) {
        return specific.stream().flatMap(c -> c.subject().stream()).allMatch(c -> "permit".equals(c.action()))
                && specific.stream().anyMatch(c -> appliesInVrf(policy.contracts().get(c.contract()))
                        && match(policy, c.subject(), Set.of("BOTH"), tuple) == Match.YES);
    }

    private static boolean appliesInVrf(FabricModel.Contract contract) {
        return List.of("context", "tenant", "global").contains(contract.scope());
    }

    /** One graph of one contract: unknown, a routed insertion without redirect (no binding), or its binding. */
    private static Outcome graph(FabricModel.Policy policy, String contractKey, String graphKey) {
        FabricModel.Graph graph = graphKey == null ? null : policy.graphs().get(graphKey);
        if (graph == null || graph.nameKey() == null) {
            return Outcome.unknown(FABRIC_REDIRECT_NOT_EVALUABLE);
        }
        if (graph.nodes().size() != 1) {
            return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED); // which node a selection belongs to is not stored
        }
        FabricModel.GraphNode node = graph.nodes().get(0);
        if (!"Redirect".equals(node.routing())) {
            return "unspecified".equals(node.routing()) && "GoTo".equals(node.function()) ? Outcome.NONE
                    : Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
        }
        if (policy.instances().stream().noneMatch(i -> graphKey.equals(i.graphKey())
                && contractKey.equals(i.contractKey()) && "applied".equals(i.state()))) {
            return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
        }
        String contractName = policy.contracts().get(contractKey).nameKey();
        List<FabricModel.Selection> selections = policy.selections().stream()
                .filter(x -> Objects.equals(x.contractNameKey(), contractName)
                        && Objects.equals(x.graphNameKey(), graph.nameKey()))
                .toList();
        if (selections.isEmpty()) {
            return Outcome.unknown(FABRIC_REDIRECT_BINDING_MISSING);
        }
        Set<String> consumer = new TreeSet<>();
        Set<String> provider = new TreeSet<>();
        Set<String> taints = new TreeSet<>();
        for (String connector : List.of("consumer", "provider")) {
            List<FabricModel.Selection> side = selections.stream()
                    .filter(x -> connector.equals(x.connector()) && x.redirectPolicyKey() != null).toList();
            if (side.isEmpty()) {
                return Outcome.unknown(FABRIC_REDIRECT_DIRECTION_UNPROVEN);
            }
            for (FabricModel.Selection selection : side) {
                FabricModel.Redirect redirect = policy.redirects().get(selection.redirectPolicyKey());
                if (redirect == null) {
                    return Outcome.unknown(FABRIC_REDIRECT_BINDING_MISSING);
                }
                if (!"L3".equals(redirect.destinationType())) {
                    return Outcome.unknown(FABRIC_POLICY_NOT_MODELLED);
                }
                Set<String> addresses = redirect.addresses().stream().filter(Objects::nonNull)
                        .map(Ipv4Prefix::parseHost).flatMap(Optional::stream).map(Ipv4Prefix.HostAddress::hostText)
                        .collect(Collectors.toCollection(TreeSet::new));
                if (addresses.isEmpty()) {
                    return Outcome.unknown(FABRIC_REDIRECT_BINDING_MISSING);
                }
                (connector.equals("consumer") ? consumer : provider).addAll(addresses);
                if (addresses.size() > 1) {
                    taints.add(PBR_HASH_SYMMETRY_UNVERIFIED);
                }
                downAction(redirect).ifPresent(taints::add);
            }
        }
        return new Outcome(null, List.of(new Binding(consumer, provider, taints)));
    }

    /** With tracking thresholds a failed destination may let traffic past the service device. */
    private static Optional<String> downAction(FabricModel.Redirect redirect) {
        if ("no".equals(redirect.thresholdEnabled())) {
            return Optional.empty();
        }
        if (!"yes".equals(redirect.thresholdEnabled())) {
            return Optional.of(PBR_DOWN_ACTION_UNKNOWN);
        }
        return switch (redirect.downAction()) {
            case "deny" -> Optional.empty();
            case "permit" -> Optional.of(PBR_DOWN_ACTION_PERMIT);
            case "bypass" -> Optional.of(PBR_DOWN_ACTION_BYPASS);
            default -> Optional.of(PBR_DOWN_ACTION_UNKNOWN);
        };
    }

    private static Set<String> contracts(FabricModel.Policy policy, Set<String> groups, boolean provides) {
        return policy.relations().stream()
                .filter(r -> r.provides() == provides && r.contractKey() != null && groups.contains(r.groupKey()))
                .map(Relation::contractKey).collect(Collectors.toCollection(TreeSet::new));
    }

    private static boolean preferred(FabricModel.Policy policy, Optional<String> group) {
        return group.isPresent() && policy.groups().stream()
                .anyMatch(g -> g.key().equals(group.get()) && "yes".equals(g.preferred()));
    }

    private static List<List<Clause>> subjects(FabricModel.Policy policy, String contractKey) {
        return List.copyOf(policy.clauses().stream().filter(c -> contractKey.equals(c.contractKey()))
                .collect(Collectors.groupingBy(c -> String.valueOf(c.subjectKey()), java.util.TreeMap::new,
                        Collectors.toList()))
                .values());
    }

    /** Whether the subject's filters of these directions may take the packet. No filter at all is "maybe". */
    private static Match match(FabricModel.Policy policy, List<Clause> subject, Set<String> directions, Tuple tuple) {
        List<Clause> filters = subject.stream().filter(c -> !c.graph()).toList();
        if (filters.isEmpty()) {
            return Match.MAYBE;
        }
        Match best = Match.NO;
        for (Clause clause : filters) {
            if (!directions.contains(clause.direction())) {
                continue;
            }
            List<FilterEntry> entries = policy.filters().getOrDefault(String.valueOf(clause.filterKey()), List.of());
            if (entries.isEmpty()) {
                best = Match.MAYBE;
            }
            for (FilterEntry entry : entries) {
                Match match = match(entry, tuple);
                if (match == Match.YES) {
                    return match;
                }
                if (match == Match.MAYBE) {
                    best = match;
                }
            }
        }
        return best;
    }

    private static boolean protocolMayMatch(FabricModel.Policy policy, List<Clause> subject, Tuple tuple) {
        return subject.stream().filter(c -> !c.graph())
                .map(c -> policy.filters().getOrDefault(String.valueOf(c.filterKey()), List.of()))
                .anyMatch(entries -> entries.isEmpty() || entries.stream().anyMatch(e -> protocol(e, tuple) != Match.NO))
                || subject.stream().allMatch(Clause::graph);
    }

    private static Match protocol(FilterEntry entry, Tuple tuple) {
        String ether = String.valueOf(entry.etherType());
        if (!List.of("unspecified", "ip", "ipv4", "UNKNOWN").contains(ether)) {
            return Match.NO;
        }
        String protocol = String.valueOf(entry.protocol());
        String number = "tcp".equals(tuple.protocol()) ? "6" : "udp".equals(tuple.protocol()) ? "17" : "";
        if (!"unspecified".equals(protocol) && !"UNKNOWN".equals(protocol) && !protocol.equals(number)) {
            return Match.NO;
        }
        return "UNKNOWN".equals(ether) || "UNKNOWN".equals(protocol) ? Match.MAYBE : Match.YES;
    }

    private static Match match(FilterEntry entry, Tuple tuple) {
        Match protocol = protocol(entry, tuple);
        if (protocol == Match.NO) {
            return Match.NO;
        }
        Match destination = port(entry.destinationFrom(), entry.destinationTo(), tuple.destinationPort());
        if (destination == Match.NO) {
            return Match.NO;
        }
        // The source port is not modelled: an entry that restricts it may or may not take the packet.
        boolean anySource = "unspecified".equals(entry.sourceFrom()) && "unspecified".equals(entry.sourceTo());
        return protocol == Match.YES && destination == Match.YES && anySource ? Match.YES : Match.MAYBE;
    }

    private static Match port(String from, String to, int port) {
        if ("unspecified".equals(from) && "unspecified".equals(to)) {
            return Match.YES;
        }
        try {
            return port >= Integer.parseInt(from) && port <= Integer.parseInt(to) ? Match.YES : Match.NO;
        } catch (NumberFormatException notNumbers) {
            return Match.MAYBE; // one side open, or a word the read did not turn into a number
        }
    }
}
