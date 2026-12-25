package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decider;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decision;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Construct;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.CountClass;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.PolicyClass;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Candidates;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.HopAnswer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Side;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.FabricContracts;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult.FabricPair;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/**
 * One entry into a fabric VRF asked against its contracts (ACI-contracts amendment 2026-12-25 §3.2, §4 and §6, lane L7).
 * Pure. It finds the side of each address, asks {@link FabricContractProof} for every candidate pair and gives the one
 * answer for the hop. The answer belongs to the hop alone: nothing here changes a route or a verdict.
 */
final class FabricContractStep {
    private FabricContractStep() {
    }

    record Answered(FabricContracts answer, List<String> added) {
        /** A decided answer replaces "the contracts are not evaluated" with what it rests on (§6). */
        List<String> caveats(List<String> hop) {
            if (Answer.UNKNOWN.name().equals(answer.answer())) {
                return hop;
            }
            Set<String> out = new LinkedHashSet<>(hop);
            out.remove(FABRIC_CONTRACTS_NOT_EVALUATED);
            out.remove(FABRIC_ESG_MULTISITE_NOT_READ);
            out.addAll(added);
            return List.copyOf(out);
        }
    }

    /**
     * @param ingress    the interface the packet entered the VRF on, when known
     * @param routes     the routes the VRF holds for the destination
     * @param unresolved why a service graph permit cannot be handed to a redirect, or null when the redirect resolved
     */
    static Answered ask(FabricModel.VrfPolicy vrf, Tuple tuple, Optional<String> ingress, List<InventoryRoute> routes,
            String unresolved, Instant now) {
        if (routes.stream().anyMatch(r -> TopologyBuilder.FABRIC_ROUTE_OTHER_VRF.equals(r.protocol()))) {
            return unknown(NEXT_HOP_OTHER_VRF); // contracts between VRFs are not evaluated
        }
        FabricModel.Policy policy = vrf.policy();
        FabricModel.Proof proof = policy.proof();
        Candidates source = FabricGroupCandidates.of(policy, vrf.vrfKey(), side(vrf, ingress),
                host(tuple.source()));
        Candidates destination = FabricGroupCandidates.of(policy, vrf.vrfKey(), destinationSide(vrf, routes),
                host(tuple.destination()));
        FabricContractProof.Evidence evidence = evidence(proof, now);
        if ((source.unknown() != null || destination.unknown() != null) && nothingIsolated(vrf)) {
            // §5.6: any-to-any, and no group of the VRF could keep two endpoints apart.
            String age = FabricContractProof.unenforcedAge(evidence);
            return age != null ? unknown(age)
                    : new Answered(new FabricContracts(Answer.PERMITTED.name(), Optional.empty(), List.of(), 0, List.of()),
                            List.of(FABRIC_CONTRACTS_FROM_APIC_INTENT));
        }

        FabricContractProof.Constructs constructs = constructs(proof);
        Set<Construct> unproven = EnumSet.noneOf(Construct.class);
        Set<String> added = new LinkedHashSet<>();
        HopAnswer hop = FabricGroupCandidates.answer(source, destination, (s, d) -> {
            var proven = FabricContractProof.decide(policy,
                    new FabricContractDecision.Pair(vrf.vrfKey(), vrf.enforcement(), s, d, false), tuple, constructs,
                    evidence);
            Decision decision = proven.decision();
            if (unresolved != null && (decision.answer() == Answer.PERMITTED || decision.answer() == Answer.PARTLY)
                    && decision.first().stream().anyMatch(Decider::graph)) {
                return Decision.unknown(unresolved);
            }
            unproven.addAll(proven.unproven());
            added.addAll(proven.caveats());
            return decision;
        });
        if (hop.answer() != Answer.UNKNOWN) {
            added.add(FABRIC_GROUP_BY_ADDRESS);
        }
        List<FabricPair> pairs = hop.pairs().stream().limit(FabricContracts.MAX_PAIRS)
                .map(p -> new FabricPair(label(proof, p.source()), label(proof, p.destination()),
                        p.decision().answer().name(), Optional.ofNullable(p.decision().reason())))
                .toList();
        return new Answered(new FabricContracts(hop.answer().name(), Optional.ofNullable(hop.reason()), pairs,
                hop.pairs().size(), unproven.stream().map(Enum::name).toList()), List.copyOf(added));
    }

    private static Answered unknown(String reason) {
        return new Answered(new FabricContracts(Answer.UNKNOWN.name(), Optional.of(reason), List.of(), 0, List.of()),
                List.of());
    }

    /** True only for an unenforced VRF whose EPGs were read and none of them is, or may be, isolated. */
    private static boolean nothingIsolated(FabricModel.VrfPolicy vrf) {
        return "unenforced".equals(vrf.enforcement()) && vrf.policy().addressing().bridgeDomainsRead()
                && vrf.policy().groups().stream()
                        .filter(g -> g.kind() == GroupKind.EPG && g.vrfKey().equals(vrf.vrfKey()))
                        .allMatch(g -> "unenforced".equals(g.isolation()));
    }

    private static Side side(FabricModel.VrfPolicy vrf, Optional<String> interfaceName) {
        if (interfaceName.filter(vrf.bridgeDomainInterfaces()::contains).isPresent()) {
            return Side.BRIDGE_DOMAIN;
        }
        return interfaceName.filter(vrf.l3OutInterfaces()::contains).isPresent() ? Side.L3OUT : Side.EITHER;
    }

    /** By the route the hop forwards on; routes that do not agree leave both kinds as candidates. */
    private static Side destinationSide(FabricModel.VrfPolicy vrf, List<InventoryRoute> routes) {
        Set<Side> sides = routes.stream()
                .map(r -> TopologyBuilder.FABRIC_ROUTE_LEARNED_NOT_READ.equals(r.protocol()) ? Side.L3OUT
                        : side(vrf, r.interfaceName()))
                .collect(Collectors.toSet());
        return sides.size() == 1 ? sides.iterator().next() : Side.EITHER;
    }

    private static FabricContractProof.Constructs constructs(FabricModel.Proof proof) {
        Map<CountClass, FabricContractProof.Count> counts = new EnumMap<>(CountClass.class);
        for (CountClass counted : CountClass.values()) {
            FabricModel.ObjectCount count = proof.counts().get(counted.apicClass());
            if (count != null) {
                counts.put(counted, new FabricContractProof.Count(count.objects(), read(count.read())));
            }
        }
        return new FabricContractProof.Constructs(counts, proof.notStretched(), proof.shutDown(),
                proof.enforcementDirections());
    }

    private static FabricContractProof.Evidence evidence(FabricModel.Proof proof, Instant now) {
        Map<PolicyClass, FabricContractProof.Read> classes = new EnumMap<>(PolicyClass.class);
        for (PolicyClass policyClass : PolicyClass.values()) {
            FabricModel.Read read = proof.classes().get(policyClass.name());
            if (read != null) {
                classes.put(policyClass, read(read));
            }
        }
        return new FabricContractProof.Evidence(proof.latestRunId(), classes, now);
    }

    private static FabricContractProof.Read read(FabricModel.Read read) {
        return new FabricContractProof.Read(read.runId(), read.readAt());
    }

    /** The stored pseudonym label; never the key. */
    private static String label(FabricModel.Proof proof, String groupKey) {
        return proof.labels().getOrDefault(groupKey, UNKNOWN);
    }

    private static long host(String address) {
        return Ipv4Prefix.parseHost(address).orElseThrow().host();
    }
}
