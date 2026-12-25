package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decision;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;

/**
 * The groups each side of a fabric hop may belong to (ACI-contracts amendment 2026-12-25 §3.2, lane L3), and the one
 * answer their pairs give. Pure; over the stored rows. An address alone never names a regular EPG: two EPGs on one bridge
 * domain share the addresses, so every EPG of the bridge domain stays a candidate.
 */
final class FabricGroupCandidates {
    private FabricGroupCandidates() {
    }

    /**
     * Where the packet is on one side: the source by the attachment it entered the VRF on, the destination by the route
     * the hop forwards on. {@code EITHER} when the path cannot tell.
     */
    enum Side { BRIDGE_DOMAIN, L3OUT, EITHER }

    /** Either the group keys, never empty, or the reason the side is unknown. */
    record Candidates(List<String> groups, String unknown) {
        Candidates {
            groups = List.copyOf(groups);
        }

        static Candidates unknown(String reason) {
            return new Candidates(List.of(), reason);
        }
    }

    record PairAnswer(String source, String destination, Decision decision) {
    }

    /**
     * @param reason null when permitted
     * @param pairs  every pair asked, in order; empty when a side is unknown
     */
    record HopAnswer(Answer answer, String reason, List<PairAnswer> pairs) {
        HopAnswer {
            pairs = List.copyOf(pairs);
        }
    }

    static Candidates of(FabricModel.Policy policy, String vrfKey, Side side, long address) {
        return switch (side) {
            case BRIDGE_DOMAIN -> bridgeDomainSide(policy, vrfKey, address);
            case L3OUT -> externalSide(policy, vrfKey, address);
            case EITHER -> either(bridgeDomainSide(policy, vrfKey, address), externalSide(policy, vrfKey, address));
        };
    }

    /**
     * Every pair is asked. The same answer from all is the hop's answer; different answers are
     * {@code FABRIC_GROUP_AMBIGUOUS}. A pair of one group with itself is one pair among the others.
     */
    static HopAnswer answer(Candidates source, Candidates destination,
            BiFunction<String, String, Decision> decide) {
        String unknown = source.unknown() != null ? source.unknown() : destination.unknown();
        if (unknown != null) {
            return new HopAnswer(Answer.UNKNOWN, unknown, List.of());
        }
        List<PairAnswer> pairs = new ArrayList<>();
        for (String s : source.groups()) {
            for (String d : destination.groups()) {
                pairs.add(new PairAnswer(s, d, decide.apply(s, d)));
            }
        }
        Answer first = pairs.get(0).decision().answer();
        if (pairs.stream().anyMatch(p -> p.decision().answer() != first)) {
            return new HopAnswer(Answer.UNKNOWN, FABRIC_GROUP_AMBIGUOUS, pairs);
        }
        if (first == Answer.PERMITTED) {
            return new HopAnswer(first, null, pairs);
        }
        List<String> reasons = pairs.stream().map(p -> p.decision().reason()).distinct().toList();
        // One answer for differing reasons: the weaker claim of each kind. The pairs keep their own.
        String reason = reasons.size() == 1 ? reasons.get(0) : switch (first) {
            case BLOCKED -> FABRIC_CONTRACT_NO_PERMIT;
            case PARTLY -> FABRIC_CONTRACT_RETURN_BLOCKED;
            default -> FABRIC_CONTRACT_NOT_EVALUABLE;
        };
        return new HopAnswer(first, reason, pairs);
    }

    /** Every EPG of the bridge domain with the longest subnet, of its own or of one of its EPGs, holding the address. */
    static List<String> bridgeDomainEpgs(FabricModel.Policy policy, String vrfKey, long address) {
        int best = -1;
        Set<String> epgs = new TreeSet<>();
        for (FabricModel.BridgeDomain domain : policy.addressing().bridgeDomains()) {
            if (!domain.vrfKey().equals(vrfKey)) {
                continue;
            }
            int length = domain.networks().stream().mapToInt(n -> length(n, address)).max().orElse(-1);
            if (length > best) {
                best = length;
                epgs.clear();
            }
            if (length == best && length >= 0) {
                epgs.addAll(domain.epgKeys());
            }
        }
        return List.copyOf(epgs);
    }

    private static Candidates bridgeDomainSide(FabricModel.Policy policy, String vrfKey, long address) {
        if (!policy.addressing().bridgeDomainsRead()) {
            return Candidates.unknown(FABRIC_CONTRACT_NOT_READ);
        }
        List<String> epgs = bridgeDomainEpgs(policy, vrfKey, address);
        return epgs.isEmpty() ? Candidates.unknown(FABRIC_GROUP_NOT_FOUND) : new Candidates(epgs, null);
    }

    /** The external EPGs of the VRF whose {@code import-security} prefix is the longest match, over all L3Outs. */
    private static Candidates externalSide(FabricModel.Policy policy, String vrfKey, long address) {
        if (!policy.addressing().externalsRead()) {
            return Candidates.unknown(FABRIC_CONTRACT_NOT_READ);
        }
        Set<String> ofVrf = policy.groups().stream()
                .filter(g -> g.kind() == GroupKind.EXTERNAL_EPG && g.vrfKey().equals(vrfKey)).map(Group::key)
                .collect(Collectors.toSet());
        int best = -1;
        boolean unknownFlag = false;
        Set<String> keys = new TreeSet<>();
        for (FabricModel.ExternalPrefix prefix : policy.addressing().externalPrefixes()) {
            int length = ofVrf.contains(prefix.groupKey()) ? length(prefix.network(), address) : -1;
            if (length > best) {
                best = length;
                unknownFlag = false;
                keys.clear();
            }
            if (length == best && length >= 0) {
                unknownFlag |= prefix.unknownFlag();
                keys.add(prefix.groupKey());
            }
        }
        if (best < 0) {
            return Candidates.unknown(FABRIC_GROUP_NOT_FOUND);
        }
        // 0.0.0.0/0 beside a preferred group: the guide's text cannot be reconciled.
        if (unknownFlag || best == 0 && !preferredGroupOff(policy, vrfKey)) {
            return Candidates.unknown(FABRIC_CONTRACT_NOT_EVALUABLE);
        }
        return new Candidates(List.copyOf(keys), null);
    }

    /** True only when the VRF's preferred group switch was read and says no. */
    private static boolean preferredGroupOff(FabricModel.Policy policy, String vrfKey) {
        List<Group> wide = policy.groups().stream()
                .filter(g -> g.kind() == GroupKind.VZANY && g.vrfKey().equals(vrfKey)).toList();
        return !wide.isEmpty() && wide.stream().allMatch(g -> "no".equals(g.preferred()));
    }

    /** Both kinds are candidates; a kind that holds no such address adds none, any other unknown stays. */
    private static Candidates either(Candidates domain, Candidates external) {
        List<String> groups = new ArrayList<>();
        for (Candidates side : List.of(domain, external)) {
            if (side.unknown() != null && !FABRIC_GROUP_NOT_FOUND.equals(side.unknown())) {
                return side;
            }
            groups.addAll(side.groups());
        }
        return groups.isEmpty() ? Candidates.unknown(FABRIC_GROUP_NOT_FOUND) : new Candidates(groups, null);
    }

    /** The prefix length when the network holds the address, else -1. */
    private static int length(String network, long address) {
        return Ipv4Prefix.parse(network).filter(p -> p.contains(address)).map(Ipv4Prefix::length).orElse(-1);
    }
}
