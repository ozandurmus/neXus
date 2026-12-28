package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/**
 * The answer to one {@link PathQuery} (F§4.7 output contract plus the A§4 {@code executive_summary} block). Never
 * persisted (decision D-2). Units are named by their opaque topology node id only; addresses, interface names, zones and
 * rule maps are the stored (unmasked) values -- projecting them for a viewer (aiview masking) is the API stage's job.
 * Lists are in a deterministic order: branches in exploration order (routes sorted by next hop, interface, route id),
 * hops by index.
 *
 * @param verdict     {@code ALLOWED | DENIED | PARTIAL | UNKNOWN | ALLOWED_TO_EDGE}
 * @param plain       {@code ALLOWED} with no caveat; a caveated allow is never plain
 * @param blockingHop the first DENIED hop of the first blocked branch ("who blocks this")
 */
public record PathResult(PathQuery query, String topologySnapshotId, Instant computedAt, String verdict, String reason,
        boolean plain, List<String> caveats, List<String> warnings, Ingress ingress, List<Branch> branches,
        boolean ecmpTruncated, boolean asymmetric, Optional<HopRef> blockingHop, ExecutiveSummary executiveSummary,
        String limitations) {

    public static final String LIMITATIONS = "Management intent only (stored inventory and policy), not observed traffic. "
            + "IPv4 only; source port not modelled; Check Point implied rules and anti-spoofing not evaluated; "
            + "return traffic is traced by routing only.";

    public PathResult {
        caveats = List.copyOf(caveats);
        warnings = List.copyOf(warnings);
        branches = List.copyOf(branches);
    }

    /**
     * How the first hop was found: {@code GIVEN} (hint) or {@code INFERRED}; {@code status} RESOLVED,
     * {@code RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE} or a reason. {@code setAside}: fabrics that hold the source network
     * and were not taken as a start; they are not among the {@code candidates}.
     */
    public record Ingress(String mode, String status, List<IngressCandidate> candidates, List<SetAside> setAside) {
        public Ingress {
            candidates = List.copyOf(candidates);
            setAside = List.copyOf(setAside);
        }

        public Ingress(String mode, String status, List<IngressCandidate> candidates) {
            this(mode, status, candidates, List.of());
        }
    }

    /** A fabric VRF set aside as a start because it has no route to the other end; named like a fabric hop. */
    public record SetAside(String nodeId, Optional<String> attachmentId, Optional<String> segmentId,
            Optional<String> routingTable, RoutingUnit unit) {
    }

    public record IngressCandidate(String nodeId, Optional<String> attachmentId, Optional<String> segmentId) {
    }

    public record HopRef(String branchId, int hopIndex) {
    }

    /**
     * One forward alternative (an ingress candidate or an ECMP choice). {@code termination} is DELIVERED,
     * EXITS_KNOWN_TOPOLOGY, BLOCKED or an UNKNOWN cause (NO_ROUTE, ROUTING_LOOP, HOP_LIMIT, ...).
     */
    public record Branch(String branchId, String verdict, String reason, String termination, List<Hop> hops,
            ReturnPath returnPath, List<String> caveats, List<String> warnings, Optional<Integer> blockingHopIndex) {
        public Branch {
            hops = List.copyOf(hops);
            caveats = List.copyOf(caveats);
            warnings = List.copyOf(warnings);
        }
    }

    /** Where a hop enters or leaves its unit. Every field may be empty (UNKNOWN). */
    public record Endpoint(Optional<String> attachmentId, Optional<String> segmentId, Optional<String> interfaceName,
            Optional<String> zone) {
        public static final Endpoint NONE = new Endpoint(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    }

    /** The {@code device_route} row a hop forwarded on (a reference; routes are never copied). */
    public record RouteUsed(String routeId, String destination, Optional<String> nextHop, Optional<String> interfaceName,
            String protocol, Optional<String> nextHopKind, boolean ecmpBranch) {
    }

    /** The A2 NAT outcome of a hop: status TRANSLATED / NO_TRANSLATION / UNKNOWN, the deciding rule(s). */
    public record NatApplied(String status, String reason, boolean applied, List<Map<String, Object>> rules,
            List<Map<String, Object>> undecidableRules) {
        public NatApplied {
            rules = List.copyOf(rules);
            undecidableRules = List.copyOf(undecidableRules);
        }
    }

    /** One A2 access evaluation, the PolicyLookup body pieces the hop view shows. */
    public record Security(String verdict, String reason, Optional<Map<String, Object>> decidingRule,
            List<Map<String, Object>> undecidableRules) {
        public Security {
            undecidableRules = List.copyOf(undecidableRules);
        }
    }

    /**
     * One unit on a branch. {@code ownVerdict} is the hop's own evaluation (ALLOWED / DENIED / UNKNOWN);
     * {@code verdict} is its place in the lattice: {@code CONDITIONAL} when an earlier hop is UNKNOWN and the own
     * evaluation is decided. {@code postNatSecurity} is present only for a Check Point hop with destination NAT.
     * When {@code policyStale}, the security fields are the last-known evaluation shown as context only.
     * {@code skippedExpired}: the rules the access evaluation left out because every schedule they use is proven expired,
     * with the instant that was judged at (empty when no access evaluation ran).
     * {@code fabricContracts}: a fabric hop's answer to what its contracts let through; it takes no part in any verdict.
     */
    public record Hop(int index, String nodeId, String nodeKind, String vendor, String context,
            Optional<String> routingTable, Optional<String> deviceId, Endpoint ingress, Endpoint egress, Tuple packetIn,
            Tuple packetOut, Optional<RouteUsed> route, Optional<NatApplied> nat, Optional<Security> security,
            Optional<Security> postNatSecurity, boolean policyStale, Optional<Instant> policyCollectedAt,
            String ownVerdict, String verdict, String reason, List<String> reasons, List<String> caveats,
            List<String> notes, Set<String> flags, Optional<HopPolicyEvaluator.ExpiredSkip> skippedExpired,
            Optional<RoutingUnit> routingUnit, Optional<FabricContracts> fabricContracts,
            Optional<Instant> installedListCollectedAt) {
        public Hop {
            installedListCollectedAt = installedListCollectedAt == null ? Optional.empty() : installedListCollectedAt;
            fabricContracts = fabricContracts == null ? Optional.empty() : fabricContracts;
            skippedExpired = skippedExpired == null ? Optional.empty() : skippedExpired;
            routingUnit = routingUnit == null ? Optional.empty() : routingUnit;
            reasons = List.copyOf(reasons);
            caveats = List.copyOf(caveats);
            notes = List.copyOf(notes);
            flags = Set.copyOf(flags);
        }

        /** A hop whose policy was not chosen by the list of installed policies. */
        public Hop(int index, String nodeId, String nodeKind, String vendor, String context,
                Optional<String> routingTable, Optional<String> deviceId, Endpoint ingress, Endpoint egress,
                Tuple packetIn, Tuple packetOut, Optional<RouteUsed> route, Optional<NatApplied> nat,
                Optional<Security> security, Optional<Security> postNatSecurity, boolean policyStale,
                Optional<Instant> policyCollectedAt, String ownVerdict, String verdict, String reason,
                List<String> reasons, List<String> caveats, List<String> notes, Set<String> flags,
                Optional<HopPolicyEvaluator.ExpiredSkip> skippedExpired, Optional<RoutingUnit> routingUnit,
                Optional<FabricContracts> fabricContracts) {
            this(index, nodeId, nodeKind, vendor, context, routingTable, deviceId, ingress, egress, packetIn, packetOut,
                    route, nat, security, postNatSecurity, policyStale, policyCollectedAt, ownVerdict, verdict, reason,
                    reasons, caveats, notes, flags, skippedExpired, routingUnit, fabricContracts, Optional.empty());
        }

        /** A hop with no contract question: every hop but a fabric one with contract evaluation on. */
        public Hop(int index, String nodeId, String nodeKind, String vendor, String context,
                Optional<String> routingTable, Optional<String> deviceId, Endpoint ingress, Endpoint egress,
                Tuple packetIn, Tuple packetOut, Optional<RouteUsed> route, Optional<NatApplied> nat,
                Optional<Security> security, Optional<Security> postNatSecurity, boolean policyStale,
                Optional<Instant> policyCollectedAt, String ownVerdict, String verdict, String reason,
                List<String> reasons, List<String> caveats, List<String> notes, Set<String> flags,
                Optional<HopPolicyEvaluator.ExpiredSkip> skippedExpired, Optional<RoutingUnit> routingUnit) {
            this(index, nodeId, nodeKind, vendor, context, routingTable, deviceId, ingress, egress, packetIn, packetOut,
                    route, nat, security, postNatSecurity, policyStale, policyCollectedAt, ownVerdict, verdict, reason,
                    reasons, caveats, notes, flags, skippedExpired, routingUnit, Optional.empty());
        }

        Hop withFabricContracts(FabricContracts answer, List<String> answeredCaveats) {
            return new Hop(index, nodeId, nodeKind, vendor, context, routingTable, deviceId, ingress, egress, packetIn,
                    packetOut, route, nat, security, postNatSecurity, policyStale, policyCollectedAt, ownVerdict, verdict,
                    reason, reasons, answeredCaveats, notes, flags, skippedExpired, routingUnit, Optional.of(answer),
                    installedListCollectedAt);
        }
    }

    /**
     * What the ACI contracts let through at one entry into a fabric VRF (ACI-contracts amendment 2026-12-25 §1 and §3.2).
     * Shown on its own hop only.
     *
     * @param answer    {@code PERMITTED | BLOCKED | PARTLY | UNKNOWN}
     * @param reason    empty only when permitted
     * @param pairs     the first {@link #MAX_PAIRS} candidate group pairs; empty when a side is unknown
     * @param pairCount every pair asked
     * @param notRead   the kinds of construct that are not proven absent
     */
    public record FabricContracts(String answer, Optional<String> reason, List<FabricPair> pairs, int pairCount,
            List<String> notRead) {
        public static final int MAX_PAIRS = 10;

        public FabricContracts {
            pairs = List.copyOf(pairs);
            notRead = List.copyOf(notRead);
        }
    }

    /** One candidate pair, its groups named by their stored pseudonym labels. */
    public record FabricPair(String sourceGroup, String destinationGroup, String answer, Optional<String> reason) {
    }

    /**
     * What a switch or fabric hop shows beyond its node id: the name the device list shows (raw here, masked by the
     * response layer) and when the evidence it forwarded on was read.
     */
    public record RoutingUnit(String deviceId, Optional<String> name, Instant evidenceAt, Optional<RoutingUnit> paired) {
        public RoutingUnit(String deviceId, Optional<String> name, Instant evidenceAt) {
            this(deviceId, name, evidenceAt, Optional.empty());
        }
    }

    /**
     * The routing-only return walk of one forward branch (§5, F§4.5). Status SYMMETRIC, ASYMMETRIC (the return
     * crosses a stateful unit the forward path did not, or skips one it did), INCOMPLETE (the walk ended without
     * proving either) or NOT_COMPUTED.
     */
    public record ReturnPath(String status, String reason, List<ReturnBranch> branches, List<SetAside> setAside) {
        public ReturnPath {
            branches = List.copyOf(branches);
            setAside = List.copyOf(setAside);
        }

        public ReturnPath(String status, String reason, List<ReturnBranch> branches) {
            this(status, reason, branches, List.of());
        }

        public static ReturnPath notComputed(String reason) {
            return new ReturnPath(PathReasons.NOT_COMPUTED, reason, List.of());
        }
    }

    public record ReturnBranch(String termination, String status, List<ReturnHop> hops) {
        public ReturnBranch {
            hops = List.copyOf(hops);
        }
    }

    /**
     * {@code source}/{@code destination} are the reverse packet after the inverse of the forward NAT at this unit
     * ({@code reverseTranslated}); the destination port of return traffic is the unmodelled source port.
     */
    public record ReturnHop(int index, String nodeId, String source, String destination, boolean reverseTranslated,
            Optional<RouteUsed> route, Endpoint egress, List<String> reasons, Optional<RoutingUnit> routingUnit) {
        public ReturnHop {
            reasons = List.copyOf(reasons);
            routingUnit = routingUnit == null ? Optional.empty() : routingUnit;
        }
    }

    /**
     * A§4 summary. The headline is template text over the verdict, hop index, reason code and rule number only -- never a
     * name or an address -- so it needs no masking.
     *
     * @param freshnessStatus {@code CURRENT}, or {@code STALE} when any hop's policy is stale or out of sync
     */
    public record ExecutiveSummary(String headline, List<HopRef> blockingHops, List<HopRef> unknownHops,
            boolean asymmetryDetected, int ecmpBranchCount, boolean ecmpTruncated, String freshnessStatus) {
        public ExecutiveSummary {
            blockingHops = List.copyOf(blockingHops);
            unknownHops = List.copyOf(unknownHops);
        }
    }
}
