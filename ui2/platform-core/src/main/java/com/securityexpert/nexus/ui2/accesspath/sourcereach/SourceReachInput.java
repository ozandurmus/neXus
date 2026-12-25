package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * What one source reach answer is computed from. Pure data: the caller reads the snapshots.
 *
 * @param sources       the pasted source addresses ({@code a.b.c.d} or {@code a.b.c.d/len}); one that cannot be read gets its
 *                      own answer saying so and stops nothing else
 * @param entry         the policy the traffic enters
 * @param others        every other stored policy; one with the entry policy's id is left out
 * @param sourceSubnets the source's own subnets where known ({@code a.b.c.d/len}); a pasted network is always its own subnet
 * @param asOf          schedules proven expired at this instant leave their rule out; {@code null}: no rule is left out
 * @param workLimit     rule comparisons one cell may take before it is UNKNOWN
 * @param rowLimit      rows computed per source; a row beyond is counted and not computed
 */
public record SourceReachInput(List<String> sources, Policy entry, List<Policy> others, List<String> sourceSubnets,
        Instant asOf, int workLimit, int rowLimit) {

    public static final int DEFAULT_WORK = 250_000;

    public SourceReachInput {
        sources = List.copyOf(sources);
        Objects.requireNonNull(entry, "entry");
        others = List.copyOf(others);
        sourceSubnets = sourceSubnets == null ? List.of() : List.copyOf(sourceSubnets);
        if (workLimit < 0) throw new IllegalArgumentException("SOURCE_REACH_WORK_LIMIT_INVALID");
        if (rowLimit < 0) throw new IllegalArgumentException("SOURCE_REACH_ROW_LIMIT_INVALID");
    }

    public SourceReachInput(List<String> sources, Policy entry, List<Policy> others, List<String> sourceSubnets,
            Instant asOf, int workLimit) {
        this(sources, entry, others, sourceSubnets, asOf, workLimit, SourceReachEvaluator.MAX_ROWS);
    }

    public SourceReachInput(List<String> sources, Policy entry, List<Policy> others) {
        this(sources, entry, others, List.of(), null, DEFAULT_WORK);
    }

    /**
     * One stored policy and what is known of its firewall beyond the rules.
     *
     * @param zones zone or interface name to the networks behind it, where known; a zone-limited rule is UNKNOWN for an
     *              address no zone (or more than one) covers
     */
    public record Policy(PolicySnapshot snapshot, RulePlacement placement, Map<String, List<String>> zones) {

        public Policy {
            Objects.requireNonNull(snapshot, "snapshot");
            placement = placement == null ? RulePlacement.policyLevel() : placement;
            zones = zones == null ? Map.of() : Map.copyOf(zones);
        }

        public Policy(PolicySnapshot snapshot) {
            this(snapshot, null, null);
        }
    }
}
