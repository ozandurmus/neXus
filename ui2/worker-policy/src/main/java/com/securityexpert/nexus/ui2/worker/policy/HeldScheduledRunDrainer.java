package com.securityexpert.nexus.ui2.worker.policy;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.jobs.policy.PanPolicyGates;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;

/**
 * Starts the scheduled policy collections that found their source busy (PO record 2026-11-26 Q6 safeguard 3; design section
 * 6.4 point 2). {@code afterDiscovery} records such a run in {@code policy_scheduled_run_hold}; every {@link #PERIOD_SECONDS}
 * seconds this pass hands the free sources' held runs to {@link PolicyCollectionRepository#drainHeldScheduledRuns}, which
 * enqueues the ordinary typed job. It applies the gate check {@code afterDiscovery} applies, per vendor: a vendor whose policy
 * gates are not all present keeps its holds and starts nothing. It sends nothing to a device and never throws into its
 * scheduler; one log line per pass that did something, counts and vendor words only.
 */
public final class HeldScheduledRunDrainer {
    public static final long PERIOD_SECONDS = 30;
    private static final System.Logger LOG = System.getLogger(HeldScheduledRunDrainer.class.getName());
    private final PolicyCollectionRepository repository;
    private final GateRegistryPort gates;

    public HeldScheduledRunDrainer(PolicyCollectionRepository repository, GateRegistryPort gates) {
        this.repository = repository; this.gates = gates;
    }

    /** One pass at {@code now} (explicit). Counts, or {@code null} when the pass failed; never throws. */
    public PolicyCollectionRepository.DrainCounts drainOnce(Instant now) {
        try {
            Set<String> startable = new LinkedHashSet<>();
            Set<String> withoutGates = new LinkedHashSet<>();
            try { CpPolicyGates.requireAll(gates); startable.add("check_point"); }
            catch (RuntimeException missing) { withoutGates.add("check_point"); }
            try { PanPolicyGates.requireAll(gates); startable.add("palo_alto"); }
            catch (RuntimeException missing) { withoutGates.add("palo_alto"); }
            if (!withoutGates.isEmpty())
                LOG.log(System.Logger.Level.WARNING, "POLICY_HELD_RUN_GATES_MISSING vendors=" + String.join(",", withoutGates));
            var counts = repository.drainHeldScheduledRuns(now, startable);
            if (counts.any()) LOG.log(System.Logger.Level.INFO, "POLICY_HELD_RUN_DRAIN started=" + counts.started()
                + " keptBusy=" + counts.keptBusy() + " expired=" + counts.expired() + " dropped=" + counts.dropped());
            return counts;
        } catch (RuntimeException failed) {
            LOG.log(System.Logger.Level.WARNING, "POLICY_HELD_RUN_DRAIN_FAILED " + failed.getClass().getSimpleName());
            return null;
        }
    }
}
