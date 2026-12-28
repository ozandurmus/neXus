package com.securityexpert.nexus.ui2.worker.rulechange;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;

/**
 * Tests only: the job engine's side, as far as a run uses it. A cancellation of a claimed job ends it at once, as the real
 * engine does: the lease can no longer be renewed and only {@link #cancelledByRequest} tells why.
 */
public final class EngineLeases implements JobLeaseRepository {
    public volatile JobState state = JobState.CLAIMED;
    public volatile boolean cancelled;
    public String claimable;
    public String cancelledJob;
    public volatile int heartbeats;
    /** The terminal reason of the last transition that had one. */
    public volatile String reason;
    /** The process dies before the second engine state change of a run's end. */
    public boolean diesBeforeTheEnd;

    public void cancel() {
        cancelled = true;
        state = JobState.CANCELLED;
    }

    @Override
    public Optional<ClaimedJob> claimNext(String workerId, List<String> capabilities, Duration lease) {
        return Optional.ofNullable(claimable).map(id -> new ClaimedJob(id, 1));
    }

    @Override
    public boolean heartbeat(String jobId, long leaseEpoch, Duration leaseDuration) {
        heartbeats++;
        return !cancelled;
    }

    @Override
    public boolean cancelledByRequest(String jobId, long leaseEpoch) {
        return cancelled;
    }

    @Override
    public List<ClaimedJob> findCancelledAfterClaim(List<String> capabilities) {
        return cancelledJob == null ? List.of() : List.of(new ClaimedJob(cancelledJob, 1));
    }

    @Override
    public boolean transitionState(String jobId, long leaseEpoch, JobState expectedFrom, JobState to,
            String actorFingerprint, String actionId) {
        if (diesBeforeTheEnd && expectedFrom == JobState.EXECUTING) {
            diesBeforeTheEnd = false;
            throw new InMemoryRunRecords.Killed();
        }
        if (state != expectedFrom || !expectedFrom.canTransitionTo(to)) {
            return false;
        }
        state = to;
        return true;
    }

    @Override
    public boolean transitionState(String jobId, long leaseEpoch, JobState expectedFrom, JobState to,
            String actorFingerprint, String actionId, String terminalReason) {
        boolean moved = transitionState(jobId, leaseEpoch, expectedFrom, to, actorFingerprint, actionId);
        if (moved) {
            reason = terminalReason;
        }
        return moved;
    }

    @Override
    public List<ClaimedJob> findExpiredWithNoAttempt() {
        return List.of();
    }

    @Override
    public List<ClaimedJob> findExpiredAllBoundaryNo() {
        return List.of();
    }

    @Override
    public List<ClaimedJob> findExpiredUnconfirmedYes() {
        return List.of();
    }
}
