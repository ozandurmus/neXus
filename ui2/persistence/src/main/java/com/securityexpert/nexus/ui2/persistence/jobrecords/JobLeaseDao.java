package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

/**
 * The raw, plain-typed leasing/fencing DAO (C2 §4). Declared here, not in
 * {@code job-engine}, because it touches jOOQ directly and {@code
 * persistence} never depends on {@code job-engine} (DIR-3). {@code
 * job-engine.jobs.lease.PersistenceJobLeaseRepository} adapts this into
 * {@code job-engine}'s own {@code JobLeaseRepository} port, translating
 * {@code JobState} to/from the plain {@code String} state values used
 * here -- the same pattern {@code DeviceRepository}/{@code
 * PersistenceDeviceEnrollmentReadPort} already establishes.
 */
public interface JobLeaseDao {

    /** C2 §4.1's single atomic claim statement, verbatim (see {@code ClaimStatementText} in job-engine). */
    Optional<ClaimedJobRow> claimNext(String workerId, List<String> eligibleCapabilityIds, Duration leaseDuration);

    default boolean cancellationRequested(String jobId, long leaseEpoch) { return false; }

    /** V458 {@code ui2_job_manager_reads_paused}: one definition for the claim check and the pause's cancel selection. */
    default boolean managerReadsPaused(String jobId) { return false; }

    default List<ClaimedJobRow> findExpiredCancellationRequests() { return List.of(); }

    default boolean cancelledByRequest(String jobId, long leaseEpoch) { return false; }

    default List<ClaimedJobRow> findCancelledAfterClaim(List<String> capabilityIds) { return List.of(); }

    default long retryBudgetUsed(String jobId, long epoch) { return epoch; }

    boolean heartbeat(String jobId, long leaseEpoch, Duration leaseDuration);

    /** {@code expectedFromState}/{@code toState} are the plain {@code JobState} enum names. */
    boolean transitionState(String jobId, long leaseEpoch, String expectedFromState, String toState,
            String actorFingerprint, String actionId);

    default boolean transitionState(String jobId, long leaseEpoch, String expectedFromState, String toState,
            String actorFingerprint, String actionId, String terminalReason) {
        return transitionState(jobId, leaseEpoch, expectedFromState, toState, actorFingerprint, actionId);
    }

    List<ClaimedJobRow> findExpiredWithNoAttempt();

    List<ClaimedJobRow> findExpiredAllBoundaryNo();

    /** Every write of the job is answered and none of its sends is open: it stopped partway between two steps. */
    default List<ClaimedJobRow> findExpiredAnsweredWrites() { return List.of(); }

    List<ClaimedJobRow> findExpiredUnconfirmedYes();
}
