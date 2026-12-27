package com.securityexpert.nexus.ui2.worker.rulechange;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeJob;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.worker.health.LoopBeat;

/**
 * Claim loop of the {@code ui2-change} pod: {@link RuleChangeJob#CAPABILITIES} only, one job at a time (so one job per
 * manager), lease renewed while the run lasts. With the process lock off it claims nothing.
 */
public final class RuleChangeClaimLoop {

    private static final Logger LOG = Logger.getLogger(RuleChangeClaimLoop.class.getName());

    private final String workerId;
    private final RuleChangeLock lock;
    private final JobLeaseRepository leases;
    private final RuleChangeRunExecutor executor;
    private final Duration leaseDuration;
    private final Duration idlePollInterval;
    private final BooleanSupplier drainCheck;
    private final Clock clock = Clock.systemUTC();
    private volatile boolean running = true;
    private volatile LoopBeat liveness = LoopBeat.NONE;

    public RuleChangeClaimLoop(String workerId, RuleChangeLock lock, JobLeaseRepository leases,
            RuleChangeRunExecutor executor, Duration leaseDuration, Duration idlePollInterval,
            BooleanSupplier drainCheck) {
        this.workerId = Objects.requireNonNull(workerId, "workerId");
        this.lock = Objects.requireNonNull(lock, "lock");
        this.leases = Objects.requireNonNull(leases, "leases");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.leaseDuration = Objects.requireNonNull(leaseDuration, "leaseDuration");
        this.idlePollInterval = Objects.requireNonNull(idlePollInterval, "idlePollInterval");
        this.drainCheck = Objects.requireNonNull(drainCheck, "drainCheck");
    }

    public RuleChangeClaimLoop withLiveness(LoopBeat beat) {
        this.liveness = Objects.requireNonNull(beat, "beat");
        return this;
    }

    public boolean runSingleIteration() {
        if (!running || drainCheck.getAsBoolean()) {
            return false;
        }
        settleLeftExecuting();
        if (!lock.enabled()) {
            return false;
        }
        Optional<ClaimedJob> claimedOpt = leases.claimNext(workerId, RuleChangeJob.CAPABILITIES, leaseDuration);
        if (claimedOpt.isEmpty()) {
            executor.settleCancelled();
            return false;
        }
        ClaimedJob claimed = claimedOpt.get();
        liveness.jobStarted();
        AtomicBoolean leaseLost = new AtomicBoolean(false);
        AtomicReference<Instant> validUntil = new AtomicReference<>(clock.instant().plus(leaseDuration));
        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "rule-change-lease-heartbeat");
            thread.setDaemon(true);
            return thread;
        });
        long period = Math.max(200L, leaseDuration.toMillis() / 3L);
        ScheduledFuture<?> heartbeat = scheduler.scheduleAtFixedRate(() -> {
            try {
                if (leases.heartbeat(claimed.jobId(), claimed.leaseEpoch(), leaseDuration)) {
                    validUntil.set(clock.instant().plus(leaseDuration));
                } else {
                    leaseLost.set(true);
                }
            } catch (RuntimeException unavailable) {
                LOG.log(Level.WARNING, "rule_change_lease_heartbeat_error: job_id=" + claimed.jobId(), unavailable);
            }
        }, period, period, TimeUnit.MILLISECONDS);
        try {
            executor.execute(claimed, () -> leaseLost.get() || !clock.instant().isBefore(validUntil.get()));
        } finally {
            heartbeat.cancel(false);
            scheduler.shutdownNow();
        }
        return true;
    }

    /** Sends nothing to a manager, so it needs no process lock; a failure here must not keep the queue from running. */
    private void settleLeftExecuting() {
        try {
            executor.settleLeftExecuting();
        } catch (RuntimeException unavailable) {
            LOG.log(Level.WARNING, "rule_change_left_executing_not_settled", unavailable);
        }
    }

    public void runLoop() {
        try {
            while (running) {
                try {
                    boolean claimed;
                    liveness.tick();
                    try {
                        claimed = runSingleIteration();
                    } finally {
                        liveness.idle();
                    }
                    if (!claimed && running) {
                        Thread.sleep(idlePollInterval.toMillis());
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (RuntimeException e) {
                    LOG.log(Level.WARNING, "rule_change_claim_iteration_failed", e);
                    try {
                        Thread.sleep(idlePollInterval.toMillis());
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        } finally {
            liveness.stopped();
        }
    }

    public void requestStop() {
        this.running = false;
    }
}
