package com.securityexpert.nexus.ui2.service.policy;

import java.util.concurrent.Semaphore;
import org.springframework.stereotype.Component;

/**
 * The one-permit lock the background policy passes share (Policy Insights S4 contract section 9, ratified answer Q6): the fleet hygiene
 * summary tick ({@link PolicyHygieneFleetSummary#keepCurrent}) and the insight count writer ({@link PolicyInsightCountWriter#tick}) take it
 * before any analysis, so background work holds at most one of the two analysis slots of {@link PolicyQueryService} and an operator's
 * request always finds the other. The hygiene tick waits for it; the count writer skips its tick when it is taken.
 */
@Component
public class PolicyBackgroundLock {
    private final Semaphore permit = new Semaphore(1, true);

    /** Takes the lock, waiting for it (the fleet hygiene tick). */
    public void acquire() { permit.acquireUninterruptibly(); }

    /** Takes the lock only when it is free now (the count writer); false means "skip this tick". */
    public boolean tryAcquire() { return permit.tryAcquire(); }

    public void release() { permit.release(); }

    /** Whether a background pass holds the lock now (tests). */
    boolean held() { return permit.availablePermits() == 0; }
}
