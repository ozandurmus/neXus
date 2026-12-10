package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.policy.PolicyDistinctRules;
import java.time.Clock;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The distinct-rule summary, counted off the request path and kept by the set of snapshot versions (fingerprint). A catalog request
 * calls {@link #want} with the fingerprint it read and {@link #answer()}; neither waits for a pass. Stale-while-revalidate: the last
 * good summary keeps being answered, with its own {@code countedAt}, until a pass for the newer fingerprint succeeds. A failed pass
 * is not retried for the same fingerprint (a new snapshot version retries it). The memory kept is the counts only; the pass's
 * working sets are dropped with it. The clock is the refresher's: the counting itself reads none.
 */
final class PolicyDistinctRuleCache {
    /** One counting pass over the stored snapshots; reads no clock, the caller passes the time of the pass. */
    @FunctionalInterface
    interface Pass { PolicyDistinctRules.Summary count(java.time.Instant countedAt); }

    private record Good(String fingerprint, PolicyDistinctRules.Summary summary) {}
    private final Pass pass;
    private final Executor executor;
    private final Clock clock;
    private final AtomicBoolean running = new AtomicBoolean();
    private volatile String wanted;
    private volatile Good good;
    private volatile String failedFor;

    PolicyDistinctRuleCache(Pass pass, Executor executor, Clock clock) {
        this.pass = Objects.requireNonNull(pass);
        this.executor = Objects.requireNonNull(executor);
        this.clock = Objects.requireNonNull(clock);
    }

    /** Says which set of snapshot versions is current and starts a pass when it was not counted (or failed) yet. Never waits. */
    void want(String fingerprint) {
        wanted = Objects.requireNonNull(fingerprint);
        kick();
    }

    private void kick() {
        String target = wanted;
        Good counted = good;
        if (target == null || (counted != null && counted.fingerprint().equals(target)) || target.equals(failedFor)) return;
        if (!running.compareAndSet(false, true)) return;
        try {
            executor.execute(() -> run(target));
        } catch (RejectedExecutionException refused) {
            running.set(false);
        }
    }

    private void run(String target) {
        try {
            var summary = pass.count(clock.instant());
            good = new Good(target, summary);
            failedFor = null;
        } catch (RuntimeException failed) {
            failedFor = target;
        } finally {
            running.set(false);
            // the snapshots changed while this pass ran: count the newer set now
            kick();
        }
    }

    /** The snapshot versions could not be read: the last good summary flagged as not current, or UNKNOWN when there is none. */
    PolicyDistinctRules.Answer unreadable() {
        Good counted = good;
        if (counted == null) return PolicyDistinctRules.Answer.unknown(PolicyDistinctRules.COUNT_FAILED);
        return new PolicyDistinctRules.Answer(PolicyDistinctRules.State.COUNTED, null, counted.summary(), true, true);
    }

    PolicyDistinctRules.Answer answer() {
        Good counted = good;
        String target = wanted;
        boolean failed = failedFor != null && failedFor.equals(target);
        if (counted == null) return failed ? PolicyDistinctRules.Answer.unknown(PolicyDistinctRules.COUNT_FAILED) : PolicyDistinctRules.Answer.NOT_COUNTED_YET;
        return new PolicyDistinctRules.Answer(PolicyDistinctRules.State.COUNTED, null, counted.summary(),
            target != null && !counted.fingerprint().equals(target), failed);
    }
}
