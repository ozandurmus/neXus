package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.platform.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.TreeSet;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Retention of Policy Insights counter samples (V406; counter samples contract section 4, ratified answer Q1: 120 days). Once an hour it
 * removes the collections recorded more than the configured number of days ago, oldest first, together with their samples, in bounded
 * passes: at most {@value #MAX_COLLECTIONS} collections and {@value #MAX_ROWS} sample rows per pass, one short transaction per
 * collection (its samples, then its collection row; never split). A failed collection is retried on the next pass.
 *
 * <p>Switches (properties; a stored-setting screen is not part of the contract): {@code ui2.policy-insights.counter-samples.retention-days}
 * (default {@value #DEFAULT_RETENTION_DAYS}; a value below one reads as the default) and
 * {@code ui2.policy-insights.counter-samples.retention.enabled} (default true; false stops pruning only, never sampling or reading).
 * Sampling itself is {@code ui2.policy-insights.counter-samples.enabled} (default false) and is not read here.</p>
 *
 * <p>The log carries counts and exception class names only: never a policy id, a rule key or a counter. A failed read of the expired set
 * ends the pass as "skipped" with a warning, and the pass line always reports {@code failures}; a pass never silently skips. When the
 * oldest remaining collection is more than retention plus {@value #OVERDUE_GRACE_DAYS} days old, each pass also warns with the count of
 * overdue collections. Two replicas pruning at once remove each row once (the delete is idempotent). The evaluation time is the injected
 * clock's, passed down as a parameter.</p>
 */
@Service
public class PolicyCounterSampleRetention {
    public static final int DEFAULT_RETENTION_DAYS = 120;
    static final int MAX_COLLECTIONS = 50;
    static final long MAX_ROWS = 200_000;
    static final int OVERDUE_GRACE_DAYS = 7;
    static final String TAG = "[POLICY_COUNTER_SAMPLE_RETENTION]";
    private static final System.Logger LOG = System.getLogger(PolicyCounterSampleRetention.class.getName());

    /** Where a pass line goes; the service log in production, a list in tests. */
    interface Log { void line(System.Logger.Level level, String message); }

    /** One pass: collections removed, sample rows removed, collections that failed (retried next pass). */
    record Pass(int collections, long rows, int failures) {}

    private final PolicyCounterSampleRepository repository;
    private final boolean enabled;
    private final int retentionDays;
    private final Clock clock;
    private Log log = (level, message) -> LOG.log(level, message);

    @Autowired
    public PolicyCounterSampleRetention(TransactionBoundary transactions,
            @Value("${ui2.policy-insights.counter-samples.retention.enabled:true}") boolean enabled,
            @Value("${ui2.policy-insights.counter-samples.retention-days:120}") int retentionDays, Clock clock) {
        this(new PolicyCounterSampleRepository(transactions), enabled, retentionDays, clock);
    }

    PolicyCounterSampleRetention(PolicyCounterSampleRepository repository, boolean enabled, int retentionDays, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.enabled = enabled;
        this.retentionDays = retentionDays >= 1 ? retentionDays : DEFAULT_RETENTION_DAYS;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    PolicyCounterSampleRetention withLog(Log sink) { this.log = Objects.requireNonNull(sink, "sink"); return this; }

    /** The pruner switch; false stops pruning only. */
    public boolean enabled() { return enabled; }

    public int retentionDays() { return retentionDays; }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 600_000)
    public void tick() {
        if (enabled) pass(clock.now());
    }

    Pass pass(Instant now) {
        Instant cutoff = now.minus(Duration.ofDays(retentionDays));
        List<Long> expired;
        try {
            expired = repository.expiredCollectionIds(cutoff, MAX_COLLECTIONS);
        } catch (RuntimeException failure) {
            log.line(System.Logger.Level.WARNING, TAG + " pass skipped: the expired-collection read failed (" + failure.getClass().getSimpleName()
                + "); 0 collections, 0 sample rows removed; retried next pass");
            return new Pass(0, 0, 1);
        }
        int collections = 0, failures = 0;
        long rows = 0;
        var failureClasses = new TreeSet<String>();
        for (Long id : expired) {
            if (rows >= MAX_ROWS) break;
            try {
                var removed = repository.deleteCollection(id, cutoff);
                if (removed.collections() > 0) { collections++; rows += removed.samples(); }
            } catch (RuntimeException failure) {
                failures++; failureClasses.add(failure.getClass().getSimpleName());
            }
        }
        String line = TAG + " pass: " + collections + " collection(s) past " + retentionDays + " days, " + rows + " sample row(s) removed";
        if (failures == 0) log.line(System.Logger.Level.INFO, line);
        else log.line(System.Logger.Level.WARNING, line + "; " + failures + " collection(s) failed (" + String.join(", ", failureClasses)
            + "), retried next pass");
        try {
            long overdue = repository.collectionsBefore(cutoff.minus(Duration.ofDays(OVERDUE_GRACE_DAYS)));
            if (overdue > 0) log.line(System.Logger.Level.WARNING, TAG + " overdue: " + overdue + " collection(s) are more than "
                + OVERDUE_GRACE_DAYS + " days past retention; the pruner is behind");
        } catch (RuntimeException failure) {
            log.line(System.Logger.Level.WARNING, TAG + " the overdue count could not be read (" + failure.getClass().getSimpleName() + ")");
        }
        return new Pass(collections, rows, failures);
    }
}
