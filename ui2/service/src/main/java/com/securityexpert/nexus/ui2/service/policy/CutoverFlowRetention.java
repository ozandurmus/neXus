package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.Clock;
import com.securityexpert.nexus.ui2.persistence.policy.CutoverRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Retention of cutover assessment flows (PO decision record 2026-11-14, item 5, Q7: "90 days for flows and watch
 * records; verdicts kept with their segment"). Once an hour it removes the flow and missing-rule rows of assessments
 * created more than the stored number of days ago ({@value #DEFAULT_RETENTION_DAYS} until a security_admin changes it,
 * range {@value #MIN_DAYS} to {@value #MAX_DAYS}). The assessment row, its verdict and its summary counts are never
 * touched; the flows read then answers {@code flowsExpired} so an expired assessment never reads as "no flows".
 *
 * <p>Configurable, not constant (PO 2026-12-02 01:00): the days and the janitor switch live in the singleton
 * {@code cutover_settings} row and are read through the repository with a {@value #CACHE_SECONDS} s in-memory cache on the
 * injected clock. Any read failure falls back to the default days and "on" (logged once), so a settings outage never
 * switches retention off or stretches it. The property below stays the hard off.</p>
 *
 * <p>Bounded passes: at most {@value #MAX_ASSESSMENTS} assessments, one short transaction each (an assessment's rows go
 * together, never split), and no further assessment is started once {@value #MAX_ROWS} rows were removed in the pass.
 * A failed assessment is retried on the next pass. The log carries counts and exception class names only: never an
 * assessment id, a segment name or an address. Two replicas running a pass at once remove each row once (the delete is
 * idempotent). The janitor runs only while {@code ui2.cutover.flow-retention.enabled} is true (the hard off) AND the
 * stored switch is on; the read side stays either way.</p>
 */
@Service
public class CutoverFlowRetention {
    /** The ratified default (PO decision record 2026-11-14, Q7); the live value is the stored one, see {@link #retentionDays()}. */
    public static final int DEFAULT_RETENTION_DAYS = 90;
    /** The accepted range of the stored value (also the database CHECK). */
    public static final int MIN_DAYS = 7, MAX_DAYS = 1825;
    static final int CACHE_SECONDS = 60;
    static final Duration CACHE_TTL = Duration.ofSeconds(CACHE_SECONDS);
    static final int MAX_ASSESSMENTS = 50;
    static final long MAX_ROWS = 50_000;
    static final String ACTOR = "system:cutover-flow-retention";
    static final String TAG = "[CUTOVER_FLOW_RETENTION]";
    private static final System.Logger LOG = System.getLogger(CutoverFlowRetention.class.getName());

    /** Where a pass line goes; the service log in production, a list in tests. */
    interface Log { void line(System.Logger.Level level, String message); }

    /** One pass: assessments whose flows were removed, rows removed, assessments that failed (retried next pass). */
    record Pass(int assessments, long rows, int failures) {}

    /** One read of the settings: the live days, the stored switch, and whether the values are the stored ones. */
    public record Live(int days, boolean storedEnabled, Instant updatedAt, String updatedBy, boolean stored) {}

    private record Cached(Live live, Instant loadedAt) {}

    private final CutoverRepository repository;
    private final boolean enabled;
    private final Clock clock;
    private final AtomicBoolean readFailureLogged = new AtomicBoolean();
    private volatile Cached cached;
    private Log log = (level, message) -> LOG.log(level, message);

    @Autowired
    public CutoverFlowRetention(TransactionBoundary transactions, @Value("${ui2.cutover.flow-retention.enabled:true}") boolean enabled, Clock clock) {
        this(new CutoverRepository(transactions), enabled, clock);
    }
    public CutoverFlowRetention(CutoverRepository repository, boolean enabled, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository"); this.enabled = enabled;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    CutoverFlowRetention withLog(Log sink) { this.log = Objects.requireNonNull(sink, "sink"); return this; }

    /** The property switch (the hard off); the janitor also needs {@link Live#storedEnabled()}. */
    public boolean enabled() { return enabled; }

    /** The stored settings, from the cache while it is younger than the TTL; the defaults (and "on") on any read failure. */
    public Live live() {
        Instant now = clock.now();
        Cached hit = cached;
        if (hit != null && now.isBefore(hit.loadedAt().plus(CACHE_TTL)) && !now.isBefore(hit.loadedAt())) return hit.live();
        Live fresh;
        try {
            fresh = repository.settings().filter(row -> row.flowRetentionDays() >= MIN_DAYS && row.flowRetentionDays() <= MAX_DAYS)
                .map(row -> new Live(row.flowRetentionDays(), row.retentionEnabled(), row.updatedAt(), row.updatedBy(), true))
                .orElseGet(CutoverFlowRetention::defaults);
            readFailureLogged.set(false);
        } catch (RuntimeException failure) {
            if (readFailureLogged.compareAndSet(false, true))
                log.line(System.Logger.Level.WARNING, TAG + " the settings read failed (" + failure.getClass().getSimpleName()
                    + "); the default " + DEFAULT_RETENTION_DAYS + " days and 'on' apply until it succeeds");
            fresh = defaults();
        }
        cached = new Cached(fresh, now);
        return fresh;
    }

    private static Live defaults() { return new Live(DEFAULT_RETENTION_DAYS, true, null, null, false); }

    /** The days after which an assessment's flow rows are removed, as stored now. */
    public int retentionDays() { return live().days(); }

    /**
     * Stores the given keys (null keeps the stored value; equal values are a no-op) and returns the stored row as it is now.
     * The caller validates the range first.
     */
    public Live update(Integer days, Boolean storedEnabled, String actor) {
        repository.writeSettings(days, storedEnabled, actor);
        refresh();
        return live();
    }

    /** Drops the cached value so the next read sees a write at once (the writing replica; the others follow within the TTL). */
    public void refresh() { cached = null; }

    /** True when the assessment is past retention and its flow rows were removed (see {@link CutoverRepository#flowsExpired}). */
    public boolean flowsExpired(String assessmentId) { return repository.flowsExpired(assessmentId, retentionDays()); }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 600_000)
    public void tick() {
        if (enabled) pass();
    }

    Pass pass() {
        Live live = live();
        if (!live.storedEnabled()) return new Pass(0, 0, 0);
        int days = live.days();
        List<String> expired;
        try {
            expired = repository.expiredAssessmentsWithFlows(days, MAX_ASSESSMENTS);
        } catch (RuntimeException failure) {
            log.line(System.Logger.Level.WARNING, TAG + " pass skipped: the expired-assessment read failed (" + failure.getClass().getSimpleName()
                + "); 0 assessments, 0 flow rows removed; retried next pass");
            return new Pass(0, 0, 1);
        }
        int assessments = 0, failures = 0;
        long rows = 0;
        var failureClasses = new TreeSet<String>();
        for (String id : expired) {
            if (rows >= MAX_ROWS) break;
            try {
                int removed = repository.deleteExpiredFlows(id, days, ACTOR);
                if (removed > 0) { assessments++; rows += removed; }
            } catch (RuntimeException failure) {
                failures++; failureClasses.add(failure.getClass().getSimpleName());
            }
        }
        String line = TAG + " pass: " + assessments + " assessment(s) past " + days + " days, " + rows + " flow row(s) removed";
        if (failures == 0) log.line(System.Logger.Level.INFO, line);
        else log.line(System.Logger.Level.WARNING, line + "; " + failures + " assessment(s) failed (" + String.join(", ", failureClasses)
            + "), retried next pass");
        return new Pass(assessments, rows, failures);
    }
}
