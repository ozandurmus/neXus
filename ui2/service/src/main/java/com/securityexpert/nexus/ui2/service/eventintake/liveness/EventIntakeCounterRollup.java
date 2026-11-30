package com.securityexpert.nexus.ui2.service.eventintake.liveness;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe in-memory counter rollup and write-amplification governor for policy-change event
 * intake.
 *
 * <p>Implements {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §4.6–§4.7:
 * <ul>
 *   <li>Per-source hourly transition-row cap ({@value #MAX_TRANSITION_ROWS_PER_SOURCE_PER_HOUR}
 *       rows/source/hour); excess acquisitions increment {@link OutcomeKind#CAPPED}.</li>
 *   <li>In-memory outcome counter accumulation per {@code (sourceId, hourBucket)} and unenrolled
 *       drop accumulation per {@code (hourBucket, UnenrolledAddressClass)}, atomically drained
 *       for periodic flush.</li>
 *   <li>24-hour rolling UTC date-pair dedupe window {@code (today, yesterday)} with explicit
 *       cutoff {@code now - 24h}.</li>
 * </ul>
 */
public final class EventIntakeCounterRollup {

    /** Hard cap on {@code policy_change_event} transition rows per source per UTC hour (§4.7). */
    public static final int MAX_TRANSITION_ROWS_PER_SOURCE_PER_HOUR = 60;

    /** Rolling deduplication lookback window (§4.7). */
    public static final Duration DEDUPE_WINDOW = Duration.ofHours(24);

    /** Closed set of non-transition outcome kinds accumulated per {@code (sourceId, hourBucket)}. */
    public enum OutcomeKind {
        DEBOUNCED,
        CAPPED,
        DUPLICATE,
        NOT_TRIGGERED_IDENTITY,
        NOT_TRIGGERED_FAILED_INSTALL,
        NOT_ALLOWLISTED,
        UNPARSABLE,
        OVERSIZE,
        RATE_DROPPED,
        QUEUE_FULL,
        TRANSPORT_DOWNGRADE_REFUSED
    }

    /** Composite key for per-source hourly outcome counters. */
    public record SourceHourKey(UUID sourceId, Instant hourBucket) {
        public SourceHourKey {
            Objects.requireNonNull(sourceId, "sourceId must not be null");
            Objects.requireNonNull(hourBucket, "hourBucket must not be null");
            hourBucket = hourBucket.truncatedTo(ChronoUnit.HOURS);
        }
    }

    /** Composite key for unenrolled drop counters (closed address class only, never raw IP). */
    public record UnenrolledHourKey(Instant hourBucket, UnenrolledAddressClass addressClass) {
        public UnenrolledHourKey {
            Objects.requireNonNull(hourBucket, "hourBucket must not be null");
            Objects.requireNonNull(addressClass, "addressClass must not be null");
            hourBucket = hourBucket.truncatedTo(ChronoUnit.HOURS);
        }
    }

    /** Immutable snapshot returned by {@link #drain()} for periodic single-row upsert flushing. */
    public record RollupSnapshot(
            Map<SourceHourKey, Map<OutcomeKind, Long>> sourceOutcomeCounts,
            Map<UnenrolledHourKey, Long> unenrolledDropCounts
    ) {
        public RollupSnapshot {
            Objects.requireNonNull(sourceOutcomeCounts, "sourceOutcomeCounts must not be null");
            Objects.requireNonNull(unenrolledDropCounts, "unenrolledDropCounts must not be null");
            Map<SourceHourKey, Map<OutcomeKind, Long>> outerCopy = new LinkedHashMap<>(sourceOutcomeCounts.size());
            for (Map.Entry<SourceHourKey, Map<OutcomeKind, Long>> entry : sourceOutcomeCounts.entrySet()) {
                outerCopy.put(entry.getKey(), Map.copyOf(entry.getValue()));
            }
            sourceOutcomeCounts = Collections.unmodifiableMap(outerCopy);
            unenrolledDropCounts = Map.copyOf(unenrolledDropCounts);
        }

        public boolean isEmpty() {
            return sourceOutcomeCounts.isEmpty() && unenrolledDropCounts.isEmpty();
        }
    }

    /** 24-hour rolling UTC date-pair dedupe window ({@code dedupe_bucket, dedupe_bucket - 1}). */
    public record DedupeWindow(LocalDate today, LocalDate yesterday, Instant cutoff) {
        public DedupeWindow {
            Objects.requireNonNull(today, "today must not be null");
            Objects.requireNonNull(yesterday, "yesterday must not be null");
            Objects.requireNonNull(cutoff, "cutoff must not be null");
        }
    }

    private final ReentrantReadWriteLock drainLock = new ReentrantReadWriteLock();
    private ConcurrentHashMap<SourceHourKey, LongAdder[]> sourceCounters = new ConcurrentHashMap<>();
    private ConcurrentHashMap<UnenrolledHourKey, LongAdder> unenrolledCounters = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<SourceHourKey, AtomicInteger> transitionRowCounts = new ConcurrentHashMap<>();

    /**
     * Truncates an {@link Instant} to its UTC hour bucket.
     */
    public static Instant hourBucketOf(Instant timestamp) {
        Objects.requireNonNull(timestamp, "timestamp must not be null");
        return timestamp.truncatedTo(ChronoUnit.HOURS);
    }

    /**
     * Computes the 24-hour rolling UTC date-pair dedupe window for {@code now} (§4.7).
     */
    public static DedupeWindow dedupeBucketsFor(Instant now) {
        Objects.requireNonNull(now, "now must not be null");
        LocalDate todayUtc = now.atZone(ZoneOffset.UTC).toLocalDate();
        LocalDate yesterdayUtc = todayUtc.minusDays(1);
        Instant cutoff = now.minus(DEDUPE_WINDOW);
        return new DedupeWindow(todayUtc, yesterdayUtc, cutoff);
    }

    /**
     * Increments an outcome counter for {@code (sourceId, hourBucketOf(now))} by 1.
     */
    public void incrementOutcome(UUID sourceId, Instant now, OutcomeKind outcomeKind) {
        incrementOutcome(sourceId, now, outcomeKind, 1L);
    }

    /**
     * Increments an outcome counter for {@code (sourceId, hourBucketOf(now))} by {@code delta}.
     */
    public void incrementOutcome(UUID sourceId, Instant now, OutcomeKind outcomeKind, long delta) {
        Objects.requireNonNull(sourceId, "sourceId must not be null");
        Objects.requireNonNull(now, "now must not be null");
        Objects.requireNonNull(outcomeKind, "outcomeKind must not be null");
        if (delta <= 0) {
            throw new IllegalArgumentException("delta must be positive");
        }
        SourceHourKey key = new SourceHourKey(sourceId, hourBucketOf(now));
        drainLock.readLock().lock();
        try {
            LongAdder[] adders = sourceCounters.computeIfAbsent(key, ignored -> newOutcomeAdders());
            adders[outcomeKind.ordinal()].add(delta);
        } finally {
            drainLock.readLock().unlock();
        }
    }

    /**
     * Classifies an unenrolled sender's {@link InetAddress} into {@link UnenrolledAddressClass}
     * and increments the hourly drop counter without retaining the IP address.
     */
    public UnenrolledAddressClass recordUnenrolledDrop(InetAddress sourceAddress, Instant now) {
        Objects.requireNonNull(sourceAddress, "sourceAddress must not be null");
        UnenrolledAddressClass addressClass = UnenrolledAddressClass.classify(sourceAddress);
        recordUnenrolledDrop(addressClass, now);
        return addressClass;
    }

    /**
     * Increments the hourly unenrolled drop counter for an already-classified
     * {@link UnenrolledAddressClass}.
     */
    public void recordUnenrolledDrop(UnenrolledAddressClass addressClass, Instant now) {
        Objects.requireNonNull(addressClass, "addressClass must not be null");
        Objects.requireNonNull(now, "now must not be null");
        UnenrolledHourKey key = new UnenrolledHourKey(hourBucketOf(now), addressClass);
        drainLock.readLock().lock();
        try {
            unenrolledCounters.computeIfAbsent(key, ignored -> new LongAdder()).increment();
        } finally {
            drainLock.readLock().unlock();
        }
    }

    /**
     * Attempts to acquire one {@code policy_change_event} transition-row slot for
     * {@code (sourceId, hourBucketOf(now))} under the hard cap of
     * {@value #MAX_TRANSITION_ROWS_PER_SOURCE_PER_HOUR} rows per source per UTC hour.
     *
     * <p>Returns {@code true} for the first 60 calls in an hour bucket and {@code false}
     * thereafter, incrementing {@link OutcomeKind#CAPPED} on every refused acquisition.
     * Calling {@link #drain()} flushes accumulated outcome counters without resetting the
     * active hour's transition-row cap.
     */
    public boolean tryAcquireTransitionRow(UUID sourceId, Instant now) {
        Objects.requireNonNull(sourceId, "sourceId must not be null");
        Objects.requireNonNull(now, "now must not be null");
        SourceHourKey key = new SourceHourKey(sourceId, hourBucketOf(now));
        AtomicInteger counter = transitionRowCounts.computeIfAbsent(key, ignored -> new AtomicInteger(0));
        while (true) {
            int current = counter.get();
            if (current >= MAX_TRANSITION_ROWS_PER_SOURCE_PER_HOUR) {
                incrementOutcome(sourceId, now, OutcomeKind.CAPPED);
                return false;
            }
            if (counter.compareAndSet(current, current + 1)) {
                return true;
            }
        }
    }

    /**
     * Atomically drains all accumulated per-source outcome counters and unenrolled drop counters
     * into an immutable {@link RollupSnapshot} and resets the in-memory accumulators for the next
     * flush interval.
     */
    public RollupSnapshot drain() {
        ConcurrentHashMap<SourceHourKey, LongAdder[]> drainedSources;
        ConcurrentHashMap<UnenrolledHourKey, LongAdder> drainedUnenrolled;
        drainLock.writeLock().lock();
        try {
            drainedSources = sourceCounters;
            drainedUnenrolled = unenrolledCounters;
            sourceCounters = new ConcurrentHashMap<>();
            unenrolledCounters = new ConcurrentHashMap<>();
        } finally {
            drainLock.writeLock().unlock();
        }

        OutcomeKind[] kinds = OutcomeKind.values();
        Map<SourceHourKey, Map<OutcomeKind, Long>> sourceSnapshot = new LinkedHashMap<>(drainedSources.size());
        for (Map.Entry<SourceHourKey, LongAdder[]> entry : drainedSources.entrySet()) {
            LongAdder[] adders = entry.getValue();
            Map<OutcomeKind, Long> perOutcome = new EnumMap<>(OutcomeKind.class);
            for (int i = 0; i < kinds.length; i++) {
                long value = adders[i].sum();
                if (value > 0L) {
                    perOutcome.put(kinds[i], value);
                }
            }
            if (!perOutcome.isEmpty()) {
                sourceSnapshot.put(entry.getKey(), perOutcome);
            }
        }

        Map<UnenrolledHourKey, Long> unenrolledSnapshot = new LinkedHashMap<>(drainedUnenrolled.size());
        for (Map.Entry<UnenrolledHourKey, LongAdder> entry : drainedUnenrolled.entrySet()) {
            long value = entry.getValue().sum();
            if (value > 0L) {
                unenrolledSnapshot.put(entry.getKey(), value);
            }
        }

        return new RollupSnapshot(sourceSnapshot, unenrolledSnapshot);
    }

    /**
     * Removes transition-row cap entries strictly older than {@code cutoffHour} to bound memory
     * across hour rollovers.
     */
    public void pruneTransitionBucketsBefore(Instant cutoffHour) {
        Objects.requireNonNull(cutoffHour, "cutoffHour must not be null");
        Instant truncated = hourBucketOf(cutoffHour);
        transitionRowCounts.keySet().removeIf(key -> key.hourBucket().isBefore(truncated));
    }

    private static LongAdder[] newOutcomeAdders() {
        OutcomeKind[] kinds = OutcomeKind.values();
        LongAdder[] adders = new LongAdder[kinds.length];
        for (int i = 0; i < kinds.length; i++) {
            adders[i] = new LongAdder();
        }
        return adders;
    }

    @Override
    public String toString() {
        drainLock.readLock().lock();
        try {
            return "EventIntakeCounterRollup[sourceBuckets=" + sourceCounters.size()
                    + ", unenrolledBuckets=" + unenrolledCounters.size()
                    + ", transitionBuckets=" + transitionRowCounts.size() + "]";
        } finally {
            drainLock.readLock().unlock();
        }
    }
}
