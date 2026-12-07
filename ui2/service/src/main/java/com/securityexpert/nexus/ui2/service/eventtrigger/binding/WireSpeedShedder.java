package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Pure in-memory wire-speed shedding, bounded candidate queue accounting, connection bounds
 * tracker, and per-connection flood circuit breaker ({@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md}
 * Q2 item 3; {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §4.4).
 *
 * <p><strong>Hard invariant (never pause reads):</strong> callers always drain sockets at wire
 * speed and pass each framed message to {@link #admitFrame(String, String, int)}. Non-admitted
 * frames are dropped immediately in memory without ever stalling TCP reads; a tripped flood fuse
 * instructs the caller to close the socket and enforces a 60-second reconnect cooldown.</p>
 */
public final class WireSpeedShedder {

    /** Sustained per-source token bucket refill rate (50 msg/s). */
    public static final double DEFAULT_PER_SOURCE_RATE_PER_SEC = 50.0;
    /** Per-source burst token capacity (500 messages). */
    public static final int DEFAULT_PER_SOURCE_BURST = 500;
    /** Global parser admission budget (2,000 msg/s). */
    public static final double DEFAULT_GLOBAL_RATE_PER_SEC = 2_000.0;
    /** Global parser burst capacity (2,000 messages). */
    public static final int DEFAULT_GLOBAL_BURST = 2_000;
    /** Bounded in-memory candidate queue capacity (1,000 slots). */
    public static final int DEFAULT_MAX_QUEUE_SLOTS = 1_000;
    /** Per-connection flood fuse message-rate threshold (> 5,000 msg/s). */
    public static final long DEFAULT_FLOOD_MAX_MSGS_PER_SEC = 5_000L;
    /** Per-connection flood fuse byte-rate threshold (> 10 MiB/s = 10,485,760 bytes/s). */
    public static final long DEFAULT_FLOOD_MAX_BYTES_PER_SEC = 10L * 1024L * 1024L;
    /** Sustained duration required to trip the per-connection flood fuse (10 s). */
    public static final int DEFAULT_FLOOD_SUSTAINED_SECONDS = 10;
    /** Reconnect cooldown duration after a flood fuse trip (60 s). */
    public static final Duration DEFAULT_FLOOD_COOLDOWN = Duration.ofSeconds(60);
    /** Maximum concurrent TLS/TCP connections across the listener (64). */
    public static final int DEFAULT_MAX_TOTAL_CONNECTIONS = 64;
    /** Maximum concurrent TLS/TCP connections per peer key (4). */
    public static final int DEFAULT_MAX_CONNECTIONS_PER_PEER = 4;

    private static final double NANOS_PER_SECOND = 1_000_000_000.0;

    /**
     * Frame admission outcome.
     */
    public enum FrameDecision {
        /** Frame admitted into the bounded candidate queue. */
        ADMITTED,
        /** Per-source token bucket exhausted (50 msg/s, burst 500) — dropped in memory at wire speed. */
        RATE_DROPPED,
        /** Global parser budget exhausted (2,000 msg/s) — dropped in memory at wire speed. */
        GLOBAL_RATE_DROPPED,
        /** Bounded candidate queue full (1,000 slots) — dropped unread at wire speed. */
        QUEUE_FULL,
        /** Hard flood circuit breaker tripped (> 5,000 msg/s or > 10 MiB/s sustained 10 s) — close socket. */
        FLOOD_FUSE_TRIPPED
    }

    /**
     * Connection acceptance outcome for TLS/TCP listener admission.
     */
    public enum ConnectionDecision {
        ACCEPTED,
        GLOBAL_CONNECTION_LIMIT_EXCEEDED,
        PER_PEER_CONNECTION_LIMIT_EXCEEDED,
        COOLDOWN_ACTIVE
    }

    /**
     * Source operational health status affected by flood fuse trips (§4.4, §7.1).
     */
    public enum SourceStatus {
        /** No frame has ever been observed for this source: unknown is never shown as healthy. */
        UNKNOWN,
        /** Frames observed and no degrading outcome inside {@link #DEGRADED_WINDOW}. */
        HEALTHY,
        /** Flood fuse trip, rate drop, global drop or queue-full drop inside {@link #DEGRADED_WINDOW}. */
        DEGRADED
    }

    /** Lookback window during which a degrading outcome keeps a source DEGRADED (§7.1: last 7 days). */
    public static final Duration DEGRADED_WINDOW = Duration.ofDays(7);

    /**
     * Immutable snapshot of per-source shedding counters.
     */
    public record SourceCounters(
            long admitted,
            long rateDropped,
            long globalRateDropped,
            long queueFull,
            long floodFuseTripped
    ) {
        public static final SourceCounters ZERO = new SourceCounters(0, 0, 0, 0, 0);
    }

    /**
     * Immutable configuration for {@link WireSpeedShedder}.
     */
    public record Config(
            double perSourceRatePerSec,
            int perSourceBurst,
            double globalRatePerSec,
            int globalBurst,
            int maxQueueSlots,
            long floodMaxMsgsPerSec,
            long floodMaxBytesPerSec,
            int floodSustainedSeconds,
            Duration floodCooldown,
            int maxTotalConnections,
            int maxConnectionsPerPeer
    ) {
        public Config {
            if (perSourceRatePerSec <= 0.0 || !Double.isFinite(perSourceRatePerSec)) {
                throw new IllegalArgumentException("perSourceRatePerSec must be finite and > 0");
            }
            if (perSourceBurst <= 0) {
                throw new IllegalArgumentException("perSourceBurst must be > 0");
            }
            if (globalRatePerSec <= 0.0 || !Double.isFinite(globalRatePerSec)) {
                throw new IllegalArgumentException("globalRatePerSec must be finite and > 0");
            }
            if (globalBurst <= 0) {
                throw new IllegalArgumentException("globalBurst must be > 0");
            }
            if (maxQueueSlots <= 0) {
                throw new IllegalArgumentException("maxQueueSlots must be > 0");
            }
            if (floodMaxMsgsPerSec <= 0) {
                throw new IllegalArgumentException("floodMaxMsgsPerSec must be > 0");
            }
            if (floodMaxBytesPerSec <= 0) {
                throw new IllegalArgumentException("floodMaxBytesPerSec must be > 0");
            }
            if (floodSustainedSeconds <= 0) {
                throw new IllegalArgumentException("floodSustainedSeconds must be > 0");
            }
            Objects.requireNonNull(floodCooldown, "floodCooldown");
            if (floodCooldown.isNegative() || floodCooldown.isZero()) {
                throw new IllegalArgumentException("floodCooldown must be positive");
            }
            if (maxTotalConnections <= 0) {
                throw new IllegalArgumentException("maxTotalConnections must be > 0");
            }
            if (maxConnectionsPerPeer <= 0) {
                throw new IllegalArgumentException("maxConnectionsPerPeer must be > 0");
            }
        }

        public static Config defaults() {
            return new Config(
                    DEFAULT_PER_SOURCE_RATE_PER_SEC,
                    DEFAULT_PER_SOURCE_BURST,
                    DEFAULT_GLOBAL_RATE_PER_SEC,
                    DEFAULT_GLOBAL_BURST,
                    DEFAULT_MAX_QUEUE_SLOTS,
                    DEFAULT_FLOOD_MAX_MSGS_PER_SEC,
                    DEFAULT_FLOOD_MAX_BYTES_PER_SEC,
                    DEFAULT_FLOOD_SUSTAINED_SECONDS,
                    DEFAULT_FLOOD_COOLDOWN,
                    DEFAULT_MAX_TOTAL_CONNECTIONS,
                    DEFAULT_MAX_CONNECTIONS_PER_PEER
            );
        }
    }

    private final Clock clock;
    private Config config;
    private TokenBucket globalBucket;
    private final Map<String, TokenBucket> sourceBuckets = new HashMap<>();
    private final Map<String, FloodTracker> connectionFloodTrackers = new HashMap<>();
    private final Map<String, ActiveConnection> activeConnections = new HashMap<>();
    private final Map<String, Integer> activeConnectionsPerPeer = new HashMap<>();
    private final Map<String, Instant> cooldownsByKey = new HashMap<>();
    private final Map<String, Instant> lastDegradingEventAt = new HashMap<>();
    private final Map<String, FloodTracker> unboundFloodTrackers = new HashMap<>();
    private final Map<String, MutableCounters> countersBySource = new HashMap<>();
    private int currentQueueDepth;

    public WireSpeedShedder() {
        this(Clock.systemUTC(), Config.defaults());
    }

    public WireSpeedShedder(Clock clock) {
        this(clock, Config.defaults());
    }

    public WireSpeedShedder(Clock clock, Config config) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.config = Objects.requireNonNull(config, "config");
        this.globalBucket = new TokenBucket(config.globalBurst(), config.globalRatePerSec(), clock.instant());
    }

    public synchronized Config config() {
        return config;
    }

    /**
     * Applies a new configuration to the running shedder without a restart. The global bucket and every per-source bucket are
     * rebuilt full from the new rate and burst (a tighter cap never lets more through than the burst of the new
     * configuration); the per-source counters, flood trackers, cooldowns, connection bookkeeping and queue depth are kept, so
     * the cumulative counts of the receiver survive the change. The very next {@link #admitFrame} frame is judged by the new
     * configuration.
     */
    public synchronized void reconfigure(Config newConfig) {
        Objects.requireNonNull(newConfig, "newConfig");
        this.config = newConfig;
        this.globalBucket = new TokenBucket(newConfig.globalBurst(), newConfig.globalRatePerSec(), clock.instant());
        this.sourceBuckets.clear();
    }

    /**
     * Attempts to register a new TLS/TCP connection within the 64-total / 4-per-peer connection
     * bounds and active flood-fuse cooldown rules.
     *
     * @param connectionId  opaque unique identifier for this connection
     * @param peerKey       opaque per-peer key (e.g. hashed/tokenized peer key; never logged)
     * @param eventSourceId optional enrolled source ID if known at handshake (nullable)
     * @return connection admission decision
     */
    public synchronized ConnectionDecision tryAcquireConnection(
            String connectionId,
            String peerKey,
            String eventSourceId
    ) {
        requireNonEmpty(connectionId, "connectionId");
        requireNonEmpty(peerKey, "peerKey");
        if (activeConnections.containsKey(connectionId)) {
            throw new IllegalArgumentException("Connection is already active: " + connectionId);
        }

        Instant now = clock.instant();
        if (isCooldownActiveLocked(peerKey, now)
                || (eventSourceId != null && !eventSourceId.isEmpty() && isCooldownActiveLocked(eventSourceId, now))) {
            return ConnectionDecision.COOLDOWN_ACTIVE;
        }

        int peerCount = activeConnectionsPerPeer.getOrDefault(peerKey, 0);
        if (peerCount >= config.maxConnectionsPerPeer()) {
            return ConnectionDecision.PER_PEER_CONNECTION_LIMIT_EXCEEDED;
        }
        if (activeConnections.size() >= config.maxTotalConnections()) {
            return ConnectionDecision.GLOBAL_CONNECTION_LIMIT_EXCEEDED;
        }

        activeConnections.put(connectionId, new ActiveConnection(peerKey, eventSourceId));
        activeConnectionsPerPeer.put(peerKey, peerCount + 1);
        return ConnectionDecision.ACCEPTED;
    }

    /**
     * Releases a previously acquired connection. Safe to call multiple times (idempotent).
     */
    public synchronized void releaseConnection(String connectionId) {
        requireNonEmpty(connectionId, "connectionId");
        ActiveConnection removed = activeConnections.remove(connectionId);
        if (removed != null) {
            int remaining = activeConnectionsPerPeer.getOrDefault(removed.peerKey(), 0) - 1;
            if (remaining <= 0) {
                activeConnectionsPerPeer.remove(removed.peerKey());
            } else {
                activeConnectionsPerPeer.put(removed.peerKey(), remaining);
            }
        }
        connectionFloodTrackers.remove(connectionId);
    }

    /**
     * Evaluates one wire-read frame against the flood circuit breaker, per-source rate bucket,
     * global parser budget, and bounded candidate queue.
     *
     * <p>The flood circuit breaker observes every wire frame BEFORE rate shedding so a noisy
     * flood cannot hide behind the 50 msg/s per-source cap.</p>
     *
     * @param connectionId  opaque connection identifier
     * @param eventSourceId opaque enrolled event source identifier
     * @param frameBytes    wire length of the frame in bytes (>= 0)
     * @return admission or shedding verdict
     */
    public synchronized FrameDecision admitFrame(String connectionId, String eventSourceId, int frameBytes) {
        requireNonEmpty(connectionId, "connectionId");
        requireNonEmpty(eventSourceId, "eventSourceId");
        if (frameBytes < 0) {
            throw new IllegalArgumentException("frameBytes must be >= 0");
        }

        Instant now = clock.instant();
        MutableCounters counters = countersBySource.computeIfAbsent(eventSourceId, k -> new MutableCounters());
        ActiveConnection activeConn = activeConnections.get(connectionId);
        String peerKey = activeConn != null ? activeConn.peerKey() : null;

        // 1. If already under active flood cooldown, immediately enforce FLOOD_FUSE_TRIPPED.
        if (isCooldownActiveLocked(eventSourceId, now)
                || (peerKey != null && isCooldownActiveLocked(peerKey, now))) {
            counters.floodFuseTripped++;
            return FrameDecision.FLOOD_FUSE_TRIPPED;
        }

        // 2. Always account wire traffic in the per-connection flood fuse BEFORE rate shedding.
        // Only acquired connections get a per-connection tracker (released in releaseConnection);
        // frames of unacquired connection ids are accounted per source so the map cannot leak.
        FloodTracker tracker = activeConn != null
                ? connectionFloodTrackers.computeIfAbsent(connectionId, k -> new FloodTracker())
                : unboundFloodTrackers.computeIfAbsent(eventSourceId, k -> new FloodTracker());
        boolean tripped = tracker.recordFrame(
                now.getEpochSecond(),
                frameBytes,
                config.floodMaxMsgsPerSec(),
                config.floodMaxBytesPerSec(),
                config.floodSustainedSeconds()
        );
        if (tripped) {
            Instant cooldownUntil = now.plus(config.floodCooldown());
            cooldownsByKey.put(eventSourceId, cooldownUntil);
            if (peerKey != null) {
                cooldownsByKey.put(peerKey, cooldownUntil);
            }
            lastDegradingEventAt.put(eventSourceId, now);
            counters.floodFuseTripped++;
            return FrameDecision.FLOOD_FUSE_TRIPPED;
        }

        // 3. Refill buckets and verify per-source cap, global parser budget, and queue depth.
        TokenBucket sourceBucket = sourceBuckets.computeIfAbsent(
                eventSourceId,
                k -> new TokenBucket(config.perSourceBurst(), config.perSourceRatePerSec(), now)
        );
        sourceBucket.refill(now);
        globalBucket.refill(now);

        if (!sourceBucket.hasToken()) {
            counters.rateDropped++;
            lastDegradingEventAt.put(eventSourceId, now);
            return FrameDecision.RATE_DROPPED;
        }
        if (!globalBucket.hasToken()) {
            counters.globalRateDropped++;
            lastDegradingEventAt.put(eventSourceId, now);
            return FrameDecision.GLOBAL_RATE_DROPPED;
        }
        if (currentQueueDepth >= config.maxQueueSlots()) {
            counters.queueFull++;
            lastDegradingEventAt.put(eventSourceId, now);
            return FrameDecision.QUEUE_FULL;
        }

        sourceBucket.consumeOne();
        globalBucket.consumeOne();
        currentQueueDepth++;
        counters.admitted++;
        return FrameDecision.ADMITTED;
    }

    /**
     * Releases one slot from the bounded candidate queue after the parser consumes a frame.
     */
    public synchronized void releaseQueueSlot() {
        if (currentQueueDepth > 0) {
            currentQueueDepth--;
        }
    }

    /**
     * Releases up to {@code count} slots from the bounded candidate queue.
     */
    public synchronized void releaseQueueSlots(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be >= 0");
        }
        currentQueueDepth = Math.max(0, currentQueueDepth - count);
    }

    public synchronized int currentQueueDepth() {
        return currentQueueDepth;
    }

    public synchronized int activeConnectionCount() {
        return activeConnections.size();
    }

    public synchronized int activeConnectionCountForPeer(String peerKey) {
        requireNonEmpty(peerKey, "peerKey");
        return activeConnectionsPerPeer.getOrDefault(peerKey, 0);
    }

    public synchronized SourceStatus sourceStatus(String eventSourceId) {
        requireNonEmpty(eventSourceId, "eventSourceId");
        if (!countersBySource.containsKey(eventSourceId)) {
            return SourceStatus.UNKNOWN;
        }
        Instant last = lastDegradingEventAt.get(eventSourceId);
        if (last != null && clock.instant().isBefore(last.plus(DEGRADED_WINDOW))) {
            return SourceStatus.DEGRADED;
        }
        return SourceStatus.HEALTHY;
    }

    public synchronized boolean isInCooldown(String key) {
        requireNonEmpty(key, "key");
        return isCooldownActiveLocked(key, clock.instant());
    }

    public synchronized Optional<Instant> cooldownUntil(String key) {
        requireNonEmpty(key, "key");
        Instant until = cooldownsByKey.get(key);
        if (until == null || !clock.instant().isBefore(until)) {
            return Optional.empty();
        }
        return Optional.of(until);
    }

    public synchronized SourceCounters countersForSource(String eventSourceId) {
        requireNonEmpty(eventSourceId, "eventSourceId");
        MutableCounters c = countersBySource.get(eventSourceId);
        return c == null ? SourceCounters.ZERO : c.snapshot();
    }

    private boolean isCooldownActiveLocked(String key, Instant now) {
        Instant until = cooldownsByKey.get(key);
        if (until == null) {
            return false;
        }
        // A wall-clock step backwards must not stretch a cooldown beyond its configured length.
        if (now.isBefore(until) && !until.isAfter(now.plus(config.floodCooldown()))) {
            return true;
        }
        cooldownsByKey.remove(key);
        return false;
    }

    private static void requireNonEmpty(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isEmpty()) {
            throw new IllegalArgumentException(name + " must not be empty");
        }
    }

    private record ActiveConnection(String peerKey, String eventSourceId) {
    }

    private static final class TokenBucket {
        private final double capacity;
        private final double refillPerSecond;
        private double tokens;
        private Instant lastRefillAt;

        TokenBucket(int burstCapacity, double refillPerSecond, Instant initialTime) {
            this.capacity = burstCapacity;
            this.refillPerSecond = refillPerSecond;
            this.tokens = burstCapacity;
            this.lastRefillAt = initialTime;
        }

        void refill(Instant now) {
            if (now.isBefore(lastRefillAt)) {
                // Wall clock stepped backwards: rebase so refill resumes instead of freezing.
                lastRefillAt = now;
            } else if (now.isAfter(lastRefillAt)) {
                Duration elapsed = Duration.between(lastRefillAt, now);
                double seconds = elapsed.getSeconds() + (elapsed.getNano() / NANOS_PER_SECOND);
                tokens = Math.min(capacity, tokens + (seconds * refillPerSecond));
                lastRefillAt = now;
            }
        }

        boolean hasToken() {
            return tokens >= 1.0;
        }

        void consumeOne() {
            tokens -= 1.0;
        }
    }

    private static final class FloodTracker {
        private long currentSecond = Long.MIN_VALUE;
        private long currentSecMessages;
        private long currentSecBytes;
        private int completedConsecutiveFloodSeconds;

        boolean recordFrame(
                long epochSecond,
                int frameBytes,
                long maxMsgsPerSec,
                long maxBytesPerSec,
                int sustainedSeconds
        ) {
            if (currentSecond == Long.MIN_VALUE) {
                currentSecond = epochSecond;
                currentSecMessages = 0L;
                currentSecBytes = 0L;
                completedConsecutiveFloodSeconds = 0;
            } else if (epochSecond < currentSecond) {
                // Wall clock stepped backwards: start a fresh window instead of accumulating across seconds.
                currentSecond = epochSecond;
                currentSecMessages = 0L;
                currentSecBytes = 0L;
                completedConsecutiveFloodSeconds = 0;
            } else if (epochSecond > currentSecond) {
                boolean previousExceeded = currentSecMessages > maxMsgsPerSec || currentSecBytes > maxBytesPerSec;
                if (epochSecond == currentSecond + 1L) {
                    completedConsecutiveFloodSeconds = previousExceeded ? (completedConsecutiveFloodSeconds + 1) : 0;
                } else {
                    // At least one completely quiet second elapsed in between -> streak broken.
                    completedConsecutiveFloodSeconds = 0;
                }
                currentSecond = epochSecond;
                currentSecMessages = 0L;
                currentSecBytes = 0L;
            }

            currentSecMessages++;
            currentSecBytes += frameBytes;

            boolean currentExceeded = currentSecMessages > maxMsgsPerSec || currentSecBytes > maxBytesPerSec;
            return currentExceeded && (completedConsecutiveFloodSeconds + 1) >= sustainedSeconds;
        }
    }

    private static final class MutableCounters {
        long admitted;
        long rateDropped;
        long globalRateDropped;
        long queueFull;
        long floodFuseTripped;

        SourceCounters snapshot() {
            return new SourceCounters(admitted, rateDropped, globalRateDropped, queueFull, floodFuseTripped);
        }
    }
}
