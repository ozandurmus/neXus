package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeLimitStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeLimitStore.LimitRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

/**
 * The stored rate caps of the direct Check Point syslog receiver: per-source and global messages per second and burst
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2 control 4 and section 2.1).
 *
 * <p>The CEILING of each value is the number the receiver shipped with ({@link WireSpeedShedder}'s defaults): an operator can
 * only tighten, never loosen, because loosening the only intake bound of an unauthenticated UDP feed is a Product Owner
 * decision and not a setting. A tighter cap only drops more frames, and those are counted ({@code RATE_LIMITED_SOURCE},
 * {@code RATE_LIMITED_GLOBAL}); the flood fuse, the queue size and the connection limits stay constants. No row means the
 * shipped values. A value below the one now stored carries a warning and is never refused (PO 2026-11-18).</p>
 *
 * <p>Whether the caller may write is the route's decision (the same RBAC check that {@code mayWrite} reports); this class never
 * reads a role. A write applies to the live receiver of this pod at once; {@link #sync()} (at start and every 30 seconds)
 * makes every pod follow the stored value. An unreadable store means the shipped values, logged once per pass without any
 * address, and never stops the receiver. A refusal is a closed word, never the input.</p>
 */
public final class EventIntakeReceiverLimitsService {

    private static final Logger LOG = Logger.getLogger(EventIntakeReceiverLimitsService.class.getName());

    public static final int REASON_MIN = EventIntakeReceiverService.REASON_MIN;
    public static final int REASON_MAX = EventIntakeReceiverService.REASON_MAX;

    /** The four settable values; {@link #key()} is the name used by the route and the command line. */
    public enum Key {
        PER_SOURCE_RATE_PER_SEC("per_source_rate_per_sec", (int) WireSpeedShedder.DEFAULT_PER_SOURCE_RATE_PER_SEC),
        PER_SOURCE_BURST("per_source_burst", WireSpeedShedder.DEFAULT_PER_SOURCE_BURST),
        GLOBAL_RATE_PER_SEC("global_rate_per_sec", (int) WireSpeedShedder.DEFAULT_GLOBAL_RATE_PER_SEC),
        GLOBAL_BURST("global_burst", WireSpeedShedder.DEFAULT_GLOBAL_BURST);

        private final String key;
        private final int ceiling;

        Key(String key, int ceiling) {
            this.key = key;
            this.ceiling = ceiling;
        }

        public String key() {
            return key;
        }

        /** The largest value allowed, which is also the shipped default. */
        public int ceiling() {
            return ceiling;
        }

        static Optional<Key> of(String key) {
            for (Key candidate : values()) {
                if (candidate.key.equals(key)) return Optional.of(candidate);
            }
            return Optional.empty();
        }
    }

    /** Closed refusal words of a write. */
    public enum Refusal {
        BODY_INVALID,
        LIMIT_UNKNOWN_KEY,
        LIMIT_NOT_A_WHOLE_NUMBER,
        LIMIT_BELOW_MINIMUM,
        LIMIT_ABOVE_CEILING,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        STORE_UNAVAILABLE
    }

    /** One value of each key. */
    public record Limits(int perSourceRatePerSec, int perSourceBurst, int globalRatePerSec, int globalBurst) {

        /** The shipped values, which are also the ceilings. */
        public static Limits defaults() {
            return new Limits(Key.PER_SOURCE_RATE_PER_SEC.ceiling(), Key.PER_SOURCE_BURST.ceiling(),
                    Key.GLOBAL_RATE_PER_SEC.ceiling(), Key.GLOBAL_BURST.ceiling());
        }

        public int get(Key key) {
            return switch (key) {
                case PER_SOURCE_RATE_PER_SEC -> perSourceRatePerSec;
                case PER_SOURCE_BURST -> perSourceBurst;
                case GLOBAL_RATE_PER_SEC -> globalRatePerSec;
                case GLOBAL_BURST -> globalBurst;
            };
        }

        Limits with(Map<Key, Integer> changes) {
            return new Limits(
                    changes.getOrDefault(Key.PER_SOURCE_RATE_PER_SEC, perSourceRatePerSec),
                    changes.getOrDefault(Key.PER_SOURCE_BURST, perSourceBurst),
                    changes.getOrDefault(Key.GLOBAL_RATE_PER_SEC, globalRatePerSec),
                    changes.getOrDefault(Key.GLOBAL_BURST, globalBurst));
        }

        boolean lowerInAnyValueThan(Limits other) {
            for (Key key : Key.values()) {
                if (get(key) < other.get(key)) return true;
            }
            return false;
        }
    }

    /** Where the values of a {@link View} came from; {@code UNKNOWN} when the store could not be read. */
    public enum Source {
        STORED,
        DEFAULT,
        UNKNOWN
    }

    /**
     * What the route shows: the stored (or shipped) values, where they came from, the caps in force in the live receiver
     * ({@code effective} is empty when this pod has no receiver) and when they were last changed.
     */
    public record View(Source source, Limits stored, Optional<Limits> effective, Instant updatedAt) {
    }

    /**
     * The answer of a write. Exactly one of {@code view} and {@code refusal} is set. {@code refusedKey} names the value a
     * refusal is about (never its input); {@code warning} is a plain sentence that never blocks; {@code changed} is false for a
     * same-value write, which stores and audits nothing.
     */
    public record WriteResult(View view, Refusal refusal, Key refusedKey, String warning, boolean changed) {

        public boolean ok() {
            return refusal == null;
        }

        static WriteResult refused(Refusal refusal, Key key) {
            return new WriteResult(null, refusal, key, null, false);
        }
    }

    /** The sentence a lowering write carries. */
    public static final String LOWERING_WARNING =
            "Frames above the new cap are dropped and counted as RATE_LIMITED_SOURCE or RATE_LIMITED_GLOBAL.";

    private final EventIntakeLimitStore store;
    private final DirectSyslogReceiverRuntime runtime;

    public EventIntakeReceiverLimitsService(EventIntakeLimitStore store, DirectSyslogReceiverRuntime runtime) {
        this.store = Objects.requireNonNull(store, "store");
        this.runtime = Objects.requireNonNull(runtime, "runtime");
    }

    /**
     * Reads the stored caps and applies them to the live receiver; any read failure applies the shipped values and is logged
     * once for the pass, without any address. Returns {@code false} when the store could not be read. Never throws.
     */
    public boolean sync() {
        try {
            Limits stored = store.readLimits().map(EventIntakeReceiverLimitsService::toLimits).orElseGet(Limits::defaults);
            apply(stored);
            return true;
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] rate caps unreadable ({0}); shipped values in force",
                    failed.getClass().getSimpleName());
            try {
                apply(Limits.defaults());
            } catch (RuntimeException ignored) {
                // The receiver keeps what it has; the next pass tries again.
            }
            return false;
        }
    }

    /** The stored (or shipped) caps and the caps in force. Never throws: an unreadable store is {@link Source#UNKNOWN}. */
    public View read() {
        Optional<Limits> effective = effective();
        try {
            Optional<LimitRow> row = store.readLimits();
            return row.map(r -> new View(Source.STORED, toLimits(r), effective, r.updatedAt()))
                    .orElseGet(() -> new View(Source.DEFAULT, Limits.defaults(), effective, null));
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] rate caps unreadable ({0})", failed.getClass().getSimpleName());
            return new View(Source.UNKNOWN, null, effective, null);
        }
    }

    /**
     * Tightens any subset of the four caps. Absent keys keep their stored value; an unknown key, a value that is not a whole
     * number, a value below 1 and a value above its ceiling are refused; a write that changes nothing stores nothing.
     *
     * @param values keys of {@link Key#key()} to JSON values (a number, anything else is refused)
     */
    public WriteResult write(String actorFingerprint, Map<String, Object> values, String reasonInput) {
        int reasonLength = reasonInput == null ? 0 : reasonInput.strip().length();
        if (reasonLength < REASON_MIN) return WriteResult.refused(Refusal.REASON_TOO_SHORT, null);
        if (reasonLength > REASON_MAX) return WriteResult.refused(Refusal.REASON_TOO_LONG, null);
        if (values == null || values.isEmpty()) return WriteResult.refused(Refusal.BODY_INVALID, null);
        Map<Key, Integer> requested = new EnumMap<>(Key.class);
        for (String name : values.keySet()) {
            if (Key.of(name).isEmpty()) return WriteResult.refused(Refusal.LIMIT_UNKNOWN_KEY, null);
        }
        for (Key key : Key.values()) {
            if (!values.containsKey(key.key())) continue;
            Integer number = wholeNumber(values.get(key.key()));
            if (number == null) return WriteResult.refused(Refusal.LIMIT_NOT_A_WHOLE_NUMBER, key);
            if (number < 1) return WriteResult.refused(Refusal.LIMIT_BELOW_MINIMUM, key);
            if (number > key.ceiling()) return WriteResult.refused(Refusal.LIMIT_ABOVE_CEILING, key);
            requested.put(key, number);
        }
        try {
            Limits current = store.readLimits().map(EventIntakeReceiverLimitsService::toLimits).orElseGet(Limits::defaults);
            Limits next = current.with(requested);
            if (next.equals(current)) {
                return new WriteResult(read(), null, null, null, false);
            }
            LimitRow row = store.writeLimits(actorFingerprint, next.perSourceRatePerSec(), next.perSourceBurst(),
                    next.globalRatePerSec(), next.globalBurst(), reasonInput.strip());
            apply(next);
            String warning = next.lowerInAnyValueThan(current) ? LOWERING_WARNING : null;
            return new WriteResult(new View(Source.STORED, toLimits(row), effective(), row.updatedAt()), null, null, warning, true);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_RECEIVER] rate cap write failed ({0})", failed.getClass().getSimpleName());
            return WriteResult.refused(Refusal.STORE_UNAVAILABLE, null);
        }
    }

    private void apply(Limits limits) {
        runtime.applyRateLimits(limits.perSourceRatePerSec(), limits.perSourceBurst(), limits.globalRatePerSec(), limits.globalBurst());
    }

    private Optional<Limits> effective() {
        return runtime.effectiveRateLimits().map(v -> new Limits(v[0], v[1], v[2], v[3]));
    }

    private static Limits toLimits(LimitRow row) {
        return new Limits(row.perSourceRatePerSec(), row.perSourceBurst(), row.globalRatePerSec(), row.globalBurst());
    }

    /** A JSON number with no fraction as an int; {@code null} for anything else (text, null, a boolean, a fraction, too large). */
    private static Integer wholeNumber(Object value) {
        if (!(value instanceof Number number)) return null;
        if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) {
            long whole = number.longValue();
            return whole > Integer.MAX_VALUE || whole < Integer.MIN_VALUE ? null : (int) whole;
        }
        double d = number.doubleValue();
        if (!Double.isFinite(d) || d != Math.rint(d) || Math.abs(d) > Integer.MAX_VALUE) return null;
        return (int) d;
    }
}
