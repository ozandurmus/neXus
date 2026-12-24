package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerTimingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerTimingStore.TimingRow;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService.SecurityAdminCheck;

/**
 * The stored timing values of event-triggered policy collection: the backup blackout, the pre-window guard, the quiet debounce, the
 * maximum debounce wait, the per-unit cooldown and the hourly caps (PO decision record 2026-11-26 Q6 safeguards 2 to 4; the PO rule
 * of 2026-12-02 01:00 "configurable, not constant"; {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} sections 6.3 and 6.4).
 *
 * <p>The SHIPPED value of each key is also its LOOSEST allowed value ({@link EventTriggerTiming#DEFAULTS}): an operator can only make
 * the trigger quieter or more careful, because loosening a safeguard of the frozen decision is a Product Owner decision and not a
 * setting. A stricter value is always accepted (and carries a plain warning, never a refusal, PO 2026-11-18); a value on the
 * loosening side is refused with {@code TIMING_LOOSENING_NEEDS_PO}, a value beyond the stricter bound of the safe envelope with
 * {@code TIMING_OUT_OF_BOUNDS}, and a fleet cap below the unit cap with {@code TIMING_FLEET_CAP_BELOW_UNIT_CAP}. (The maximum debounce
 * wait, 600 s or more, can never fall below the quiet debounce, 600 s or less, so that pair has no refusal; the record and the table
 * keep it as a backstop.) No row means the shipped values.</p>
 *
 * <p>Reads on the hot path go through {@link #inForce()}: one read per 60 seconds on the injected clock, never longer, so a change
 * applies on every pod within a minute; any read failure answers the shipped values and is logged once per failure streak, without
 * any value. Whether the caller may write is checked first ({@link SecurityAdminCheck}); a refusal is a closed word, never the input.</p>
 */
public final class EventTriggerTimingService {

    private static final Logger LOG = Logger.getLogger(EventTriggerTimingService.class.getName());

    public static final int REASON_MIN = EventTriggerSettingsService.REASON_MIN;
    public static final int REASON_MAX = EventTriggerSettingsService.REASON_MAX;

    /** How long one read of the store is reused. Nothing is cached longer. */
    public static final Duration CACHE_TTL = Duration.ofSeconds(60);

    /** Which way a value gets stricter. */
    public enum Direction {
        LOWER_IS_STRICTER,
        HIGHER_IS_STRICTER
    }

    /** The eight settable values; {@link #key()} is the name used by the route and the command line. */
    public enum Key {
        BLACKOUT_START_MINUTE("blackout_start_minute", "minutes after local midnight", 0, 105, Direction.LOWER_IS_STRICTER),
        BLACKOUT_END_MINUTE("blackout_end_minute", "minutes after local midnight",
                EventTriggerTiming.SHIPPED_BLACKOUT_END_MINUTE, 360, Direction.HIGHER_IS_STRICTER),
        GUARD_START_MINUTE("guard_start_minute", "minute of the hour", 30, 45, Direction.LOWER_IS_STRICTER),
        QUIET_DEBOUNCE_SECONDS("quiet_debounce_seconds", "seconds", 90, 600, Direction.HIGHER_IS_STRICTER),
        MAX_DEBOUNCE_WAIT_SECONDS("max_debounce_wait_seconds", "seconds", 600, 3600, Direction.HIGHER_IS_STRICTER),
        UNIT_COOLDOWN_SECONDS("unit_cooldown_seconds", "seconds", 600, 7200, Direction.HIGHER_IS_STRICTER),
        UNIT_HOURLY_CAP("unit_hourly_cap", "triggers per hour", 1, 6, Direction.LOWER_IS_STRICTER),
        FLEET_HOURLY_CAP("fleet_hourly_cap", "triggers per hour", 1, 30, Direction.LOWER_IS_STRICTER);

        private final String key;
        private final String unit;
        private final int min;
        private final int max;
        private final Direction direction;

        Key(String key, String unit, int min, int max, Direction direction) {
            this.key = key;
            this.unit = unit;
            this.min = min;
            this.max = max;
            this.direction = direction;
        }

        public String key() {
            return key;
        }

        /** The unit of the value, in words. */
        public String unit() {
            return unit;
        }

        /** The smallest value of the safe envelope. */
        public int min() {
            return min;
        }

        /** The largest value of the safe envelope. */
        public int max() {
            return max;
        }

        public Direction direction() {
            return direction;
        }

        /** The shipped value, which is the loosest end of the envelope. */
        public int shipped() {
            return get(EventTriggerTiming.DEFAULTS);
        }

        /** The value of this key in {@code timing}. */
        public int get(EventTriggerTiming timing) {
            return switch (this) {
                case BLACKOUT_START_MINUTE -> timing.blackoutStartMinute();
                case BLACKOUT_END_MINUTE -> timing.blackoutEndMinute();
                case GUARD_START_MINUTE -> timing.guardStartMinute();
                case QUIET_DEBOUNCE_SECONDS -> timing.quietDebounceSeconds();
                case MAX_DEBOUNCE_WAIT_SECONDS -> timing.maxDebounceWaitSeconds();
                case UNIT_COOLDOWN_SECONDS -> timing.unitCooldownSeconds();
                case UNIT_HOURLY_CAP -> timing.unitHourlyCap();
                case FLEET_HOURLY_CAP -> timing.fleetHourlyCap();
            };
        }

        /** Whether {@code value} is strictly stricter than {@code other}. */
        boolean stricter(int value, int other) {
            return direction == Direction.LOWER_IS_STRICTER ? value < other : value > other;
        }

        /** Whether {@code value} lies on the loosening side of the shipped value. */
        boolean looserThanShipped(int value) {
            return stricter(shipped(), value);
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
        NOT_SECURITY_ADMIN,
        BODY_INVALID,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        TIMING_UNKNOWN_KEY,
        TIMING_NOT_A_WHOLE_NUMBER,
        TIMING_LOOSENING_NEEDS_PO,
        TIMING_OUT_OF_BOUNDS,
        TIMING_FLEET_CAP_BELOW_UNIT_CAP,
        STORE_UNAVAILABLE
    }

    /** Where the values of a {@link View} came from; {@code UNKNOWN} when the store could not be read. */
    public enum Source {
        SETTING,
        DEFAULT,
        UNKNOWN
    }

    /** What the route shows: the values in force (null when unreadable), where they came from and when they were last changed. */
    public record View(Source source, EventTriggerTiming timing, Instant updatedAt) {
    }

    /**
     * The answer of a write. Exactly one of {@code view} and {@code refusal} is set. {@code refusedKey} names the value a refusal
     * is about (never its input); {@code warning} is a plain sentence that never blocks; {@code changed} is false for a same-value
     * write, which stores and audits nothing.
     */
    public record WriteResult(View view, Refusal refusal, Key refusedKey, String warning, boolean changed) {

        public boolean ok() {
            return refusal == null;
        }

        static WriteResult refused(Refusal refusal, Key key) {
            return new WriteResult(null, refusal, key, null, false);
        }
    }

    /** The sentence a write that makes any value stricter carries. */
    public static final String STRICTER_WARNING =
            "Event-triggered collections now wait or are skipped more often; the scheduled runs are not affected.";

    private final EventTriggerTimingStore store;
    private final SecurityAdminCheck securityAdmin;
    private final Clock clock;

    private EventTriggerTiming cached;
    private Instant cachedUntil = Instant.MIN;
    private boolean failing;

    public EventTriggerTimingService(EventTriggerTimingStore store, SecurityAdminCheck securityAdmin, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.securityAdmin = Objects.requireNonNull(securityAdmin, "securityAdmin");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The reader the debounce and the submit decision use: {@link #inForce()}. */
    public Supplier<EventTriggerTiming> supplier() {
        return this::inForce;
    }

    /**
     * The values in force: the stored row, or the shipped values with no row and on any read failure. One read of the store per
     * {@link #CACHE_TTL}; the failure of a read is logged once for the streak. Never throws.
     */
    public synchronized EventTriggerTiming inForce() {
        Instant now = clock.instant();
        if (cached != null && now.isBefore(cachedUntil)) return cached;
        EventTriggerTiming read;
        try {
            read = store.readTiming().map(TimingRow::timing).orElse(EventTriggerTiming.DEFAULTS);
            if (failing) LOG.info("[EVENT_TRIGGER_TIMING] stored timing readable again");
            failing = false;
        } catch (RuntimeException failed) {
            if (!failing) {
                LOG.log(Level.WARNING, "[EVENT_TRIGGER_TIMING] stored timing unreadable ({0}); shipped values in force",
                        failed.getClass().getSimpleName());
            }
            failing = true;
            read = EventTriggerTiming.DEFAULTS;
        }
        cached = read;
        cachedUntil = now.plus(CACHE_TTL);
        return read;
    }

    /** The stored (or shipped) values and their origin. Never throws: an unreadable store is {@link Source#UNKNOWN}. */
    public View read() {
        try {
            Optional<TimingRow> row = store.readTiming();
            return row.map(r -> new View(Source.SETTING, r.timing(), r.updatedAt()))
                    .orElseGet(() -> new View(Source.DEFAULT, EventTriggerTiming.DEFAULTS, null));
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_TIMING] stored timing unreadable ({0})", failed.getClass().getSimpleName());
            return new View(Source.UNKNOWN, null, null);
        }
    }

    /**
     * Sets any subset of the eight values. Absent keys keep their stored value; an unknown key, a value that is not a whole number,
     * a value on the loosening side of the shipped one and a value beyond the stricter bound are refused; a write that changes
     * nothing stores nothing. The caller must hold {@code security_admin} (checked first, so a refused caller learns nothing).
     *
     * @param values keys of {@link Key#key()} to JSON values (a number; anything else is refused)
     */
    public WriteResult write(String actorFingerprint, Map<String, Object> values, String reasonInput) {
        if (!isSecurityAdmin(actorFingerprint)) return WriteResult.refused(Refusal.NOT_SECURITY_ADMIN, null);
        WriteResult reasonProblem = reasonProblem(reasonInput);
        if (reasonProblem != null) return reasonProblem;
        if (values == null || values.isEmpty()) return WriteResult.refused(Refusal.BODY_INVALID, null);
        Map<Key, Integer> requested = new EnumMap<>(Key.class);
        for (String name : values.keySet()) {
            if (Key.of(name).isEmpty()) return WriteResult.refused(Refusal.TIMING_UNKNOWN_KEY, null);
        }
        for (Key key : Key.values()) {
            if (!values.containsKey(key.key())) continue;
            Integer number = wholeNumber(values.get(key.key()));
            if (number == null) return WriteResult.refused(Refusal.TIMING_NOT_A_WHOLE_NUMBER, key);
            if (key.looserThanShipped(number)) return WriteResult.refused(Refusal.TIMING_LOOSENING_NEEDS_PO, key);
            if (number < key.min() || number > key.max()) return WriteResult.refused(Refusal.TIMING_OUT_OF_BOUNDS, key);
            requested.put(key, number);
        }
        return store(actorFingerprint, requested, reasonInput);
    }

    /** Writes the shipped values back (every one is inside the envelope, so this is never a loosening). */
    public WriteResult useShippedValues(String actorFingerprint, String reasonInput) {
        if (!isSecurityAdmin(actorFingerprint)) return WriteResult.refused(Refusal.NOT_SECURITY_ADMIN, null);
        WriteResult reasonProblem = reasonProblem(reasonInput);
        if (reasonProblem != null) return reasonProblem;
        Map<Key, Integer> shipped = new EnumMap<>(Key.class);
        for (Key key : Key.values()) shipped.put(key, key.shipped());
        return store(actorFingerprint, shipped, reasonInput);
    }

    private WriteResult store(String actorFingerprint, Map<Key, Integer> requested, String reasonInput) {
        try {
            EventTriggerTiming current = store.readTiming().map(TimingRow::timing).orElse(EventTriggerTiming.DEFAULTS);
            Map<Key, Integer> merged = new EnumMap<>(Key.class);
            for (Key key : Key.values()) merged.put(key, requested.getOrDefault(key, key.get(current)));
            if (merged.get(Key.FLEET_HOURLY_CAP) < merged.get(Key.UNIT_HOURLY_CAP)) {
                return WriteResult.refused(Refusal.TIMING_FLEET_CAP_BELOW_UNIT_CAP, Key.FLEET_HOURLY_CAP);
            }
            EventTriggerTiming next = new EventTriggerTiming(
                    merged.get(Key.BLACKOUT_START_MINUTE), merged.get(Key.BLACKOUT_END_MINUTE), merged.get(Key.GUARD_START_MINUTE),
                    merged.get(Key.QUIET_DEBOUNCE_SECONDS), merged.get(Key.MAX_DEBOUNCE_WAIT_SECONDS),
                    merged.get(Key.UNIT_COOLDOWN_SECONDS), merged.get(Key.UNIT_HOURLY_CAP), merged.get(Key.FLEET_HOURLY_CAP));
            if (next.equals(current)) return new WriteResult(read(), null, null, null, false);
            TimingRow row = store.writeTiming(actorFingerprint, next, reasonInput.strip());
            remember(next);
            String warning = strictInAnyValue(next, current) ? STRICTER_WARNING : null;
            return new WriteResult(new View(Source.SETTING, row.timing(), row.updatedAt()), null, null, warning, true);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_TIMING] write failed ({0})", failed.getClass().getSimpleName());
            return WriteResult.refused(Refusal.STORE_UNAVAILABLE, null);
        }
    }

    /** This pod follows its own write at once; every other pod follows within the TTL. */
    private synchronized void remember(EventTriggerTiming next) {
        cached = next;
        cachedUntil = clock.instant().plus(CACHE_TTL);
        failing = false;
    }

    private static boolean strictInAnyValue(EventTriggerTiming next, EventTriggerTiming current) {
        for (Key key : Key.values()) {
            if (key.stricter(key.get(next), key.get(current))) return true;
        }
        return false;
    }

    private static WriteResult reasonProblem(String reasonInput) {
        int length = reasonInput == null ? 0 : reasonInput.strip().length();
        if (length < REASON_MIN) return WriteResult.refused(Refusal.REASON_TOO_SHORT, null);
        if (length > REASON_MAX) return WriteResult.refused(Refusal.REASON_TOO_LONG, null);
        return null;
    }

    private boolean isSecurityAdmin(String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) return false;
        try {
            return securityAdmin.isSecurityAdmin(actorFingerprint);
        } catch (RuntimeException notEvaluable) {
            return false;
        }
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
