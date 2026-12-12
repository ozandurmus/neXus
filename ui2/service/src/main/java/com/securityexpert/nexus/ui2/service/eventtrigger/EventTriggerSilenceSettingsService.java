package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.IntSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSilenceDays;

/**
 * The Event trigger status settings: after how many days without a policy-install event the status shows its informational
 * notice ({@code NO_CHANGE_EVENTS_N_DAYS}; PO decision record 2026-11-26 Q4, PO rule 2026-12-02 01:00: operator-changeable values
 * are settings, not constants). The stored value is {@value #MIN_DAYS} to {@value #MAX_DAYS} days; no stored row means the shipped
 * default of {@value #DEFAULT_DAYS} days ({@link EventSilenceDays#SHIPPED_DAYS}).
 *
 * <p>Since V386 the same row holds the two liveness windows of an event source: the relay heartbeat window
 * ({@value #MIN_HEARTBEAT_MINUTES} to {@value #MAX_HEARTBEAT_MINUTES} minutes, default {@value #DEFAULT_HEARTBEAT_MINUTES}) and
 * the reconnect grace ({@value #MIN_GRACE_MINUTES} to {@value #MAX_GRACE_MINUTES} minutes, default {@value #DEFAULT_GRACE_MINUTES}),
 * both defaults in {@link EventLivenessWindows}. A write names the numbers it changes; one it leaves out stays as stored.
 * {@link #effectiveWindows()} is what the status read uses and says when the shipped default applies because the store could not
 * be read.</p>
 *
 * <p>Since V389 the same row holds the DEGRADED lookback ({@value #MIN_LOOKBACK_DAYS} to {@value #MAX_LOOKBACK_DAYS} days, default
 * {@value #DEFAULT_LOOKBACK_DAYS}): how far back the stored hourly receiver counters are read for the {@code DEGRADED} flag. The
 * ceiling is the smallest counter retention the retention setting accepts, and {@link #effectiveDegradedLookback()} clamps to the
 * retention in force anyway.</p>
 *
 * <p>Both directions are allowed: the value only changes an informational line and never starts or stops a collection
 * (PO 2026-11-18 "warn, do not refuse"). A value above {@value #WARN_ABOVE_DAYS} carries a plain warning that a longer value
 * hides a silent source for longer.</p>
 *
 * <p>{@link #effectiveDays()} is what the status read uses: it is cached for {@value #CACHE_SECONDS} seconds against the injected
 * clock and, whenever the store cannot be read, falls back to the default (class name logged only), so a settings failure never
 * breaks the status read; the fall-back is not cached. A write is audited by the store; whether the caller may write is the
 * route's decision. A refusal is a closed word, never the input.</p>
 */
public final class EventTriggerSilenceSettingsService {

    private static final Logger LOG = Logger.getLogger(EventTriggerSilenceSettingsService.class.getName());

    public static final int DEFAULT_DAYS = EventSilenceDays.SHIPPED_DAYS;
    public static final int MIN_DAYS = EventSilenceDays.MIN_DAYS;
    public static final int MAX_DAYS = EventSilenceDays.MAX_DAYS;
    public static final int WARN_ABOVE_DAYS = EventSilenceDays.WARN_ABOVE_DAYS;
    public static final int DEFAULT_HEARTBEAT_MINUTES = EventLivenessWindows.SHIPPED_HEARTBEAT_MINUTES;
    public static final int MIN_HEARTBEAT_MINUTES = EventLivenessWindows.MIN_HEARTBEAT_MINUTES;
    public static final int MAX_HEARTBEAT_MINUTES = EventLivenessWindows.MAX_HEARTBEAT_MINUTES;
    public static final int DEFAULT_GRACE_MINUTES = EventLivenessWindows.SHIPPED_GRACE_MINUTES;
    public static final int MIN_GRACE_MINUTES = EventLivenessWindows.MIN_GRACE_MINUTES;
    public static final int MAX_GRACE_MINUTES = EventLivenessWindows.MAX_GRACE_MINUTES;
    /** A heartbeat window above this answers with a plain warning (a longer window hides a stalled relay for longer); it never refuses. */
    public static final int WARN_ABOVE_HEARTBEAT_MINUTES = 60;
    /** A reconnect grace above this answers with a plain warning (a longer grace hides a lost session for longer); it never refuses. */
    public static final int WARN_ABOVE_GRACE_MINUTES = 30;
    public static final int DEFAULT_LOOKBACK_DAYS = EventLivenessWindows.SHIPPED_DEGRADED_LOOKBACK_DAYS;
    public static final int MIN_LOOKBACK_DAYS = EventLivenessWindows.MIN_DEGRADED_LOOKBACK_DAYS;
    public static final int MAX_LOOKBACK_DAYS = EventLivenessWindows.MAX_DEGRADED_LOOKBACK_DAYS;
    public static final int REASON_MIN = 8;
    public static final int REASON_MAX = 500;
    public static final int CACHE_SECONDS = 60;

    /** The plain sentence that comes with a stored value above {@value #WARN_ABOVE_DAYS}. */
    public static final String LONG_VALUE_WARNING =
            "A value above " + WARN_ABOVE_DAYS + " days hides a silent source for longer before the notice appears.";

    /** The sentence that comes with a stored heartbeat window above {@value #WARN_ABOVE_HEARTBEAT_MINUTES} minutes. */
    public static final String LONG_HEARTBEAT_WARNING = "A heartbeat window above " + WARN_ABOVE_HEARTBEAT_MINUTES
            + " minutes hides a stalled relay for longer before the source shows as stale.";

    /** The sentence that comes with a stored reconnect grace above {@value #WARN_ABOVE_GRACE_MINUTES} minutes. */
    public static final String LONG_GRACE_WARNING = "A reconnect grace above " + WARN_ABOVE_GRACE_MINUTES
            + " minutes hides a lost session for longer before the source shows as disconnected.";

    /** Closed refusal words of a write. */
    public enum Refusal {
        NO_SETTING_GIVEN,
        SILENCE_DAYS_NOT_A_WHOLE_NUMBER,
        SILENCE_DAYS_BELOW_MINIMUM,
        SILENCE_DAYS_ABOVE_CEILING,
        HEARTBEAT_WINDOW_NOT_A_WHOLE_NUMBER,
        HEARTBEAT_WINDOW_BELOW_MINIMUM,
        HEARTBEAT_WINDOW_ABOVE_CEILING,
        RECONNECT_GRACE_NOT_A_WHOLE_NUMBER,
        RECONNECT_GRACE_BELOW_MINIMUM,
        RECONNECT_GRACE_ABOVE_CEILING,
        DEGRADED_LOOKBACK_NOT_A_WHOLE_NUMBER,
        DEGRADED_LOOKBACK_BELOW_MINIMUM,
        DEGRADED_LOOKBACK_ABOVE_CEILING,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        STORE_UNAVAILABLE
    }

    /** Where the effective numbers come from; {@code DEFAULT_UNREADABLE}: the stored setting could not be read, the shipped default applies. */
    public enum Source {
        STORED,
        DEFAULT,
        DEFAULT_UNREADABLE
    }

    /**
     * The effective numbers: the day count, the two liveness windows and the DEGRADED lookback; {@code updatedAt} is null unless {@link Source#STORED}.
     * (The record keeps its name from before V386, when the day count was the only number.)
     */
    public record SilenceDays(int days, int heartbeatWindowMinutes, int reconnectGraceMinutes, int degradedLookbackDays, Source source,
            Instant updatedAt) {

        /** The day count with the shipped liveness windows and the shipped lookback. */
        public SilenceDays(int days, Source source, Instant updatedAt) {
            this(days, DEFAULT_HEARTBEAT_MINUTES, DEFAULT_GRACE_MINUTES, DEFAULT_LOOKBACK_DAYS, source, updatedAt);
        }

        /** The day count and the liveness windows with the shipped lookback. */
        public SilenceDays(int days, int heartbeatWindowMinutes, int reconnectGraceMinutes, Source source, Instant updatedAt) {
            this(days, heartbeatWindowMinutes, reconnectGraceMinutes, DEFAULT_LOOKBACK_DAYS, source, updatedAt);
        }

        static SilenceDays unreadableDefault() {
            return new SilenceDays(DEFAULT_DAYS, Source.DEFAULT_UNREADABLE, null);
        }

        public EventLivenessWindows windows() {
            return new EventLivenessWindows(heartbeatWindowMinutes, reconnectGraceMinutes, degradedLookbackDays);
        }
    }

    /** Marks a number the write does not name: it stays as stored. */
    public static final Object ABSENT = new Object();

    /** The answer of a write: exactly one of {@code silence} and {@code refusal} is set. */
    public record Result(SilenceDays silence, boolean changed, String warning, Refusal refusal) {
        public boolean ok() {
            return refusal == null;
        }

        static Result refused(Refusal refusal) {
            return new Result(null, false, null, refusal);
        }
    }

    private final EventTriggerSilenceSettingStore store;
    private final Clock clock;
    private final IntSupplier counterRetentionDays;

    private volatile SilenceDays cached;
    private volatile Instant cachedAt;

    /** A service whose lookback is clamped to the smallest counter retention the retention setting accepts. */
    public EventTriggerSilenceSettingsService(EventTriggerSilenceSettingStore store, Clock clock) {
        this(store, clock, () -> EventIntakeCounterSettingsService.MIN_DAYS);
    }

    /**
     * @param counterRetentionDays the effective counter retention in days ({@code EventIntakeCounterSettingsService::effectiveDays});
     *                             it never throws and falls back to its default; when it throws anyway the smallest accepted
     *                             retention applies, so the lookback is never read past counters that may not be kept
     */
    public EventTriggerSilenceSettingsService(EventTriggerSilenceSettingStore store, Clock clock, IntSupplier counterRetentionDays) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.counterRetentionDays = Objects.requireNonNull(counterRetentionDays, "counterRetentionDays");
    }

    /**
     * The DEGRADED lookback the status read uses now: the stored days, cut to the effective counter retention (and saying so), the
     * shipped 7 days flagged unreadable when the store could not be read. Never throws.
     */
    public EffectiveDegradedLookback effectiveDegradedLookback() {
        return degradedLookbackOf(effective());
    }

    /** The lookback of the given numbers against the counter retention in force now; see {@link #effectiveDegradedLookback()}. Never throws. */
    public EffectiveDegradedLookback degradedLookbackOf(SilenceDays current) {
        int retention;
        try {
            retention = counterRetentionDays.getAsInt();
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SILENCE_SETTING] the counter retention could not be read ({0}); the smallest accepted retention applies",
                    unreadable.getClass().getSimpleName());
            retention = EventIntakeCounterSettingsService.MIN_DAYS;
        }
        return EffectiveDegradedLookback.of(current.degradedLookbackDays(), retention, current.source() == Source.DEFAULT_UNREADABLE);
    }

    /** The day count the status read uses now; the default when the store cannot be read. Never throws. */
    public int effectiveDays() {
        return effective().days();
    }

    /**
     * The liveness windows the status read uses now, and whether they are the shipped default because the store could not be read
     * (the screen then says so). Never throws.
     */
    public EffectiveLivenessWindows effectiveWindows() {
        SilenceDays current = effective();
        return new EffectiveLivenessWindows(current.windows(), current.source() == Source.DEFAULT_UNREADABLE);
    }

    private SilenceDays effective() {
        Instant now = clock.instant();
        SilenceDays current = cached;
        Instant at = cachedAt;
        if (current != null && at != null && Duration.between(at, now).compareTo(Duration.ofSeconds(CACHE_SECONDS)) < 0) {
            return current;
        }
        try {
            SilenceDays fresh = toSilence(store.read());
            cached = fresh;
            cachedAt = now;
            return fresh;
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SILENCE_SETTING] the stored settings could not be read ({0}); the defaults of {1} days, {2} and {3} minutes and a {4} day lookback apply",
                    new Object[] {unreadable.getClass().getSimpleName(), DEFAULT_DAYS, DEFAULT_HEARTBEAT_MINUTES, DEFAULT_GRACE_MINUTES, DEFAULT_LOOKBACK_DAYS});
            return SilenceDays.unreadableDefault();
        }
    }

    /** The stored numbers read now (not cached); throws when the store cannot be read, so the route can say so instead of showing the default. */
    public SilenceDays read() {
        return toSilence(store.read());
    }

    /** Stores the day count only (the other numbers stay as stored); see {@link #set(String, Object, Object, Object, Object, String)}. */
    public Result set(String actorFingerprint, Object daysInput, String reasonInput) {
        return set(actorFingerprint, daysInput, ABSENT, ABSENT, ABSENT, reasonInput);
    }

    /** Stores the day count and the liveness windows (the lookback stays as stored). */
    public Result set(String actorFingerprint, Object daysInput, Object heartbeatInput, Object graceInput, String reasonInput) {
        return set(actorFingerprint, daysInput, heartbeatInput, graceInput, ABSENT, reasonInput);
    }

    /**
     * Stores the numbers the write names; an input of {@link #ABSENT} leaves that number as stored. Each input is a JSON whole
     * number (or its digits as text); anything else is that number's {@code _NOT_A_WHOLE_NUMBER} refusal, and a write naming no
     * number is {@link Refusal#NO_SETTING_GIVEN}. The same values as the stored ones change nothing and are not audited. A value
     * above a warning line stores and answers with a plain warning (PO 2026-11-18: warn, do not refuse).
     */
    public Result set(String actorFingerprint, Object daysInput, Object heartbeatInput, Object graceInput, Object lookbackInput,
            String reasonInput) {
        if (daysInput == ABSENT && heartbeatInput == ABSENT && graceInput == ABSENT && lookbackInput == ABSENT) return Result.refused(Refusal.NO_SETTING_GIVEN);
        Integer days = null;
        if (daysInput != ABSENT) {
            days = wholeNumber(daysInput);
            if (days == null) return Result.refused(Refusal.SILENCE_DAYS_NOT_A_WHOLE_NUMBER);
            if (days < MIN_DAYS) return Result.refused(Refusal.SILENCE_DAYS_BELOW_MINIMUM);
            if (days > MAX_DAYS) return Result.refused(Refusal.SILENCE_DAYS_ABOVE_CEILING);
        }
        Integer heartbeat = null;
        if (heartbeatInput != ABSENT) {
            heartbeat = wholeNumber(heartbeatInput);
            if (heartbeat == null) return Result.refused(Refusal.HEARTBEAT_WINDOW_NOT_A_WHOLE_NUMBER);
            if (heartbeat < MIN_HEARTBEAT_MINUTES) return Result.refused(Refusal.HEARTBEAT_WINDOW_BELOW_MINIMUM);
            if (heartbeat > MAX_HEARTBEAT_MINUTES) return Result.refused(Refusal.HEARTBEAT_WINDOW_ABOVE_CEILING);
        }
        Integer grace = null;
        if (graceInput != ABSENT) {
            grace = wholeNumber(graceInput);
            if (grace == null) return Result.refused(Refusal.RECONNECT_GRACE_NOT_A_WHOLE_NUMBER);
            if (grace < MIN_GRACE_MINUTES) return Result.refused(Refusal.RECONNECT_GRACE_BELOW_MINIMUM);
            if (grace > MAX_GRACE_MINUTES) return Result.refused(Refusal.RECONNECT_GRACE_ABOVE_CEILING);
        }
        Integer lookback = null;
        if (lookbackInput != ABSENT) {
            lookback = wholeNumber(lookbackInput);
            if (lookback == null) return Result.refused(Refusal.DEGRADED_LOOKBACK_NOT_A_WHOLE_NUMBER);
            if (lookback < MIN_LOOKBACK_DAYS) return Result.refused(Refusal.DEGRADED_LOOKBACK_BELOW_MINIMUM);
            if (lookback > MAX_LOOKBACK_DAYS) return Result.refused(Refusal.DEGRADED_LOOKBACK_ABOVE_CEILING);
        }
        int length = reasonInput == null ? 0 : reasonInput.strip().length();
        if (length < REASON_MIN) return Result.refused(Refusal.REASON_TOO_SHORT);
        if (length > REASON_MAX) return Result.refused(Refusal.REASON_TOO_LONG);
        try {
            SilenceDays before = toSilence(store.read());
            int newDays = days != null ? days : before.days();
            int newHeartbeat = heartbeat != null ? heartbeat : before.heartbeatWindowMinutes();
            int newGrace = grace != null ? grace : before.reconnectGraceMinutes();
            int newLookback = lookback != null ? lookback : before.degradedLookbackDays();
            String warning = warning(newDays, newHeartbeat, newGrace);
            if (before.days() == newDays && before.heartbeatWindowMinutes() == newHeartbeat
                    && before.reconnectGraceMinutes() == newGrace && before.degradedLookbackDays() == newLookback) {
                return new Result(before, false, warning, null);
            }
            SilenceDays after = toSilence(Optional.of(
                    store.write(actorFingerprint, newDays, newHeartbeat, newGrace, newLookback, reasonInput.strip())));
            cached = after;
            cachedAt = clock.instant();
            return new Result(after, true, warning, null);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SILENCE_SETTING] write failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    private static String warning(int days, int heartbeat, int grace) {
        StringBuilder out = new StringBuilder();
        if (days > WARN_ABOVE_DAYS) out.append(LONG_VALUE_WARNING);
        if (heartbeat > WARN_ABOVE_HEARTBEAT_MINUTES) out.append(out.isEmpty() ? "" : " ").append(LONG_HEARTBEAT_WARNING);
        if (grace > WARN_ABOVE_GRACE_MINUTES) out.append(out.isEmpty() ? "" : " ").append(LONG_GRACE_WARNING);
        return out.isEmpty() ? null : out.toString();
    }

    private static SilenceDays toSilence(Optional<SettingRow> row) {
        if (row.isEmpty()) return new SilenceDays(DEFAULT_DAYS, Source.DEFAULT, null);
        SettingRow stored = row.get();
        return new SilenceDays(stored.silenceDays(), stored.heartbeatWindowMinutes(), stored.reconnectGraceMinutes(),
                stored.degradedLookbackDays(), Source.STORED, stored.updatedAt());
    }

    /** A whole number from a JSON number or from digit text; null for anything else (null, a fraction, a boolean, other text). */
    private static Integer wholeNumber(Object input) {
        if (input instanceof Integer || input instanceof Long || input instanceof Short || input instanceof Byte) {
            long value = ((Number) input).longValue();
            return value > Integer.MAX_VALUE ? Integer.MAX_VALUE : value < Integer.MIN_VALUE ? Integer.MIN_VALUE : (int) value;
        }
        if (input instanceof Number number) {
            double value = number.doubleValue();
            if (value != Math.rint(value) || Double.isInfinite(value)) return null;
            return value > Integer.MAX_VALUE ? Integer.MAX_VALUE : value < Integer.MIN_VALUE ? Integer.MIN_VALUE : (int) value;
        }
        if (input instanceof String text && text.strip().matches("[0-9]{1,9}")) {
            return Integer.parseInt(text.strip());
        }
        return null;
    }
}
