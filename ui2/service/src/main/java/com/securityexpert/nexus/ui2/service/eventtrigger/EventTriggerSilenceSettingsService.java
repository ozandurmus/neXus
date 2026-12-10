package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSilenceDays;

/**
 * After how many days without a policy-install event the Event trigger status shows its informational notice
 * ({@code NO_CHANGE_EVENTS_N_DAYS}; PO decision record 2026-11-26 Q4, PO rule 2026-12-02 01:00: operator-changeable values are
 * settings, not constants). The stored value is {@value #MIN_DAYS} to {@value #MAX_DAYS} days; no stored row means the shipped
 * default of {@value #DEFAULT_DAYS} days ({@link EventSilenceDays#SHIPPED_DAYS}).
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
    public static final int REASON_MIN = 8;
    public static final int REASON_MAX = 500;
    public static final int CACHE_SECONDS = 60;

    /** The plain sentence that comes with a stored value above {@value #WARN_ABOVE_DAYS}. */
    public static final String LONG_VALUE_WARNING =
            "A value above " + WARN_ABOVE_DAYS + " days hides a silent source for longer before the notice appears.";

    /** Closed refusal words of a write. */
    public enum Refusal {
        SILENCE_DAYS_NOT_A_WHOLE_NUMBER,
        SILENCE_DAYS_BELOW_MINIMUM,
        SILENCE_DAYS_ABOVE_CEILING,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        STORE_UNAVAILABLE
    }

    /** Where the effective number comes from. */
    public enum Source {
        STORED,
        DEFAULT
    }

    /** The effective day count; {@code updatedAt} is null for {@link Source#DEFAULT}. */
    public record SilenceDays(int days, Source source, Instant updatedAt) {
    }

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

    private volatile SilenceDays cached;
    private volatile Instant cachedAt;

    public EventTriggerSilenceSettingsService(EventTriggerSilenceSettingStore store, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The day count the status read uses now; the default when the store cannot be read. Never throws. */
    public int effectiveDays() {
        Instant now = clock.instant();
        SilenceDays current = cached;
        Instant at = cachedAt;
        if (current != null && at != null && Duration.between(at, now).compareTo(Duration.ofSeconds(CACHE_SECONDS)) < 0) {
            return current.days();
        }
        try {
            SilenceDays fresh = toSilence(store.read());
            cached = fresh;
            cachedAt = now;
            return fresh.days();
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SILENCE_SETTING] the stored day count could not be read ({0}); the default of {1} days applies",
                    new Object[] {unreadable.getClass().getSimpleName(), DEFAULT_DAYS});
            return DEFAULT_DAYS;
        }
    }

    /** The stored day count read now (not cached); throws when the store cannot be read, so the route can say so instead of showing the default. */
    public SilenceDays read() {
        return toSilence(store.read());
    }

    /**
     * Stores the day count. {@code daysInput} is a JSON whole number (or its digits as text); anything else is
     * {@link Refusal#SILENCE_DAYS_NOT_A_WHOLE_NUMBER}. The same value as the effective one changes nothing and is not audited.
     */
    public Result set(String actorFingerprint, Object daysInput, String reasonInput) {
        Integer days = wholeNumber(daysInput);
        if (days == null) return Result.refused(Refusal.SILENCE_DAYS_NOT_A_WHOLE_NUMBER);
        if (days < MIN_DAYS) return Result.refused(Refusal.SILENCE_DAYS_BELOW_MINIMUM);
        if (days > MAX_DAYS) return Result.refused(Refusal.SILENCE_DAYS_ABOVE_CEILING);
        int length = reasonInput == null ? 0 : reasonInput.strip().length();
        if (length < REASON_MIN) return Result.refused(Refusal.REASON_TOO_SHORT);
        if (length > REASON_MAX) return Result.refused(Refusal.REASON_TOO_LONG);
        try {
            SilenceDays before = toSilence(store.read());
            String warning = days > WARN_ABOVE_DAYS ? LONG_VALUE_WARNING : null;
            if (before.days() == days) {
                return new Result(before, false, warning, null);
            }
            SilenceDays after = toSilence(Optional.of(store.writeSilenceDays(actorFingerprint, days, reasonInput.strip())));
            cached = after;
            cachedAt = clock.instant();
            return new Result(after, true, warning, null);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SILENCE_SETTING] write failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    private static SilenceDays toSilence(Optional<SettingRow> row) {
        if (row.isEmpty()) return new SilenceDays(DEFAULT_DAYS, Source.DEFAULT, null);
        SettingRow stored = row.get();
        return new SilenceDays(stored.silenceDays(), Source.STORED, stored.updatedAt());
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
