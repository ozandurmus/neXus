package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore.SettingRow;

/**
 * How many days the hourly counters of the direct syslog receiver are kept (PO rule 2026-12-02 01:00: retention days are
 * settings, not constants; design section 4.1). The stored value is {@value #MIN_DAYS} to {@value #MAX_DAYS} days; no stored
 * row means the default of {@value #DEFAULT_DAYS} days (the value the counters were kept for before this setting existed).
 *
 * <p>{@value #MAX_DAYS} is the ceiling (a longer history needs a Product Owner decision; the setting only tightens). {@value #MIN_DAYS}
 * is the floor: the 14-day pilot record of design section 8 step 2 would otherwise be silently shortened.</p>
 *
 * <p>{@link #effectiveDays()} is what the hourly retention pass and the pilot answer use: it is cached for
 * {@value #CACHE_SECONDS} seconds against the injected clock and, whenever the store cannot be read, falls back to the default
 * (class name logged only), so a settings failure never stops or fails the pass; the fall-back is not cached. A write is audited
 * by the store; whether the caller may write is the route's decision. A refusal is a closed word, never the input. Lowering the
 * value never refuses: it carries a plain warning that the next hourly pass removes the older counters for good (PO 2026-11-18).</p>
 */
public final class EventIntakeCounterSettingsService {

    private static final Logger LOG = Logger.getLogger(EventIntakeCounterSettingsService.class.getName());

    public static final int DEFAULT_DAYS = 90;
    public static final int MIN_DAYS = 14;
    public static final int MAX_DAYS = 90;
    public static final int REASON_MIN = 8;
    public static final int REASON_MAX = 500;
    public static final int CACHE_SECONDS = 60;

    /** Closed refusal words of a write. */
    public enum Refusal {
        RETENTION_NOT_A_WHOLE_NUMBER,
        RETENTION_BELOW_MINIMUM,
        RETENTION_ABOVE_CEILING,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        STORE_UNAVAILABLE
    }

    /** Where the effective number comes from. */
    public enum Source {
        STORED,
        DEFAULT
    }

    /** The effective retention; {@code updatedAt} is null for {@link Source#DEFAULT}. */
    public record Retention(int days, Source source, Instant updatedAt) {
    }

    /** The answer of a write: exactly one of {@code retention} and {@code refusal} is set. */
    public record Result(Retention retention, boolean changed, String warning, Refusal refusal) {
        public boolean ok() {
            return refusal == null;
        }

        static Result refused(Refusal refusal) {
            return new Result(null, false, null, refusal);
        }
    }

    private final EventIntakeCounterSettingStore store;
    private final Clock clock;

    private volatile Retention cached;
    private volatile Instant cachedAt;

    public EventIntakeCounterSettingsService(EventIntakeCounterSettingStore store, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The days the hourly counters are kept now; the default when the store cannot be read. Never throws. */
    public int effectiveDays() {
        Instant now = clock.instant();
        Retention current = cached;
        Instant at = cachedAt;
        if (current != null && at != null && Duration.between(at, now).compareTo(Duration.ofSeconds(CACHE_SECONDS)) < 0) {
            return current.days();
        }
        try {
            Retention fresh = toRetention(store.read());
            cached = fresh;
            cachedAt = now;
            return fresh.days();
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_COUNTER_SETTING] the stored retention could not be read ({0}); the default of {1} days applies",
                    new Object[] {unreadable.getClass().getSimpleName(), DEFAULT_DAYS});
            return DEFAULT_DAYS;
        }
    }

    /** The stored retention read now (not cached); throws when the store cannot be read, so the route can say so instead of showing the default. */
    public Retention read() {
        return toRetention(store.read());
    }

    /**
     * Stores the retention. {@code daysInput} is a JSON whole number (or its digits as text); anything else is
     * {@link Refusal#RETENTION_NOT_A_WHOLE_NUMBER}. The same value as the effective one changes nothing and is not audited.
     */
    public Result set(String actorFingerprint, Object daysInput, String reasonInput) {
        Integer days = wholeNumber(daysInput);
        if (days == null) return Result.refused(Refusal.RETENTION_NOT_A_WHOLE_NUMBER);
        if (days < MIN_DAYS) return Result.refused(Refusal.RETENTION_BELOW_MINIMUM);
        if (days > MAX_DAYS) return Result.refused(Refusal.RETENTION_ABOVE_CEILING);
        int length = reasonInput == null ? 0 : reasonInput.strip().length();
        if (length < REASON_MIN) return Result.refused(Refusal.REASON_TOO_SHORT);
        if (length > REASON_MAX) return Result.refused(Refusal.REASON_TOO_LONG);
        try {
            Retention before = toRetention(store.read());
            if (before.days() == days) {
                return new Result(before, false, null, null);
            }
            Retention after = toRetention(Optional.of(store.writeRetentionDays(actorFingerprint, days, reasonInput.strip())));
            cached = after;
            cachedAt = clock.instant();
            String warning = days < before.days()
                    ? "The next hourly pass removes counters older than " + days + " days; this cannot be undone."
                    : null;
            return new Result(after, true, warning, null);
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_COUNTER_SETTING] write failed ({0})", failed.getClass().getSimpleName());
            return Result.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    private static Retention toRetention(Optional<SettingRow> row) {
        if (row.isEmpty()) return new Retention(DEFAULT_DAYS, Source.DEFAULT, null);
        SettingRow stored = row.get();
        return new Retention(stored.counterRetentionDays(), Source.STORED, stored.updatedAt());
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
