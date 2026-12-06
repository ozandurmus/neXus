package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeRetentionSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeRetentionSettingStore.Row;

/**
 * How many days the durable direct-syslog events and idle scopes are kept (PO rule 2026-12-02: retention days are settings).
 * The stored value is {@value #MIN_DAYS} to {@value #MAX_DAYS} days; {@value #MAX_DAYS} is the ceiling and the default (a longer
 * window needs a PO decision, the tighten-only rule of the receiver caps), and {@value #MIN_DAYS} is the floor because the 24 h
 * duplicate rule reads yesterday's stored rows.
 *
 * <p>{@link #effectiveDays()} is what the hourly retention pass uses: the stored value, cached for {@value #CACHE_SECONDS}
 * seconds against the injected clock; any read failure falls back to {@value #MAX_DAYS} (the longest window, so a failure
 * never deletes more than a stored value would) and logs a class name only. It never throws. {@link #set} is the audited write:
 * the day count is validated here, the reason's length is {@value #REASON_MIN} to {@value #REASON_MAX} characters, an unchanged
 * value is a no-op, and lowering the window carries a plain warning (it deletes rows at the next pass and cannot be undone) that
 * never refuses (PO 2026-11-18). A refusal is a closed word, never the input. Whether the caller may write is the route's
 * decision; nothing here starts a collection.</p>
 */
public final class EventIntakeRetentionSettingsService {

    public static final int DEFAULT_DAYS = EventIntakeRetention.EVENT_RETENTION_DAYS;
    public static final int MIN_DAYS = 2;
    public static final int MAX_DAYS = 90;
    public static final int REASON_MIN = 8;
    public static final int REASON_MAX = 500;
    static final long CACHE_SECONDS = 60;

    /** The plain sentence of a lowered window. */
    public static final String LOWERED_WARNING = "The new window is shorter than the current one: events and idle scopes older "
            + "than it are deleted at the next hourly pass, and a deleted row cannot be restored.";

    private static final System.Logger LOG = System.getLogger(EventIntakeRetentionSettingsService.class.getName());

    /** Closed refusal words of a write. */
    public enum Refusal {
        RETENTION_NOT_A_WHOLE_NUMBER,
        RETENTION_BELOW_MINIMUM,
        RETENTION_ABOVE_CEILING,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        STORE_UNAVAILABLE
    }

    /** The setting as it is in force: {@code stored} is false when the default applies. */
    public record Effective(int days, boolean stored, Instant updatedAt) {
    }

    /** Exactly one of {@code value} and {@code refusal} is set; {@code changed} is false for a same-value no-op. */
    public record Outcome(Effective value, Refusal refusal, boolean changed, String warning) {
        public boolean ok() {
            return refusal == null;
        }

        static Outcome refused(Refusal refusal) {
            return new Outcome(null, refusal, false, null);
        }
    }

    private record Cached(Effective effective, Instant readAt) {
    }

    private final EventIntakeRetentionSettingStore store;
    private final Clock clock;
    private volatile Cached cached;

    public EventIntakeRetentionSettingsService(EventIntakeRetentionSettingStore store, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The day count the retention pass uses now; the default when the store cannot be read. Never throws. */
    public int effectiveDays() {
        Cached current = cached;
        Instant now = clock.instant();
        if (current != null && now.isBefore(current.readAt().plusSeconds(CACHE_SECONDS))) {
            return current.effective().days();
        }
        try {
            Effective fresh = readUncached();
            cached = new Cached(fresh, now);
            return fresh.days();
        } catch (RuntimeException failure) {
            LOG.log(System.Logger.Level.WARNING, EventIntakeRetention.TAG + " retention setting read failed ("
                    + failure.getClass().getSimpleName() + "); the default of " + DEFAULT_DAYS + " days applies");
            return DEFAULT_DAYS;
        }
    }

    /** The stored setting read now (not cached). Throws when the store cannot be read. */
    public Effective read() {
        Effective fresh = readUncached();
        cached = new Cached(fresh, clock.instant());
        return fresh;
    }

    /** Validates and stores the day count ({@code days} as parsed from the request body: only a whole number is accepted). */
    public Outcome set(String actorFingerprint, Object days, String reason) {
        Refusal daysRefusal = refuseDays(days);
        if (daysRefusal != null) {
            return Outcome.refused(daysRefusal);
        }
        String trimmed = reason == null ? "" : reason.strip();
        if (trimmed.length() < REASON_MIN) {
            return Outcome.refused(Refusal.REASON_TOO_SHORT);
        }
        if (trimmed.length() > REASON_MAX) {
            return Outcome.refused(Refusal.REASON_TOO_LONG);
        }
        int wanted = ((Number) days).intValue();
        try {
            Effective current = readUncached();
            if (current.days() == wanted) {
                cached = new Cached(current, clock.instant());
                return new Outcome(current, null, false, null);
            }
            Row row = store.write(actorFingerprint, wanted, trimmed);
            Effective stored = new Effective(row.eventRetentionDays(), true, row.updatedAt());
            cached = new Cached(stored, clock.instant());
            return new Outcome(stored, null, true, wanted < current.days() ? LOWERED_WARNING : null);
        } catch (RuntimeException failure) {
            LOG.log(System.Logger.Level.WARNING, EventIntakeRetention.TAG + " retention setting write failed ("
                    + failure.getClass().getSimpleName() + ")");
            return Outcome.refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    private Effective readUncached() {
        Optional<Row> row = store.read();
        return row.map(r -> new Effective(r.eventRetentionDays(), true, r.updatedAt()))
                .orElse(new Effective(DEFAULT_DAYS, false, null));
    }

    private static Refusal refuseDays(Object days) {
        BigInteger value;
        if (days instanceof Integer || days instanceof Long || days instanceof Short || days instanceof Byte) {
            value = BigInteger.valueOf(((Number) days).longValue());
        } else if (days instanceof BigInteger big) {
            value = big;
        } else {
            return Refusal.RETENTION_NOT_A_WHOLE_NUMBER;
        }
        if (value.compareTo(BigInteger.valueOf(MIN_DAYS)) < 0) {
            return Refusal.RETENTION_BELOW_MINIMUM;
        }
        if (value.compareTo(BigInteger.valueOf(MAX_DAYS)) > 0) {
            return Refusal.RETENTION_ABOVE_CEILING;
        }
        return null;
    }
}
