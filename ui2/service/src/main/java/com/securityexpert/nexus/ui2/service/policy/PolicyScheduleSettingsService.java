package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.Settings;

/**
 * The policy schedule settings (V360): how many days ahead a schedule end counts as "expiring" (1 to 90, default 14).
 * The evaluation side reads {@link #expiringHorizon()}: the stored value cached for 60 seconds against the injected
 * clock, the default on any read failure, so a policy read never fails because of this setting. The write side
 * validates the whole body before anything is stored; the same value is a no-op (no write, no audit row).
 * "Expired" (the end has passed, including the 26 hour margin for an unknown time zone) never depends on this value.
 */
@Service
public class PolicyScheduleSettingsService {
    public static final String INVALID = "POLICY_SCHEDULE_SETTINGS_INVALID", NOT_PERMITTED = "POLICY_SCHEDULE_SETTINGS_NOT_PERMITTED";
    public static final String KEY = "expiring_horizon_days";
    static final Duration CACHE = Duration.ofSeconds(60);
    static final String RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_EXPIRING_HORIZON_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_EXPIRING_HORIZON_DAYS;

    public record Refusal(int status, String code, String message, List<String> problems) {
        public Refusal { problems = List.copyOf(problems); }
    }

    public record Result(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() { return refusal == null; }
    }

    /** The stored row as the service reads it; a test replaces the repository with these two operations. */
    interface Store {
        Settings read();
        Settings write(String actorFingerprint, int days);
    }

    private final Store store;
    private final Clock clock;
    private volatile Cached cached;

    private record Cached(Duration horizon, Instant at) {}

    @Autowired
    public PolicyScheduleSettingsService(TransactionBoundary transactions) {
        this(new PolicyScheduleSettingsRepository(transactions), Clock.systemUTC());
    }

    public PolicyScheduleSettingsService(PolicyScheduleSettingsRepository repository, Clock clock) {
        this(new Store() {
            @Override public Settings read() { return repository.read(); }
            @Override public Settings write(String actor, int days) { return repository.write(actor, days); }
        }, clock);
    }

    PolicyScheduleSettingsService(Store store, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The default horizon (14 days) as a {@link Supplier}, for wiring that reads no stored value. */
    public static Supplier<Duration> defaultHorizon() { return () -> com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON; }

    /** The horizon the screens and counts use now: stored value cached 60 s, default on any read failure or implausible value. */
    public Duration expiringHorizon() {
        Instant now = clock.instant();
        Cached known = cached;
        if (known != null && now.isBefore(known.at().plus(CACHE))) return known.horizon();
        Duration horizon;
        try {
            int days = store.read().expiringHorizonDays();
            horizon = inRange(days) ? Duration.ofDays(days) : defaultDuration();
        } catch (RuntimeException unreadable) {
            horizon = defaultDuration();
        }
        cached = new Cached(horizon, now);
        return horizon;
    }

    /** The settings view for the caller; {@code canWrite} is decided by the caller's own permission, never by the browser. */
    public Map<String, Object> view(boolean canWrite) {
        Settings stored;
        try { stored = store.read(); }
        catch (RuntimeException unreadable) { stored = new Settings(PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS, null, null); }
        return view(stored, canWrite);
    }

    private static Map<String, Object> view(Settings stored, boolean canWrite) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(KEY, inRange(stored.expiringHorizonDays()) ? stored.expiringHorizonDays() : PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS);
        body.put("default_days", PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS);
        body.put("min_days", PolicyScheduleSettingsRepository.MIN_EXPIRING_HORIZON_DAYS);
        body.put("max_days", PolicyScheduleSettingsRepository.MAX_EXPIRING_HORIZON_DAYS);
        body.put("updated_at", stored.updatedAt() == null ? null : stored.updatedAt().toString());
        body.put("can_write", canWrite);
        return body;
    }

    public Result update(String actorFingerprint, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return refused(403, NOT_PERMITTED, "No authenticated session.", List.of());
        }
        if (body == null || body.isEmpty()) {
            return refused(400, INVALID, "The body names no setting; send {\"" + KEY + "\": N} with " + RANGE_WORDS + ".", List.of(KEY + ": required"));
        }
        for (String key : body.keySet()) {
            if (!Set.of(KEY).contains(key)) {
                return refused(400, INVALID, "Nothing was changed: " + key + " is not a policy schedule setting.", List.of(key + ": not a policy schedule setting"));
            }
        }
        Integer days = whole(body.get(KEY));
        if (days == null || !inRange(days)) {
            String problem = KEY + ": must be " + RANGE_WORDS;
            return refused(400, INVALID, "Nothing was changed: " + problem + ".", List.of(problem));
        }
        Settings current;
        try { current = store.read(); }
        catch (RuntimeException unreadable) { current = null; }
        if (current != null && current.updatedAt() != null && current.expiringHorizonDays() == days) {
            return new Result(view(current, true), null);
        }
        Settings stored = store.write(actorFingerprint, days);
        cached = null;
        return new Result(view(stored, true), null);
    }

    /** A JSON integer (or an integral number); a fraction, a string, a boolean or null is not accepted. */
    private static Integer whole(Object value) {
        if (value instanceof Integer i) return i;
        if (value instanceof Long l) return l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE ? (int) l.longValue() : null;
        if (value instanceof Short || value instanceof Byte) return ((Number) value).intValue();
        if (value instanceof Double || value instanceof Float) {
            double d = ((Number) value).doubleValue();
            return d == Math.rint(d) && Math.abs(d) < 1e9 ? (int) d : null;
        }
        if (value instanceof java.math.BigInteger b) return b.bitLength() < 31 ? b.intValue() : null;
        if (value instanceof java.math.BigDecimal b) {
            try { return b.intValueExact(); } catch (ArithmeticException fraction) { return null; }
        }
        return null;
    }

    private static boolean inRange(int days) {
        return days >= PolicyScheduleSettingsRepository.MIN_EXPIRING_HORIZON_DAYS && days <= PolicyScheduleSettingsRepository.MAX_EXPIRING_HORIZON_DAYS;
    }

    private static Duration defaultDuration() { return Duration.ofDays(PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS); }

    private static Result refused(int status, String code, String message, List<String> problems) {
        return new Result(null, new Refusal(status, code, message, problems));
    }
}
