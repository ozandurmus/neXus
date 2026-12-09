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
 * The policy schedule and hygiene settings (V360, V364): how many days ahead a schedule end counts as "expiring" (1 to 90,
 * default 14) and after how many days without a hit a rule counts as "unused" (1 to 3650, default 90). The evaluation side
 * reads {@link #expiringHorizon()} and {@link #unusedDays()}: the stored values cached for 60 seconds against the injected
 * clock, the defaults on any read failure, so a policy read never fails because of these settings. The write side validates
 * the whole body (either key or both, at least one) before anything is stored; the same values are a no-op (no write, no audit
 * row). "Expired" (the end has passed, including the 26 hour margin for an unknown time zone) never depends on the horizon.
 */
@Service
public class PolicyScheduleSettingsService {
    public static final String INVALID = "POLICY_SCHEDULE_SETTINGS_INVALID", NOT_PERMITTED = "POLICY_SCHEDULE_SETTINGS_NOT_PERMITTED";
    public static final String KEY = "expiring_horizon_days", UNUSED_KEY = "unused_days";
    static final Duration CACHE = Duration.ofSeconds(60);
    static final String RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_EXPIRING_HORIZON_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_EXPIRING_HORIZON_DAYS;
    static final String UNUSED_RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_UNUSED_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_UNUSED_DAYS;

    public record Refusal(int status, String code, String message, List<String> problems) {
        public Refusal { problems = List.copyOf(problems); }
    }

    public record Result(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() { return refusal == null; }
    }

    /** The stored row as the service reads it; a test replaces the repository with these two operations. */
    interface Store {
        Settings read();
        Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays);
    }

    private final Store store;
    private final Clock clock;
    private volatile Cached cached;

    private record Cached(Duration horizon, int unusedDays, Instant at) {}

    @Autowired
    public PolicyScheduleSettingsService(TransactionBoundary transactions) {
        this(new PolicyScheduleSettingsRepository(transactions), Clock.systemUTC());
    }

    public PolicyScheduleSettingsService(PolicyScheduleSettingsRepository repository, Clock clock) {
        this(new Store() {
            @Override public Settings read() { return repository.read(); }
            @Override public Settings write(String actor, Integer expiring, Integer unused) { return repository.write(actor, expiring, unused); }
        }, clock);
    }

    PolicyScheduleSettingsService(Store store, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The default horizon (14 days) as a {@link Supplier}, for wiring that reads no stored value. */
    public static Supplier<Duration> defaultHorizon() { return () -> com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON; }

    /** The horizon the screens and counts use now: stored value cached 60 s, default on any read failure or implausible value. */
    public Duration expiringHorizon() { return current().horizon(); }

    /**
     * The "unused for N days" threshold the policy reads use when the request names none: stored value cached 60 s (the same
     * cache as the horizon), the default 90 on any read failure or implausible value; never throws.
     */
    public int unusedDays() { return current().unusedDays(); }

    private Cached current() {
        Instant now = clock.instant();
        Cached known = cached;
        if (known != null && now.isBefore(known.at().plus(CACHE))) return known;
        Duration horizon = defaultDuration();
        int unused = PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS;
        try {
            Settings stored = store.read();
            if (inRange(stored.expiringHorizonDays())) horizon = Duration.ofDays(stored.expiringHorizonDays());
            if (unusedInRange(stored.unusedDays())) unused = stored.unusedDays();
        } catch (RuntimeException unreadable) {
            // the defaults above
        }
        Cached fresh = new Cached(horizon, unused, now);
        cached = fresh;
        return fresh;
    }

    /** The settings view for the caller; {@code canWrite} is decided by the caller's own permission, never by the browser. */
    public Map<String, Object> view(boolean canWrite) {
        Settings stored;
        boolean unreadable = false;
        try { stored = store.read(); }
        catch (RuntimeException failed) {
            stored = new Settings(PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS, PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS, null, null);
            unreadable = true;
        }
        Map<String, Object> body = view(stored, canWrite);
        // True when the value shown is the built-in default because nothing could be read, never a stored 90.
        body.put("unused_days_is_default", unreadable);
        return body;
    }

    private static Map<String, Object> view(Settings stored, boolean canWrite) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(KEY, inRange(stored.expiringHorizonDays()) ? stored.expiringHorizonDays() : PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS);
        body.put("default_days", PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS);
        body.put("min_days", PolicyScheduleSettingsRepository.MIN_EXPIRING_HORIZON_DAYS);
        body.put("max_days", PolicyScheduleSettingsRepository.MAX_EXPIRING_HORIZON_DAYS);
        body.put(UNUSED_KEY, unusedInRange(stored.unusedDays()) ? stored.unusedDays() : PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS);
        body.put("unused_default_days", PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS);
        body.put("unused_min_days", PolicyScheduleSettingsRepository.MIN_UNUSED_DAYS);
        body.put("unused_max_days", PolicyScheduleSettingsRepository.MAX_UNUSED_DAYS);
        body.put("updated_at", stored.updatedAt() == null ? null : stored.updatedAt().toString());
        body.put("can_write", canWrite);
        return body;
    }

    public Result update(String actorFingerprint, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return refused(403, NOT_PERMITTED, "No authenticated session.", List.of());
        }
        if (body == null || body.isEmpty()) {
            return refused(400, INVALID, "The body names no setting; send {\"" + KEY + "\": N} (" + RANGE_WORDS + ") or {\"" + UNUSED_KEY + "\": N} ("
                    + UNUSED_RANGE_WORDS + "), or both.", List.of(KEY + " or " + UNUSED_KEY + ": required"));
        }
        for (String key : body.keySet()) {
            if (!Set.of(KEY, UNUSED_KEY).contains(key)) {
                return refused(400, INVALID, "Nothing was changed: " + key + " is not a policy schedule setting.", List.of(key + ": not a policy schedule setting"));
            }
        }
        // The whole body is validated before anything is stored: one bad key refuses both.
        List<String> problems = new java.util.ArrayList<>();
        Integer horizon = null, unused = null;
        if (body.containsKey(KEY)) {
            horizon = whole(body.get(KEY));
            if (horizon == null || !inRange(horizon)) { problems.add(KEY + ": must be " + RANGE_WORDS); horizon = null; }
        }
        if (body.containsKey(UNUSED_KEY)) {
            unused = whole(body.get(UNUSED_KEY));
            if (unused == null || !unusedInRange(unused)) { problems.add(UNUSED_KEY + ": must be " + UNUSED_RANGE_WORDS); unused = null; }
        }
        if (!problems.isEmpty()) {
            return refused(400, INVALID, "Nothing was changed: " + String.join("; ", problems) + ".", problems);
        }
        Settings current;
        try { current = store.read(); }
        catch (RuntimeException unreadable) { current = null; }
        if (current != null && current.updatedAt() != null
                && (horizon == null || current.expiringHorizonDays() == horizon)
                && (unused == null || current.unusedDays() == unused)) {
            return new Result(view(current, true), null);
        }
        Settings stored = store.write(actorFingerprint, horizon, unused);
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

    private static boolean unusedInRange(int days) {
        return days >= PolicyScheduleSettingsRepository.MIN_UNUSED_DAYS && days <= PolicyScheduleSettingsRepository.MAX_UNUSED_DAYS;
    }

    private static Duration defaultDuration() { return Duration.ofDays(PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS); }

    private static Result refused(int status, String code, String message, List<String> problems) {
        return new Result(null, new Refusal(status, code, message, problems));
    }
}
