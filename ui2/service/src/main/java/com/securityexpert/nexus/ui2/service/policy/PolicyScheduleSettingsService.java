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
 * The policy schedule and hygiene settings (V360, V364 and the snapshot freshness migration): how many days ahead a schedule
 * end counts as "expiring" (1 to 90, default 14), after how many days without a hit a rule counts as "unused" (1 to 3650,
 * default 180), after how many hours a stored policy snapshot counts as "stale" (1 to 168, default 24) and after how many days
 * as "old" (1 to 90, default 7). The fifth, {@code history_object_cap} (1 to 2000, default 200, V409), is how many object rows the policy
 * history trigger stores per change (contract 2026-12-16 section 10.3); the trigger reads it itself at capture time, so this service
 * only validates and stores it. The cleanup run settings (stage wait days, long-disabled switch and days; {@link #cleanup()}) are
 * stored here too, as are (V465) the protected sites of the rule decisions ({@code protected_sites}, a list of IPAM location
 * names, empty by default; {@link ProtectedSitesService} reads them). The evaluation side reads {@link #expiringHorizon()}, {@link #unusedDays()} and
 * {@link #snapshotFreshness()}: the stored values cached for 60 seconds against the injected clock, the defaults on any read
 * failure, so a policy read never fails because of these settings. The write side validates the whole body (any subset of the
 * eight keys, at least one, and the cross rule that "old" lies after "stale") before anything is stored; the same values are a
 * no-op (no write, no audit row). "Expired" (the end has passed, including the 26 hour margin for an unknown time zone) never depends on the horizon.
 */
@Service
public class PolicyScheduleSettingsService {
    public static final String INVALID = "POLICY_SCHEDULE_SETTINGS_INVALID", NOT_PERMITTED = "POLICY_SCHEDULE_SETTINGS_NOT_PERMITTED";
    /** The closed code of the cross rule: the "old" threshold in hours must be greater than the "stale" threshold. */
    public static final String FRESHNESS_ORDER = "POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER";
    public static final String KEY = "expiring_horizon_days", UNUSED_KEY = "unused_days";
    public static final String STALE_KEY = "snapshot_stale_hours", OLD_KEY = "snapshot_old_days", CAP_KEY = "history_object_cap";
    /** V413 cleanup workflow settings (Q5, Q27): the gate waiting days, the Flow 7 switch and its minimum disabled age. */
    public static final String WAIT_KEY = "cleanup_wait_days", DISABLED_ON_KEY = "disabled_cleanup_enabled",
            DISABLED_DAYS_KEY = "disabled_cleanup_days";
    /** V465: the protected sites of the rule decisions (PO 2026-12-26). */
    public static final String PROTECTED_KEY = "protected_sites";
    static final String PROTECTED_WORDS = "a list of at most " + PolicyScheduleSettingsRepository.MAX_PROTECTED_SITES
            + " location names of 1 to " + PolicyScheduleSettingsRepository.MAX_PROTECTED_SITE_LENGTH + " characters";
    static final String WAIT_RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_CLEANUP_WAIT_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_CLEANUP_WAIT_DAYS;
    static final String DISABLED_DAYS_RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_DISABLED_CLEANUP_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_DISABLED_CLEANUP_DAYS;
    static final Duration CACHE = Duration.ofSeconds(60);
    static final String RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_EXPIRING_HORIZON_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_EXPIRING_HORIZON_DAYS;
    static final String STALE_RANGE_WORDS = "a whole number of hours from "
            + PolicyScheduleSettingsRepository.MIN_SNAPSHOT_STALE_HOURS + " to " + PolicyScheduleSettingsRepository.MAX_SNAPSHOT_STALE_HOURS;
    static final String OLD_RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_SNAPSHOT_OLD_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_SNAPSHOT_OLD_DAYS;
    static final String CAP_RANGE_WORDS = "a whole number of objects from "
            + PolicyScheduleSettingsRepository.MIN_HISTORY_OBJECT_CAP + " to " + PolicyScheduleSettingsRepository.MAX_HISTORY_OBJECT_CAP;
    static final String UNUSED_RANGE_WORDS = "a whole number of days from "
            + PolicyScheduleSettingsRepository.MIN_UNUSED_DAYS + " to " + PolicyScheduleSettingsRepository.MAX_UNUSED_DAYS;

    /** The thresholds the Policy screens judge a stored snapshot's age by (hours for "stale", days for "old"). */
    public record SnapshotFreshness(int staleHours, int oldDays) {}

    public record Refusal(int status, String code, String message, List<String> problems) {
        public Refusal { problems = List.copyOf(problems); }
    }

    public record Result(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() { return refusal == null; }
    }

    /** The V413 cleanup settings the run service reads: the stored values, the defaults on any read failure. */
    public record Cleanup(int waitDays, boolean disabledEnabled, int disabledDays) {
        public static final Cleanup DEFAULTS = new Cleanup(PolicyScheduleSettingsRepository.DEFAULT_CLEANUP_WAIT_DAYS,
                PolicyScheduleSettingsRepository.DEFAULT_DISABLED_CLEANUP_ENABLED,
                PolicyScheduleSettingsRepository.DEFAULT_DISABLED_CLEANUP_DAYS);
    }

    /** The stored row as the service reads it; a test replaces the repository with these two operations. */
    interface Store {
        Settings read();
        Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays);
        /** With the V409 history object cap; a store that does not know the cap ignores it. */
        default Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays,
                Integer historyObjectCap) {
            return write(actorFingerprint, expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays);
        }
        /** With the V413 cleanup settings; a store that does not know them ignores them. */
        default Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays,
                Integer historyObjectCap, PolicyScheduleSettingsRepository.CleanupValues cleanup) {
            return write(actorFingerprint, expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap);
        }
        /** With the V465 protected sites (null keeps them); a store that does not know them ignores them. */
        default Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays,
                Integer historyObjectCap, PolicyScheduleSettingsRepository.CleanupValues cleanup, List<String> protectedSites) {
            return write(actorFingerprint, expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap, cleanup);
        }
    }

    private final Store store;
    private final Clock clock;
    private volatile Cached cached;

    private record Cached(Duration horizon, int unusedDays, SnapshotFreshness freshness, Instant at) {}

    @Autowired
    public PolicyScheduleSettingsService(TransactionBoundary transactions) {
        this(new PolicyScheduleSettingsRepository(transactions), Clock.systemUTC());
    }

    public PolicyScheduleSettingsService(PolicyScheduleSettingsRepository repository, Clock clock) {
        this(new Store() {
            @Override public Settings read() { return repository.read(); }
            @Override public Settings write(String actor, Integer expiring, Integer unused, Integer stale, Integer old) {
                return repository.write(actor, expiring, unused, stale, old);
            }
            @Override public Settings write(String actor, Integer expiring, Integer unused, Integer stale, Integer old, Integer cap) {
                return repository.write(actor, expiring, unused, stale, old, cap);
            }
            @Override public Settings write(String actor, Integer expiring, Integer unused, Integer stale, Integer old, Integer cap,
                    PolicyScheduleSettingsRepository.CleanupValues cleanup) {
                return repository.write(actor, expiring, unused, stale, old, cap, cleanup);
            }
            @Override public Settings write(String actor, Integer expiring, Integer unused, Integer stale, Integer old, Integer cap,
                    PolicyScheduleSettingsRepository.CleanupValues cleanup, List<String> protectedSites) {
                return repository.write(actor, expiring, unused, stale, old, cap, cleanup, protectedSites);
            }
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
     * cache as the horizon), the default 180 on any read failure or implausible value; never throws.
     */
    public int unusedDays() { return current().unusedDays(); }

    /**
     * The "stale after N hours / old after N days" thresholds a stored policy snapshot is judged by: stored values cached 60 s
     * (the same cache as the horizon), the defaults (24 h, 7 d) on any read failure or implausible pair; never throws.
     */
    public SnapshotFreshness snapshotFreshness() { return current().freshness(); }

    /**
     * The protected sites as stored now. A failing read throws: an unreadable choice is never "none chosen".
     */
    public List<String> protectedSites() { return store.read().protectedSites(); }

    /** The cleanup settings as stored now (not cached: a changed Flow 7 switch applies at once); the defaults on any read failure. */
    public Cleanup cleanup() {
        try {
            return cleanupOf(store.read());
        } catch (RuntimeException unreadable) {
            return Cleanup.DEFAULTS;
        }
    }

    private static Cleanup cleanupOf(Settings stored) {
        var c = stored.cleanup();
        if (c == null) return Cleanup.DEFAULTS;
        return new Cleanup(c.waitDays() != null && waitInRange(c.waitDays()) ? c.waitDays() : Cleanup.DEFAULTS.waitDays(),
                c.disabledEnabled() == null ? Cleanup.DEFAULTS.disabledEnabled() : c.disabledEnabled(),
                c.disabledDays() != null && disabledDaysInRange(c.disabledDays()) ? c.disabledDays() : Cleanup.DEFAULTS.disabledDays());
    }

    private Cached current() {
        Instant now = clock.instant();
        Cached known = cached;
        if (known != null && now.isBefore(known.at().plus(CACHE))) return known;
        Duration horizon = defaultDuration();
        int unused = PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS;
        SnapshotFreshness freshness = defaultFreshness();
        try {
            Settings stored = store.read();
            if (inRange(stored.expiringHorizonDays())) horizon = Duration.ofDays(stored.expiringHorizonDays());
            if (unusedInRange(stored.unusedDays())) unused = stored.unusedDays();
            if (freshnessInRange(stored.snapshotStaleHours(), stored.snapshotOldDays())) {
                freshness = new SnapshotFreshness(stored.snapshotStaleHours(), stored.snapshotOldDays());
            }
        } catch (RuntimeException unreadable) {
            // the defaults above
        }
        Cached fresh = new Cached(horizon, unused, freshness, now);
        cached = fresh;
        return fresh;
    }

    /** The settings view for the caller; {@code canWrite} is decided by the caller's own permission, never by the browser. */
    public Map<String, Object> view(boolean canWrite) {
        Settings stored;
        boolean unreadable = false;
        try { stored = store.read(); }
        catch (RuntimeException failed) {
            stored = new Settings(PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS, PolicyScheduleSettingsRepository.DEFAULT_UNUSED_DAYS,
                    PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_STALE_HOURS, PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_OLD_DAYS, null, null);
            unreadable = true;
        }
        Map<String, Object> body = view(stored, canWrite);
        // True when the value shown is the built-in default because nothing could be read, never a stored value.
        body.put("unused_days_is_default", unreadable);
        body.put("snapshot_freshness_is_default", unreadable);
        // False: the empty list above is not the stored choice.
        body.put("protected_sites_readable", !unreadable);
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
        SnapshotFreshness freshness = freshnessInRange(stored.snapshotStaleHours(), stored.snapshotOldDays())
                ? new SnapshotFreshness(stored.snapshotStaleHours(), stored.snapshotOldDays()) : defaultFreshness();
        body.put(STALE_KEY, freshness.staleHours());
        body.put("snapshot_stale_default_hours", PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_STALE_HOURS);
        body.put("snapshot_stale_min_hours", PolicyScheduleSettingsRepository.MIN_SNAPSHOT_STALE_HOURS);
        body.put("snapshot_stale_max_hours", PolicyScheduleSettingsRepository.MAX_SNAPSHOT_STALE_HOURS);
        body.put(OLD_KEY, freshness.oldDays());
        body.put("snapshot_old_default_days", PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_OLD_DAYS);
        body.put("snapshot_old_min_days", PolicyScheduleSettingsRepository.MIN_SNAPSHOT_OLD_DAYS);
        body.put("snapshot_old_max_days", PolicyScheduleSettingsRepository.MAX_SNAPSHOT_OLD_DAYS);
        body.put(CAP_KEY, capInRange(stored.historyObjectCap()) ? stored.historyObjectCap() : PolicyScheduleSettingsRepository.DEFAULT_HISTORY_OBJECT_CAP);
        body.put("history_object_cap_default", PolicyScheduleSettingsRepository.DEFAULT_HISTORY_OBJECT_CAP);
        body.put("history_object_cap_min", PolicyScheduleSettingsRepository.MIN_HISTORY_OBJECT_CAP);
        body.put("history_object_cap_max", PolicyScheduleSettingsRepository.MAX_HISTORY_OBJECT_CAP);
        Cleanup cleanup = cleanupOf(stored);
        body.put(WAIT_KEY, cleanup.waitDays());
        body.put("cleanup_wait_default_days", PolicyScheduleSettingsRepository.DEFAULT_CLEANUP_WAIT_DAYS);
        body.put("cleanup_wait_min_days", PolicyScheduleSettingsRepository.MIN_CLEANUP_WAIT_DAYS);
        body.put("cleanup_wait_max_days", PolicyScheduleSettingsRepository.MAX_CLEANUP_WAIT_DAYS);
        body.put(DISABLED_ON_KEY, cleanup.disabledEnabled());
        body.put("disabled_cleanup_enabled_default", PolicyScheduleSettingsRepository.DEFAULT_DISABLED_CLEANUP_ENABLED);
        body.put(DISABLED_DAYS_KEY, cleanup.disabledDays());
        body.put("disabled_cleanup_default_days", PolicyScheduleSettingsRepository.DEFAULT_DISABLED_CLEANUP_DAYS);
        body.put("disabled_cleanup_min_days", PolicyScheduleSettingsRepository.MIN_DISABLED_CLEANUP_DAYS);
        body.put("disabled_cleanup_max_days", PolicyScheduleSettingsRepository.MAX_DISABLED_CLEANUP_DAYS);
        body.put(PROTECTED_KEY, stored.protectedSites());
        body.put("protected_sites_readable", true);
        body.put("updated_at", stored.updatedAt() == null ? null : stored.updatedAt().toString());
        body.put("can_write", canWrite);
        return body;
    }

    public Result update(String actorFingerprint, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return refused(403, NOT_PERMITTED, "No authenticated session.", List.of());
        }
        if (body == null || body.isEmpty()) {
            return refused(400, INVALID, "The body names no setting; send any of {\"" + KEY + "\": N} (" + RANGE_WORDS + "), {\"" + UNUSED_KEY + "\": N} ("
                    + UNUSED_RANGE_WORDS + "), {\"" + STALE_KEY + "\": N} (" + STALE_RANGE_WORDS + ") and {\"" + OLD_KEY + "\": N} ("
                    + OLD_RANGE_WORDS + "), {\"" + CAP_KEY + "\": N} (" + CAP_RANGE_WORDS + "), or one of " + WAIT_KEY + ", " + DISABLED_ON_KEY
                    + " and " + DISABLED_DAYS_KEY + " for cleanup runs, or {\"" + PROTECTED_KEY + "\": [..]} (" + PROTECTED_WORDS + ").",
                    List.of(KEY + ", " + UNUSED_KEY + ", " + STALE_KEY + ", " + OLD_KEY + ", " + CAP_KEY + ", " + WAIT_KEY + ", " + DISABLED_ON_KEY
                            + ", " + DISABLED_DAYS_KEY + " or " + PROTECTED_KEY + ": at least one is required"));
        }
        for (String key : body.keySet()) {
            if (!Set.of(KEY, UNUSED_KEY, STALE_KEY, OLD_KEY, CAP_KEY, WAIT_KEY, DISABLED_ON_KEY, DISABLED_DAYS_KEY, PROTECTED_KEY)
                    .contains(key)) {
                return refused(400, INVALID, "Nothing was changed: " + key + " is not a policy schedule setting.", List.of(key + ": not a policy schedule setting"));
            }
        }
        // The whole body is validated before anything is stored: one bad key refuses both.
        List<String> problems = new java.util.ArrayList<>();
        Integer horizon = null, unused = null, stale = null, old = null, cap = null;
        if (body.containsKey(KEY)) {
            horizon = whole(body.get(KEY));
            if (horizon == null || !inRange(horizon)) { problems.add(KEY + ": must be " + RANGE_WORDS); horizon = null; }
        }
        if (body.containsKey(UNUSED_KEY)) {
            unused = whole(body.get(UNUSED_KEY));
            if (unused == null || !unusedInRange(unused)) { problems.add(UNUSED_KEY + ": must be " + UNUSED_RANGE_WORDS); unused = null; }
        }
        if (body.containsKey(STALE_KEY)) {
            stale = whole(body.get(STALE_KEY));
            if (stale == null || !staleInRange(stale)) { problems.add(STALE_KEY + ": must be " + STALE_RANGE_WORDS); stale = null; }
        }
        if (body.containsKey(OLD_KEY)) {
            old = whole(body.get(OLD_KEY));
            if (old == null || !oldInRange(old)) { problems.add(OLD_KEY + ": must be " + OLD_RANGE_WORDS); old = null; }
        }
        if (body.containsKey(CAP_KEY)) {
            cap = whole(body.get(CAP_KEY));
            if (cap == null || !capInRange(cap)) { problems.add(CAP_KEY + ": must be " + CAP_RANGE_WORDS); cap = null; }
        }
        Integer wait = null, disabledDays = null;
        Boolean disabledOn = null;
        if (body.containsKey(WAIT_KEY)) {
            wait = whole(body.get(WAIT_KEY));
            if (wait == null || !waitInRange(wait)) { problems.add(WAIT_KEY + ": must be " + WAIT_RANGE_WORDS); wait = null; }
        }
        if (body.containsKey(DISABLED_ON_KEY)) {
            if (body.get(DISABLED_ON_KEY) instanceof Boolean on) disabledOn = on;
            else problems.add(DISABLED_ON_KEY + ": must be true or false");
        }
        if (body.containsKey(DISABLED_DAYS_KEY)) {
            disabledDays = whole(body.get(DISABLED_DAYS_KEY));
            if (disabledDays == null || !disabledDaysInRange(disabledDays)) {
                problems.add(DISABLED_DAYS_KEY + ": must be " + DISABLED_DAYS_RANGE_WORDS);
                disabledDays = null;
            }
        }
        List<String> sites = null;
        if (body.containsKey(PROTECTED_KEY)) {
            sites = siteList(body.get(PROTECTED_KEY));
            if (sites == null) problems.add(PROTECTED_KEY + ": must be " + PROTECTED_WORDS);
        }
        if (!problems.isEmpty()) {
            return refused(400, INVALID, "Nothing was changed: " + String.join("; ", problems) + ".", problems);
        }
        Settings current;
        try { current = store.read(); }
        catch (RuntimeException unreadable) { current = null; }
        if (stale != null || old != null) {
            // The cross rule judges the pair that would be stored: a key left out keeps the stored value (the default when none can be read).
            int effectiveStale = stale != null ? stale : current != null && staleInRange(current.snapshotStaleHours())
                    ? current.snapshotStaleHours() : PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_STALE_HOURS;
            int effectiveOld = old != null ? old : current != null && oldInRange(current.snapshotOldDays())
                    ? current.snapshotOldDays() : PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_OLD_DAYS;
            if (!oldFollowsStale(effectiveStale, effectiveOld)) {
                String problem = OLD_KEY + " (" + effectiveOld + " d = " + effectiveOld * 24 + " h) must be greater than " + STALE_KEY + " (" + effectiveStale + " h)";
                return refused(400, FRESHNESS_ORDER, "Nothing was changed: " + problem + ".", List.of(problem));
            }
        }
        if (current != null && current.updatedAt() != null
                && (horizon == null || current.expiringHorizonDays() == horizon)
                && (unused == null || current.unusedDays() == unused)
                && (stale == null || current.snapshotStaleHours() == stale)
                && (old == null || current.snapshotOldDays() == old)
                && (cap == null || current.historyObjectCap() == cap)
                && (wait == null || cleanupOf(current).waitDays() == wait)
                && (disabledOn == null || cleanupOf(current).disabledEnabled() == disabledOn)
                && (disabledDays == null || cleanupOf(current).disabledDays() == disabledDays)
                && (sites == null || sites.equals(current.protectedSites().stream().sorted().toList()))) {
            return new Result(view(current, true), null);
        }
        var cleanup = new PolicyScheduleSettingsRepository.CleanupValues(wait, disabledOn, disabledDays);
        Settings stored = sites != null ? store.write(actorFingerprint, horizon, unused, stale, old, cap, cleanup, sites)
                : cleanup.isEmpty() ? store.write(actorFingerprint, horizon, unused, stale, old, cap)
                : store.write(actorFingerprint, horizon, unused, stale, old, cap, cleanup);
        cached = null;
        return new Result(view(stored, true), null);
    }

    /** The names stripped, without repeats, in order; null when the value is not such a list. Whether IPAM holds a name is not checked. */
    private static List<String> siteList(Object value) {
        if (!(value instanceof List<?> list)) return null;
        var names = new java.util.TreeSet<String>();
        for (Object element : list) {
            if (!(element instanceof String text)) return null;
            String name = text.strip();
            if (name.isEmpty() || name.length() > PolicyScheduleSettingsRepository.MAX_PROTECTED_SITE_LENGTH
                    || name.chars().anyMatch(Character::isISOControl)) return null;
            names.add(name);
        }
        return names.size() > PolicyScheduleSettingsRepository.MAX_PROTECTED_SITES ? null : List.copyOf(names);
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

    private static boolean staleInRange(int hours) {
        return hours >= PolicyScheduleSettingsRepository.MIN_SNAPSHOT_STALE_HOURS && hours <= PolicyScheduleSettingsRepository.MAX_SNAPSHOT_STALE_HOURS;
    }

    private static boolean capInRange(int objects) {
        return objects >= PolicyScheduleSettingsRepository.MIN_HISTORY_OBJECT_CAP && objects <= PolicyScheduleSettingsRepository.MAX_HISTORY_OBJECT_CAP;
    }

    private static boolean waitInRange(int days) {
        return days >= PolicyScheduleSettingsRepository.MIN_CLEANUP_WAIT_DAYS && days <= PolicyScheduleSettingsRepository.MAX_CLEANUP_WAIT_DAYS;
    }

    private static boolean disabledDaysInRange(int days) {
        return days >= PolicyScheduleSettingsRepository.MIN_DISABLED_CLEANUP_DAYS
                && days <= PolicyScheduleSettingsRepository.MAX_DISABLED_CLEANUP_DAYS;
    }

    private static boolean oldInRange(int days) {
        return days >= PolicyScheduleSettingsRepository.MIN_SNAPSHOT_OLD_DAYS && days <= PolicyScheduleSettingsRepository.MAX_SNAPSHOT_OLD_DAYS;
    }

    /** The cross rule: "old" (days) lies strictly after "stale" (hours). */
    static boolean oldFollowsStale(int staleHours, int oldDays) { return (long) oldDays * 24 > staleHours; }

    private static boolean freshnessInRange(int staleHours, int oldDays) {
        return staleInRange(staleHours) && oldInRange(oldDays) && oldFollowsStale(staleHours, oldDays);
    }

    private static SnapshotFreshness defaultFreshness() {
        return new SnapshotFreshness(PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_STALE_HOURS, PolicyScheduleSettingsRepository.DEFAULT_SNAPSHOT_OLD_DAYS);
    }

    private static Duration defaultDuration() { return Duration.ofDays(PolicyScheduleSettingsRepository.DEFAULT_EXPIRING_HORIZON_DAYS); }

    private static Result refused(int status, String code, String message, List<String> problems) {
        return new Result(null, new Refusal(status, code, message, problems));
    }
}
