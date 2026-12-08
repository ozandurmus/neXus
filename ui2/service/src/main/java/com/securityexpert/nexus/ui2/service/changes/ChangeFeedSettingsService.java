package com.securityexpert.nexus.ui2.service.changes;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository.Values;

/**
 * The Changes screen's windows as security_admin settings (PO rule 2026-12-02 01:00: an operational value is a runtime
 * setting, not a constant): the "newest read is stale after" window (hours, 6..720, default 48), the default range of a
 * request without {@code from} (hours, 1..168, default 24), the longest range (days, 1..31, default 31) and the failed
 * configuration read look-back (days, 1..31, default 7). The default range must not exceed the longest range.
 *
 * <p>As a {@link Supplier} it is what {@link ChangeFeedService} reads at each call ({@link #feedWindows()} is the second
 * supplier): the stored values cached for {@value #CACHE_SECONDS} seconds against the injected {@link Clock}, and today's
 * defaults on any read failure (a feed read never fails because a setting could not be read). A write drops the cache,
 * so the next read sees it. Reading the clock here only paces the cache; the change evaluation itself keeps its
 * {@code now} parameter.</p>
 */
public final class ChangeFeedSettingsService implements Supplier<StaleWindow> {
    static final long CACHE_SECONDS = 60;
    static final String KEY = "stale_after_hours";
    static final String KEY_DEFAULT_RANGE = "default_range_hours";
    static final String KEY_MAX_RANGE = "max_range_days";
    static final String KEY_LOOKBACK = "failure_lookback_days";
    private static final List<String> KEYS = List.of(KEY, KEY_DEFAULT_RANGE, KEY_MAX_RANGE, KEY_LOOKBACK);

    private record Snapshot(StaleWindow stale, FeedWindows feed) {
        static final Snapshot DEFAULT = new Snapshot(StaleWindow.DEFAULT, FeedWindows.DEFAULT);
    }

    private final ChangeFeedSettingsRepository repository;
    private final Clock clock;
    private Snapshot cached;
    private Instant cachedUntil = Instant.MIN;

    public ChangeFeedSettingsService(ChangeFeedSettingsRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The stale window in force: the stored value (cached), or the default when there is no operator value or the read failed. */
    @Override
    public StaleWindow get() {
        return snapshot().stale();
    }

    /** The default range, longest range and look-back in force (the same cached read as {@link #get()}). */
    public FeedWindows feedWindows() {
        return snapshot().feed();
    }

    private synchronized Snapshot snapshot() {
        Instant now = clock.instant();
        if (cached != null && now.isBefore(cachedUntil)) return cached;
        Snapshot snapshot;
        try {
            snapshot = snapshotOf(repository.read());
        } catch (RuntimeException e) {
            snapshot = Snapshot.DEFAULT; // the setting cannot be read: today's behaviour, never a failed feed
        }
        cached = snapshot;
        cachedUntil = now.plusSeconds(CACHE_SECONDS);
        return snapshot;
    }

    /**
     * The stored values are an operator's only once an operator wrote the row; the migration's seed row is the default.
     * A group whose stored values are outside their bounds (or whose default range exceeds the longest range) gives
     * that group's default, never a failure.
     */
    private static Snapshot snapshotOf(Optional<Settings> stored) {
        if (stored.isEmpty()) return Snapshot.DEFAULT;
        Settings s = stored.get();
        boolean operator = s.updatedBy() != null;
        StaleWindow stale = StaleWindow.DEFAULT;
        if (inRange(s.staleAfterHours())) {
            stale = new StaleWindow(Duration.ofHours(s.staleAfterHours()), operator ? StaleWindow.SETTING_SOURCE : StaleWindow.DEFAULT_SOURCE);
        }
        FeedWindows feed = FeedWindows.DEFAULT;
        if (feedValuesValid(s.values())) {
            boolean changed = operator
                    && (s.defaultRangeHours() != Values.DEFAULTS.defaultRangeHours() || s.maxRangeDays() != Values.DEFAULTS.maxRangeDays()
                            || s.failureLookbackDays() != Values.DEFAULTS.failureLookbackDays());
            feed = new FeedWindows(Duration.ofHours(s.defaultRangeHours()), Duration.ofDays(s.maxRangeDays()),
                    Duration.ofDays(s.failureLookbackDays()), changed ? StaleWindow.SETTING_SOURCE : StaleWindow.DEFAULT_SOURCE);
        }
        return new Snapshot(stale, feed);
    }

    private static boolean feedValuesValid(Values v) {
        return between(v.defaultRangeHours(), ChangeFeedSettingsRepository.MIN_DEFAULT_RANGE_HOURS, ChangeFeedSettingsRepository.MAX_DEFAULT_RANGE_HOURS)
                && between(v.maxRangeDays(), ChangeFeedSettingsRepository.MIN_MAX_RANGE_DAYS, ChangeFeedSettingsRepository.MAX_MAX_RANGE_DAYS)
                && between(v.failureLookbackDays(), ChangeFeedSettingsRepository.MIN_FAILURE_LOOKBACK_DAYS, ChangeFeedSettingsRepository.MAX_FAILURE_LOOKBACK_DAYS)
                && v.defaultRangeHours() <= v.maxRangeDays() * 24L;
    }

    static boolean inRange(long hours) {
        return between(hours, ChangeFeedSettingsRepository.MIN_STALE_AFTER_HOURS, ChangeFeedSettingsRepository.MAX_STALE_AFTER_HOURS);
    }

    private static boolean between(long value, long min, long max) {
        return value >= min && value <= max;
    }

    private synchronized void forget() {
        cached = null;
        cachedUntil = Instant.MIN;
    }

    private static final String UNREADABLE = "The Changes settings could not be read; the Changes screen uses its defaults meanwhile.";

    /** The settings for the screen and the CLI. A failing read says so (503) instead of guessing. */
    public Map<String, Object> view(boolean canWrite) {
        Optional<Settings> stored;
        try {
            stored = repository.read();
        } catch (RuntimeException e) {
            throw new ChangeFeedService.RefusedException(503, "CHANGE_FEED_SETTINGS_UNAVAILABLE", UNREADABLE);
        }
        Snapshot snapshot = snapshotOf(stored);
        StaleWindow window = snapshot.stale();
        FeedWindows feed = snapshot.feed();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(KEY, window.value().toHours());
        body.put("source", window.source());
        body.put("default_hours", ChangeFeedSettingsRepository.DEFAULT_STALE_AFTER_HOURS);
        body.put("min_hours", ChangeFeedSettingsRepository.MIN_STALE_AFTER_HOURS);
        body.put("max_hours", ChangeFeedSettingsRepository.MAX_STALE_AFTER_HOURS);
        body.put(KEY_DEFAULT_RANGE, feed.defaultRange().toHours());
        body.put(KEY_MAX_RANGE, feed.maxRange().toDays());
        body.put(KEY_LOOKBACK, feed.failureLookback().toDays());
        body.put("range_source", feed.source());
        body.put("range_defaults", rangeBounds(ChangeFeedSettingsRepository.DEFAULT_DEFAULT_RANGE_HOURS,
                ChangeFeedSettingsRepository.DEFAULT_MAX_RANGE_DAYS, ChangeFeedSettingsRepository.DEFAULT_FAILURE_LOOKBACK_DAYS));
        body.put("range_min", rangeBounds(ChangeFeedSettingsRepository.MIN_DEFAULT_RANGE_HOURS,
                ChangeFeedSettingsRepository.MIN_MAX_RANGE_DAYS, ChangeFeedSettingsRepository.MIN_FAILURE_LOOKBACK_DAYS));
        body.put("range_max", rangeBounds(ChangeFeedSettingsRepository.MAX_DEFAULT_RANGE_HOURS,
                ChangeFeedSettingsRepository.MAX_MAX_RANGE_DAYS, ChangeFeedSettingsRepository.MAX_FAILURE_LOOKBACK_DAYS));
        Instant at = stored.filter(s -> s.updatedBy() != null).map(Settings::updatedAt).orElse(null);
        body.put("updated_at", at == null ? null : at.toString());
        body.put("can_write", canWrite);
        return body;
    }

    private static Map<String, Object> rangeBounds(int defaultRangeHours, int maxRangeDays, int failureLookbackDays) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(KEY_DEFAULT_RANGE, defaultRangeHours);
        m.put(KEY_MAX_RANGE, maxRangeDays);
        m.put(KEY_LOOKBACK, failureLookbackDays);
        return m;
    }

    /**
     * Stores the values. The body holds any non-empty subset of the four keys, each a whole number inside its range;
     * absent keys keep their stored value; anything else (an unknown key, null, a text, a fraction, an empty body, a
     * default range above the longest range) is refused (400) and nothing is stored. The same values as stored are a
     * no-op: nothing is written.
     */
    public Map<String, Object> update(String actorFingerprint, Map<String, Object> body) {
        Map<String, Integer> given = parse(body);
        Optional<Settings> stored;
        try {
            stored = repository.read();
        } catch (RuntimeException e) {
            throw new ChangeFeedService.RefusedException(503, "CHANGE_FEED_SETTINGS_UNAVAILABLE",
                    "The Changes settings could not be read, so nothing was changed.");
        }
        Values base = stored.map(Settings::values).orElse(Values.DEFAULTS);
        Values next = new Values(given.getOrDefault(KEY, base.staleAfterHours()),
                given.getOrDefault(KEY_DEFAULT_RANGE, base.defaultRangeHours()),
                given.getOrDefault(KEY_MAX_RANGE, base.maxRangeDays()),
                given.getOrDefault(KEY_LOOKBACK, base.failureLookbackDays()));
        if (next.defaultRangeHours() > next.maxRangeDays() * 24L) {
            throw new ChangeFeedService.RefusedException(400, "CHANGE_FEED_SETTINGS_INVALID", KEY_DEFAULT_RANGE + " (" + next.defaultRangeHours()
                    + " hours) must not exceed " + KEY_MAX_RANGE + " (" + next.maxRangeDays() + " days = " + next.maxRangeDays() * 24L + " hours).");
        }
        boolean same = stored.isPresent() && stored.get().values().equals(next);
        if (!same) {
            try {
                repository.write(actorFingerprint, next);
            } catch (RuntimeException e) {
                throw new ChangeFeedService.RefusedException(503, "CHANGE_FEED_SETTINGS_UNAVAILABLE",
                        "The Changes settings could not be stored; nothing was changed.");
            }
            forget();
        }
        return view(true);
    }

    private static Map<String, Integer> parse(Map<String, Object> body) {
        if (body == null || body.isEmpty()) {
            throw new ChangeFeedService.RefusedException(400, "CHANGE_FEED_SETTINGS_INVALID",
                    "The body holds one or more of " + String.join(", ", KEYS) + ", each a whole number.");
        }
        for (String key : body.keySet()) {
            if (!KEYS.contains(key)) {
                throw new ChangeFeedService.RefusedException(400, "CHANGE_FEED_SETTINGS_INVALID",
                        "Unknown key; the body holds only " + String.join(", ", KEYS) + ".");
            }
        }
        Map<String, Integer> given = new LinkedHashMap<>();
        check(body, KEY, ChangeFeedSettingsRepository.MIN_STALE_AFTER_HOURS, ChangeFeedSettingsRepository.MAX_STALE_AFTER_HOURS, "hours", given);
        check(body, KEY_DEFAULT_RANGE, ChangeFeedSettingsRepository.MIN_DEFAULT_RANGE_HOURS, ChangeFeedSettingsRepository.MAX_DEFAULT_RANGE_HOURS, "hours", given);
        check(body, KEY_MAX_RANGE, ChangeFeedSettingsRepository.MIN_MAX_RANGE_DAYS, ChangeFeedSettingsRepository.MAX_MAX_RANGE_DAYS, "days", given);
        check(body, KEY_LOOKBACK, ChangeFeedSettingsRepository.MIN_FAILURE_LOOKBACK_DAYS, ChangeFeedSettingsRepository.MAX_FAILURE_LOOKBACK_DAYS, "days", given);
        return given;
    }

    private static void check(Map<String, Object> body, String key, int min, int max, String unit, Map<String, Integer> given) {
        if (!body.containsKey(key)) return;
        Object value = body.get(key);
        boolean whole = value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte;
        if (!whole || !between(((Number) value).longValue(), min, max)) {
            throw new ChangeFeedService.RefusedException(400, "CHANGE_FEED_SETTINGS_INVALID",
                    key + " must be a whole number of " + unit + ", " + min + " to " + max + ".");
        }
        given.put(key, ((Number) value).intValue());
    }
}
