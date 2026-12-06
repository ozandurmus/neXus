package com.securityexpert.nexus.ui2.service.changes;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository.Settings;

/**
 * The Changes screen's "newest read is stale after" window as a security_admin setting (PO rule 2026-12-02 01:00:
 * an operational value is a runtime setting, not a constant). One integer, hours, 6..720, default 48.
 *
 * <p>As a {@link Supplier} it is what {@link ChangeFeedService} reads at each call: the stored value cached for
 * {@value #CACHE_SECONDS} seconds against the injected {@link Clock}, and the 48-hour default on any read failure
 * (a feed read never fails because the setting could not be read). A write drops the cache, so the next read sees it.
 * Reading the clock here only paces the cache; the change evaluation itself keeps its {@code now} parameter.</p>
 */
public final class ChangeFeedSettingsService implements Supplier<StaleWindow> {
    static final long CACHE_SECONDS = 60;
    static final String KEY = "stale_after_hours";

    private final ChangeFeedSettingsRepository repository;
    private final Clock clock;
    private StaleWindow cached;
    private Instant cachedUntil = Instant.MIN;

    public ChangeFeedSettingsService(ChangeFeedSettingsRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The window in force: the stored value (cached), or the default when there is no operator value or the read failed. */
    @Override
    public synchronized StaleWindow get() {
        Instant now = clock.instant();
        if (cached != null && now.isBefore(cachedUntil)) return cached;
        StaleWindow window;
        try {
            window = windowOf(repository.read());
        } catch (RuntimeException e) {
            window = StaleWindow.DEFAULT; // the setting cannot be read: today's behaviour, never a failed feed
        }
        cached = window;
        cachedUntil = now.plusSeconds(CACHE_SECONDS);
        return window;
    }

    /** The stored value is an operator's only once an operator wrote it; the migration's seed row is the default. */
    private static StaleWindow windowOf(Optional<Settings> stored) {
        if (stored.isEmpty()) return StaleWindow.DEFAULT;
        Settings s = stored.get();
        if (!inRange(s.staleAfterHours())) return StaleWindow.DEFAULT;
        String source = s.updatedBy() == null ? StaleWindow.DEFAULT_SOURCE : StaleWindow.SETTING_SOURCE;
        return new StaleWindow(Duration.ofHours(s.staleAfterHours()), source);
    }

    static boolean inRange(long hours) {
        return hours >= ChangeFeedSettingsRepository.MIN_STALE_AFTER_HOURS && hours <= ChangeFeedSettingsRepository.MAX_STALE_AFTER_HOURS;
    }

    private synchronized void forget() {
        cached = null;
        cachedUntil = Instant.MIN;
    }

    /** The setting for the screen and the CLI. A failing read says so (503) instead of guessing. */
    public Map<String, Object> view(boolean canWrite) {
        Optional<Settings> stored;
        try {
            stored = repository.read();
        } catch (RuntimeException e) {
            throw new ChangeFeedService.RefusedException(503, "CHANGE_FEED_SETTINGS_UNAVAILABLE",
                    "The stale-read window could not be read; the Changes screen uses the default of "
                            + ChangeFeedSettingsRepository.DEFAULT_STALE_AFTER_HOURS + " hours meanwhile.");
        }
        StaleWindow window = windowOf(stored);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(KEY, window.value().toHours());
        body.put("source", window.source());
        body.put("default_hours", ChangeFeedSettingsRepository.DEFAULT_STALE_AFTER_HOURS);
        body.put("min_hours", ChangeFeedSettingsRepository.MIN_STALE_AFTER_HOURS);
        body.put("max_hours", ChangeFeedSettingsRepository.MAX_STALE_AFTER_HOURS);
        Instant at = stored.filter(s -> s.updatedBy() != null).map(Settings::updatedAt).orElse(null);
        body.put("updated_at", at == null ? null : at.toString());
        body.put("can_write", canWrite);
        return body;
    }

    /**
     * Stores the hours. The body is exactly {@code {"stale_after_hours": N}} with N a whole number inside the range;
     * anything else is refused (400) and nothing is stored. The same value as stored is a no-op: nothing is written.
     */
    public Map<String, Object> update(String actorFingerprint, Map<String, Object> body) {
        int hours = parse(body);
        Optional<Settings> stored;
        try {
            stored = repository.read();
        } catch (RuntimeException e) {
            throw new ChangeFeedService.RefusedException(503, "CHANGE_FEED_SETTINGS_UNAVAILABLE",
                    "The stale-read window could not be read, so nothing was changed.");
        }
        boolean same = stored.isPresent() && stored.get().staleAfterHours() == hours;
        if (!same) {
            try {
                repository.write(actorFingerprint, hours);
            } catch (RuntimeException e) {
                throw new ChangeFeedService.RefusedException(503, "CHANGE_FEED_SETTINGS_UNAVAILABLE",
                        "The stale-read window could not be stored; nothing was changed.");
            }
            forget();
        }
        return view(true);
    }

    private static int parse(Map<String, Object> body) {
        String range = ChangeFeedSettingsRepository.MIN_STALE_AFTER_HOURS + " to " + ChangeFeedSettingsRepository.MAX_STALE_AFTER_HOURS;
        if (body == null || body.size() != 1 || !body.containsKey(KEY)) {
            throw new ChangeFeedService.RefusedException(400, "CHANGE_FEED_SETTINGS_INVALID",
                    "The body is {\"" + KEY + "\": N} with N a whole number of hours, " + range + ".");
        }
        Object value = body.get(KEY);
        boolean whole = value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte;
        if (!whole || !inRange(((Number) value).longValue())) {
            throw new ChangeFeedService.RefusedException(400, "CHANGE_FEED_SETTINGS_INVALID",
                    KEY + " must be a whole number of hours, " + range + ".");
        }
        return ((Number) value).intValue();
    }
}
