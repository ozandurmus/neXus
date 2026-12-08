package com.securityexpert.nexus.ui2.service.device.backup;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.securityexpert.nexus.ui2.persistence.artefact.BackupDeviationSettingsRepository;

/**
 * The Backups "major configuration changes" window as an operator setting (PO rule 2026-12-02 "configurable, not
 * constant"): how many days back the card compares stored configuration runs. No stored row, or any read failure, is the
 * built-in 7 days exactly as before the setting existed.
 *
 * <p>{@link #get()} is the supplier the deviations service reads once per evaluation; it is cached for
 * {@value #CACHE_SECONDS} seconds against the injected clock and never throws, so a settings problem never fails a
 * deviations read. The source is {@code DEFAULT} while the window equals the built-in 7 days and {@code SETTING} when an
 * operator moved it away from it.</p>
 */
public final class BackupDeviationSettingsService implements Supplier<Duration> {
    private static final Logger LOG = LoggerFactory.getLogger(BackupDeviationSettingsService.class);

    public static final int MIN_DAYS = 1;
    /** The most the comparison can rely on: configuration archives are kept 30 days by default (V164, PO 2026-10-18). */
    public static final int MAX_DAYS = 30;
    public static final int DEFAULT_DAYS = 7;
    static final long CACHE_SECONDS = 60;
    static final String FIELD = "window_days";
    static final String RANGE_WORDS = "window_days must be a whole number of days from " + MIN_DAYS + " to " + MAX_DAYS
            + " (" + DEFAULT_DAYS + " is the default)";

    /** A refused write: the HTTP status, a stable code and a sentence naming the range. */
    public static final class Refusal extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final int status;
        private final String code;

        public Refusal(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }

        public int status() {
            return status;
        }

        public String code() {
            return code;
        }
    }

    /** What the settings read answers. */
    public record View(int windowDays, Instant updatedAt) {
        public String source() {
            return windowDays == DEFAULT_DAYS ? "DEFAULT" : "SETTING";
        }
    }

    private record Cached(Instant at, int days) {}

    private final BackupDeviationSettingsRepository repository;
    private final Clock clock;
    private volatile Cached cached;

    public BackupDeviationSettingsService(BackupDeviationSettingsRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The window in force now (cached, never throws): the stored days, else the built-in 7. */
    public Duration window() {
        Instant now = clock.instant();
        Cached last = cached;
        if (last != null && now.isBefore(last.at().plusSeconds(CACHE_SECONDS))) {
            return Duration.ofDays(last.days());
        }
        try {
            int fresh = repository.read().map(BackupDeviationSettingsRepository.Settings::windowDays)
                    .filter(days -> days >= MIN_DAYS && days <= MAX_DAYS).orElse(DEFAULT_DAYS);
            cached = new Cached(now, fresh);
            return Duration.ofDays(fresh);
        } catch (RuntimeException e) {
            LOG.warn("backup_deviation_settings_read_failed error_class={}", e.getClass().getSimpleName());
            return Duration.ofDays(DEFAULT_DAYS);
        }
    }

    @Override
    public Duration get() {
        return window();
    }

    /** Reads the stored settings without the cache (the settings route); a read failure is reported, not hidden. */
    public View read() {
        return view(repository.read());
    }

    /**
     * Sets the window ({@code raw} is the parsed JSON value). A value equal to the stored one writes nothing. The write is
     * audited by the table's trigger.
     *
     * @return the settings now stored, with whether anything changed
     */
    public Map<String, Object> set(String actorFingerprint, Object raw) {
        int days = validate(raw);
        Optional<BackupDeviationSettingsRepository.Settings> stored = repository.read();
        boolean changed = stored.map(s -> s.windowDays() != days).orElse(true);
        Optional<BackupDeviationSettingsRepository.Settings> after = changed
                ? Optional.of(repository.writeWindowDays(actorFingerprint, days)) : stored;
        cached = null;
        Map<String, Object> out = new LinkedHashMap<>(describe(view(after)));
        out.put("changed", changed);
        return out;
    }

    /** An integer number from 1 to 30 is returned; everything else (a string, a fraction, a boolean, null) is refused with the range. */
    static int validate(Object raw) {
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            if (value >= MIN_DAYS && value <= MAX_DAYS) {
                return (int) value;
            }
        }
        throw new Refusal(400, "INVALID_WINDOW_DAYS", RANGE_WORDS);
    }

    /** The JSON the settings route answers: the stored days, the default, the bounds, the source and the write time. */
    public static Map<String, Object> describe(View view) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(FIELD, view.windowDays());
        out.put("default_days", DEFAULT_DAYS);
        out.put("min_days", MIN_DAYS);
        out.put("max_days", MAX_DAYS);
        out.put("window_source", view.source());
        out.put("updated_at", view.updatedAt() == null ? null : view.updatedAt().toString());
        return out;
    }

    private static View view(Optional<BackupDeviationSettingsRepository.Settings> stored) {
        return stored.map(s -> new View(s.windowDays(), s.updatedAt())).orElse(new View(DEFAULT_DAYS, null));
    }
}
