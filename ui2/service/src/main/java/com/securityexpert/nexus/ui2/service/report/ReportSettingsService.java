package com.securityexpert.nexus.ui2.service.report;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.report.ReportSettingsRepository;

/**
 * Reports setting {@code report_settings.retention_days} (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05; PO rule of
 * 2026-12-02 01:00: retention days are runtime settings): how many days a newly generated report file stays available.
 * Default {@value #DEFAULT_DAYS}, bounds {@value #MIN_DAYS} to {@value #MAX_DAYS}.
 *
 * <p>A change reaches only reports generated afterwards: a run and its artefact keep the {@code expires_at} they were
 * created with, and the worker's pruner deletes by that stored expiry. The read used by report requests is cached for
 * {@value #CACHE_SECONDS} seconds against the injected clock and never fails a request: a missing row, a read failure or an
 * out-of-range stored value answers {@value #DEFAULT_DAYS}, and the failure's class is logged at most once per minute.</p>
 */
public final class ReportSettingsService {

    public static final int DEFAULT_DAYS = 30;
    public static final int MIN_DAYS = 1;
    public static final int MAX_DAYS = 365;
    static final long CACHE_SECONDS = 60;
    private static final Logger LOG = Logger.getLogger(ReportSettingsService.class.getName());

    /** A refused change: HTTP status, a stable code and a sentence the screen and CLI show. */
    public record Refusal(int status, String code, String message) {
    }

    /** The outcome of {@link #update}: the new view on success, otherwise the refusal. */
    public record Result(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() {
            return refusal == null;
        }
    }

    private record Snapshot(int days, Instant updatedAt, boolean fromStore) {
    }

    private final ReportSettingsRepository repository;
    private final Clock clock;
    private final Object lock = new Object();
    private Snapshot cached;
    private Instant cachedAt;
    private Instant lastFailureLogAt;

    public ReportSettingsService(ReportSettingsRepository repositoryOrNull, Clock clock) {
        this.repository = repositoryOrNull;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** No store behind it: always the default, a change is refused. Used where no database is wired. */
    public static ReportSettingsService defaults(Clock clock) {
        return new ReportSettingsService(null, clock);
    }

    /** The retention for a report generated now: cached for a minute, {@value #DEFAULT_DAYS} days whenever the row cannot be read. */
    public Duration retention() {
        return Duration.ofDays(snapshot(false).days());
    }

    /** The days as the screen shows them: a fresh read (the cache is refreshed with it), the default when unreadable. */
    public Map<String, Object> view(boolean canWrite) {
        Snapshot s = snapshot(true);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("retention_days", s.days());
        body.put("default_days", DEFAULT_DAYS);
        body.put("min_days", MIN_DAYS);
        body.put("max_days", MAX_DAYS);
        body.put("can_write", canWrite && repository != null);
        body.put("updated_at", s.updatedAt() == null ? null : s.updatedAt().toString());
        body.put("stored", s.fromStore());
        return body;
    }

    /**
     * Validates and stores {@code retention_days}. The body names exactly that one key with a whole number inside the
     * bounds; anything else is refused with 400 naming the range and nothing is written. The same value as stored is a
     * no-op. A lower value is stored and answered with a plain {@code warning}: a warning never refuses.
     */
    public Result update(String actor, Map<String, Object> request) {
        if (repository == null) {
            return refuse(503, "REPORT_SETTINGS_UNAVAILABLE", "The report settings store is not available.");
        }
        if (request == null || request.size() != 1 || !request.containsKey("retention_days")) {
            return refuse(400, "INVALID_REPORT_SETTINGS", "The body is {\"retention_days\": N} with N a whole number from "
                    + MIN_DAYS + " to " + MAX_DAYS + ".");
        }
        Integer days = wholeNumber(request.get("retention_days"));
        if (days == null || days < MIN_DAYS || days > MAX_DAYS) {
            return refuse(400, "INVALID_RETENTION_DAYS", "retention_days is a whole number of days from " + MIN_DAYS
                    + " to " + MAX_DAYS + ".");
        }
        Snapshot before = snapshot(true);
        if (before.fromStore() && before.days() == days) {
            Map<String, Object> body = view(true);
            body.put("changed", false);
            return new Result(body, null);
        }
        try {
            repository.writeRetentionDays(actor, days);
        } catch (RuntimeException e) {
            logFailure(e);
            return refuse(503, "REPORT_SETTINGS_UNAVAILABLE", "The report settings could not be stored; nothing changed.");
        }
        synchronized (lock) {
            cached = null; // the next read, on this pod, sees the stored value
        }
        Map<String, Object> body = view(true);
        body.put("changed", true);
        if (days < before.days()) {
            body.put("warning", "Files already stored keep the expiry they were created with; only reports generated from now on are kept for "
                    + days + (days == 1 ? " day." : " days."));
        }
        return new Result(body, null);
    }

    private static Integer wholeNumber(Object value) {
        if (value instanceof Integer i) return i;
        if (value instanceof Long l && l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE) return l.intValue();
        return null; // null, a string, a boolean, a fraction (7.0 too) or a number beyond int
    }

    private static Result refuse(int status, String code, String message) {
        return new Result(null, new Refusal(status, code, message));
    }

    private Snapshot snapshot(boolean fresh) {
        Instant now = clock.instant();
        synchronized (lock) {
            if (!fresh && cached != null && cachedAt != null && now.isBefore(cachedAt.plusSeconds(CACHE_SECONDS))) {
                return cached;
            }
            Snapshot read = load(now);
            cached = read;
            cachedAt = now;
            return read;
        }
    }

    private Snapshot load(Instant now) {
        Snapshot fallback = new Snapshot(DEFAULT_DAYS, null, false);
        if (repository == null) return fallback;
        try {
            Optional<ReportSettingsRepository.Settings> row = repository.read();
            if (row.isEmpty()) return fallback;
            int days = row.get().retentionDays();
            if (days < MIN_DAYS || days > MAX_DAYS) return fallback; // the CHECK makes this unreachable; never trust it blindly
            return new Snapshot(days, row.get().updatedAt(), true);
        } catch (RuntimeException e) {
            logFailure(e);
            return fallback;
        }
    }

    /** The exception class only, at most once per minute: a failing settings read must not flood the log or leak a message. */
    private void logFailure(RuntimeException e) {
        Instant now = clock.instant();
        synchronized (lock) {
            if (lastFailureLogAt != null && now.isBefore(lastFailureLogAt.plusSeconds(60))) return;
            lastFailureLogAt = now;
        }
        LOG.log(Level.WARNING, "report_settings_read_failed: {0}", e.getClass().getSimpleName());
    }
}
