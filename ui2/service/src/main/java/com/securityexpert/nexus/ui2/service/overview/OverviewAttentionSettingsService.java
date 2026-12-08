package com.securityexpert.nexus.ui2.service.overview;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.changes.OverviewAttentionSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.changes.OverviewAttentionSettingsRepository.Settings;

/**
 * The Home attention thresholds (V362): backup too old (1 to 90 days, default 7), license ends soon (1 to 59, default 30)
 * and the change look-back (1 to 31, default 7). The read answers the stored values (the defaults when the row cannot be
 * read), their defaults and ranges, and the caller's own {@code can_write}. The write takes any non-empty subset of the
 * three keys, validates the whole body before anything is stored, and the same values are a no-op (no write, no audit row).
 * The browser decides which devices the Home list names from these numbers and prints the number it used.
 */
@Service
public class OverviewAttentionSettingsService {
    public static final String INVALID = "OVERVIEW_ATTENTION_SETTINGS_INVALID", NOT_PERMITTED = "OVERVIEW_ATTENTION_SETTINGS_NOT_PERMITTED",
            UNAVAILABLE = "OVERVIEW_ATTENTION_SETTINGS_UNAVAILABLE";
    public static final String KEY_BACKUP = "backup_stale_days", KEY_LICENSE = "license_soon_days", KEY_CHANGES = "change_window_days";
    static final List<String> KEYS = List.of(KEY_BACKUP, KEY_LICENSE, KEY_CHANGES);

    public record Refusal(int status, String code, String message, List<String> problems) {
        public Refusal { problems = List.copyOf(problems); }
    }

    public record Result(Map<String, Object> body, Refusal refusal) {
        public boolean isOk() { return refusal == null; }
    }

    /** The stored row as the service reads it; a test replaces the repository with these two operations. */
    interface Store {
        Settings read();
        Settings write(String actorFingerprint, int backupStaleDays, int licenseSoonDays, int changeWindowDays);
    }

    private final Store store;

    @Autowired
    public OverviewAttentionSettingsService(TransactionBoundary transactions) {
        this(new OverviewAttentionSettingsRepository(transactions));
    }

    public OverviewAttentionSettingsService(OverviewAttentionSettingsRepository repository) {
        this(new Store() {
            @Override public Settings read() { return repository.read(); }
            @Override public Settings write(String actor, int backup, int license, int changes) { return repository.write(actor, backup, license, changes); }
        });
    }

    OverviewAttentionSettingsService(Store store) {
        this.store = Objects.requireNonNull(store, "store");
    }

    /** The settings view for the caller; {@code canWrite} is decided by the caller's own permission, never by the browser. */
    public Map<String, Object> view(boolean canWrite) {
        Settings stored;
        try { stored = store.read(); }
        catch (RuntimeException unreadable) { stored = Settings.defaults(); }
        return view(stored, canWrite);
    }

    private static Map<String, Object> view(Settings stored, boolean canWrite) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(KEY_BACKUP, inRange(stored.backupStaleDays(), OverviewAttentionSettingsRepository.MIN_BACKUP_STALE_DAYS,
                OverviewAttentionSettingsRepository.MAX_BACKUP_STALE_DAYS) ? stored.backupStaleDays() : OverviewAttentionSettingsRepository.DEFAULT_BACKUP_STALE_DAYS);
        body.put(KEY_LICENSE, inRange(stored.licenseSoonDays(), OverviewAttentionSettingsRepository.MIN_LICENSE_SOON_DAYS,
                OverviewAttentionSettingsRepository.MAX_LICENSE_SOON_DAYS) ? stored.licenseSoonDays() : OverviewAttentionSettingsRepository.DEFAULT_LICENSE_SOON_DAYS);
        body.put(KEY_CHANGES, inRange(stored.changeWindowDays(), OverviewAttentionSettingsRepository.MIN_CHANGE_WINDOW_DAYS,
                OverviewAttentionSettingsRepository.MAX_CHANGE_WINDOW_DAYS) ? stored.changeWindowDays() : OverviewAttentionSettingsRepository.DEFAULT_CHANGE_WINDOW_DAYS);
        body.put("defaults", bounds(OverviewAttentionSettingsRepository.DEFAULT_BACKUP_STALE_DAYS,
                OverviewAttentionSettingsRepository.DEFAULT_LICENSE_SOON_DAYS, OverviewAttentionSettingsRepository.DEFAULT_CHANGE_WINDOW_DAYS));
        body.put("min", bounds(OverviewAttentionSettingsRepository.MIN_BACKUP_STALE_DAYS,
                OverviewAttentionSettingsRepository.MIN_LICENSE_SOON_DAYS, OverviewAttentionSettingsRepository.MIN_CHANGE_WINDOW_DAYS));
        body.put("max", bounds(OverviewAttentionSettingsRepository.MAX_BACKUP_STALE_DAYS,
                OverviewAttentionSettingsRepository.MAX_LICENSE_SOON_DAYS, OverviewAttentionSettingsRepository.MAX_CHANGE_WINDOW_DAYS));
        body.put("updated_at", stored.updatedAt() == null ? null : stored.updatedAt().toString());
        body.put("can_write", canWrite);
        return body;
    }

    private static Map<String, Object> bounds(int backup, int license, int changes) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(KEY_BACKUP, backup);
        m.put(KEY_LICENSE, license);
        m.put(KEY_CHANGES, changes);
        return m;
    }

    public Result update(String actorFingerprint, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) {
            return refused(403, NOT_PERMITTED, "No authenticated session.", List.of());
        }
        if (body == null || body.isEmpty()) {
            return refused(400, INVALID, "The body holds one or more of " + String.join(", ", KEYS) + ", each a whole number of days.",
                    List.of(String.join(", ", KEYS) + ": at least one required"));
        }
        List<String> problems = new java.util.ArrayList<>();
        for (String key : body.keySet()) {
            if (!KEYS.contains(key)) problems.add(key + ": not an overview attention setting");
        }
        Integer backup = check(body, KEY_BACKUP, OverviewAttentionSettingsRepository.MIN_BACKUP_STALE_DAYS,
                OverviewAttentionSettingsRepository.MAX_BACKUP_STALE_DAYS, problems);
        Integer license = check(body, KEY_LICENSE, OverviewAttentionSettingsRepository.MIN_LICENSE_SOON_DAYS,
                OverviewAttentionSettingsRepository.MAX_LICENSE_SOON_DAYS, problems);
        Integer changes = check(body, KEY_CHANGES, OverviewAttentionSettingsRepository.MIN_CHANGE_WINDOW_DAYS,
                OverviewAttentionSettingsRepository.MAX_CHANGE_WINDOW_DAYS, problems);
        if (!problems.isEmpty()) {
            return refused(400, INVALID, "Nothing was changed: " + String.join("; ", problems) + ".", problems);
        }
        Settings current;
        try { current = store.read(); }
        catch (RuntimeException unreadable) {
            return refused(503, UNAVAILABLE, "The settings could not be read, so nothing was changed.", List.of());
        }
        int nextBackup = backup != null ? backup : current.backupStaleDays();
        int nextLicense = license != null ? license : current.licenseSoonDays();
        int nextChanges = changes != null ? changes : current.changeWindowDays();
        if (current.updatedAt() != null && current.backupStaleDays() == nextBackup && current.licenseSoonDays() == nextLicense
                && current.changeWindowDays() == nextChanges) {
            return new Result(view(current, true), null);
        }
        Settings stored;
        try { stored = store.write(actorFingerprint, nextBackup, nextLicense, nextChanges); }
        catch (RuntimeException unavailable) {
            return refused(503, UNAVAILABLE, "The settings could not be stored; nothing was changed.", List.of());
        }
        return new Result(view(stored, true), null);
    }

    private static Integer check(Map<String, Object> body, String key, int min, int max, List<String> problems) {
        if (!body.containsKey(key)) return null;
        Integer days = whole(body.get(key));
        if (days == null || !inRange(days, min, max)) {
            problems.add(key + ": must be a whole number of days from " + min + " to " + max);
            return null;
        }
        return days;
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

    private static boolean inRange(int days, int min, int max) { return days >= min && days <= max; }

    private static Result refused(int status, String code, String message, List<String> problems) {
        return new Result(null, new Refusal(status, code, message, problems));
    }
}
