package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository;

/**
 * The rule object usage ledger's operator settings: the daily upload limits, rows and decompressed bytes per file
 * (PO 2026-12-02 "configurable, not constant"; the default and the ceilings are {@link LedgerUploadLimits}), and the two retention
 * windows of the hourly pass, observed value sets and removed rules and members ({@link LedgerRetentionWindows}), and the three evidence
 * thresholds, the unattributable-row tolerance (D9), the value-set cap and the minimum days of I14 (L9, {@link LedgerEvidenceThresholds}).
 *
 * <p>{@link #limits()} is the supplier an upload and the summary read at their start; {@link #retention()} is what the hourly
 * maintenance reads; {@link #evidence()} is what the coverage recompute, the day intake's value sets and Policy Insights I14 read. All share one cache of {@value #CACHE_SECONDS} seconds against the injected clock and fall back to the defaults
 * on any read failure or a missing row, so a settings problem never fails an upload, the summary or the maintenance pass. An upload keeps the {@link LedgerUploadLimits.Current} it read at its start; a change
 * made while it runs applies to the next upload. Lowering a limit never touches a day already stored. Lowering a retention window deletes older rows at the next hourly pass and cannot be undone:
 * the write answers with a plain warning sentence, which never refuses (PO 2026-11-18).</p>
 */
@Service
public class RouLedgerSettingsService implements Supplier<LedgerUploadLimits.Current> {
    private static final Logger LOG = LoggerFactory.getLogger(RouLedgerSettingsService.class);

    static final long CACHE_SECONDS = 60;
    static final String ROWS = "max_rows";
    static final String BYTES = "max_bytes";
    /** The two limits of one file that are constants, not settings (ROU-L14): shown by the read, never accepted by a write. */
    static final String AGGREGATES = "max_aggregates";
    static final String GATEWAY_VALUES = "max_gateway_values";
    static final String VALUE_SET_DAYS = "value_set_retention_days";
    static final String REMOVAL_DAYS = "removal_retention_days";
    static final String TOLERANCE_BP = "unattributable_tolerance_bp";
    static final String MAX_ENTRIES = "value_set_max_entries";
    static final String MIN_DAYS = "min_value_set_days";

    /** The 400 words of a refused value; they name the bound. */
    public static final class Refused extends RuntimeException {
        private final String code;

        Refused(String code, String message) {
            super(message, null, false, false);
            this.code = code;
        }

        public String code() { return code; }
    }

    private record Cached(Instant at, LedgerUploadLimits.Current limits, LedgerRetentionWindows.Current retention,
            LedgerEvidenceThresholds.Current evidence) {}

    private final RouLedgerSettingsRepository repository;
    private final Clock clock;
    private volatile Cached cached;

    @Autowired
    public RouLedgerSettingsService(TransactionBoundary transactions) {
        this(new JooqRouLedgerSettingsRepository(transactions), Clock.systemUTC());
    }

    public RouLedgerSettingsService(RouLedgerSettingsRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The limits in force now (cached, never throws): the stored values, else the defaults. */
    public LedgerUploadLimits.Current limits() {
        Cached current = current();
        return current == null ? LedgerUploadLimits.defaults() : current.limits();
    }

    /** The retention windows in force now (cached, never throws): the stored values, else 90 and 400 days. */
    public LedgerRetentionWindows.Current retention() {
        Cached current = current();
        return current == null ? LedgerRetentionWindows.defaults() : current.retention();
    }

    /** The evidence thresholds in force now (cached, never throws): the stored values, else the defaults (0, 200, 30). */
    public LedgerEvidenceThresholds.Current evidence() {
        Cached current = current();
        return current == null ? LedgerEvidenceThresholds.defaults() : current.evidence();
    }

    /** The cached read, or {@code null} when the settings could not be read (the caller then uses its defaults). */
    private Cached current() {
        Instant now = clock.instant();
        Cached last = cached;
        if (last != null && now.isBefore(last.at().plusSeconds(CACHE_SECONDS))) return last;
        try {
            Optional<RouLedgerSettingsRepository.Settings> stored = repository.read();
            Cached fresh = new Cached(now, limitsOf(stored), retentionOf(stored), evidenceOf(stored));
            cached = fresh;
            return fresh;
        } catch (RuntimeException e) {
            LOG.warn("rou_ledger_settings_read_failed error_class={}", e.getClass().getSimpleName());
            return null;
        }
    }

    @Override
    public LedgerUploadLimits.Current get() {
        return limits();
    }

    /** What the settings route answers, read without the cache; a read failure is reported by the caller, not hidden. */
    public Map<String, Object> read() {
        return describe(repository.read());
    }

    /**
     * Sets any subset of the two limits, the two retention windows and the three evidence thresholds; a key that is absent keeps its stored value, an unknown key is
     * refused. A value that equals the stored one writes nothing. The write is audited by the table's trigger. Returns the stored
     * settings, {@code changed} and a plain {@code warning} sentence for a row limit above the default and for a retention window
     * shorter than the stored one (also alone as {@code retention_warning}); a warning never refuses.
     */
    public Map<String, Object> set(String actorFingerprint, Map<String, Object> body) {
        if (body != null && body.containsKey(AGGREGATES)) throw fixed(AGGREGATES, RouLedgerDayIntake.MAX_AGGREGATES, "distinct rule/value combinations");
        if (body != null && body.containsKey(GATEWAY_VALUES)) throw fixed(GATEWAY_VALUES, RouLedgerDayIntake.MAX_GATEWAY_VALUES, "distinct gateway values");
        if (body == null || body.isEmpty() || !(body.keySet().stream().allMatch(RouLedgerSettingsService::knownKey))) throw new Refused("INVALID_LIMITS", rangeWords());
        Optional<RouLedgerSettingsRepository.Settings> stored = repository.read();
        long rows = body.containsKey(ROWS) ? validate(ROWS, body.get(ROWS), LedgerUploadLimits.MIN_ROWS, LedgerUploadLimits.CEILING_ROWS)
            : stored.map(RouLedgerSettingsRepository.Settings::maxRows).orElse(LedgerUploadLimits.MAX_ROWS);
        long bytes = body.containsKey(BYTES) ? validate(BYTES, body.get(BYTES), LedgerUploadLimits.MIN_BYTES, LedgerUploadLimits.CEILING_BYTES)
            : stored.map(RouLedgerSettingsRepository.Settings::maxBytes).orElse(LedgerUploadLimits.MAX_BYTES);
        int storedValueSetDays = stored.map(RouLedgerSettingsRepository.Settings::valueSetRetentionDays).orElse(LedgerRetentionWindows.VALUE_SET_DAYS);
        int storedRemovalDays = stored.map(RouLedgerSettingsRepository.Settings::removalRetentionDays).orElse(LedgerRetentionWindows.REMOVAL_DAYS);
        int valueSetDays = body.containsKey(VALUE_SET_DAYS)
            ? (int) validateDays(VALUE_SET_DAYS, body.get(VALUE_SET_DAYS), LedgerRetentionWindows.MIN_VALUE_SET_DAYS, LedgerRetentionWindows.VALUE_SET_DAYS,
                "observed value sets are tuple-derived traffic metadata and are kept at most " + LedgerRetentionWindows.VALUE_SET_DAYS
                + " days; a longer window is a Product Owner decision, not a setting")
            : storedValueSetDays;
        int removalDays = body.containsKey(REMOVAL_DAYS)
            ? (int) validateDays(REMOVAL_DAYS, body.get(REMOVAL_DAYS), LedgerRetentionWindows.MIN_REMOVAL_DAYS, LedgerRetentionWindows.MAX_REMOVAL_DAYS,
                "below " + LedgerRetentionWindows.MIN_REMOVAL_DAYS + " days the 90-day evidence of a removed rule would not survive, and above "
                + LedgerRetentionWindows.MAX_REMOVAL_DAYS + " days the one-year-end reasoning of the amendment no longer supports the window")
            : storedRemovalDays;
        int storedTolerance = stored.map(RouLedgerSettingsRepository.Settings::unattributableToleranceBp).orElse(LedgerEvidenceThresholds.DEFAULT_TOLERANCE_BP);
        int storedEntries = stored.map(RouLedgerSettingsRepository.Settings::valueSetMaxEntries).orElse(LedgerEvidenceThresholds.DEFAULT_VALUE_SET_MAX_ENTRIES);
        int storedMinDays = stored.map(RouLedgerSettingsRepository.Settings::minValueSetDays).orElse(LedgerEvidenceThresholds.DEFAULT_MIN_VALUE_SET_DAYS);
        int tolerance = body.containsKey(TOLERANCE_BP)
            ? (int) validateEvidence(TOLERANCE_BP, body.get(TOLERANCE_BP), LedgerEvidenceThresholds.MIN_TOLERANCE_BP, LedgerEvidenceThresholds.MAX_TOLERANCE_BP,
                "basis points, hundredths of a percent: 0 is any unattributable row, 250 is 2.5 %, 10000 is 100 %")
            : storedTolerance;
        int entries = body.containsKey(MAX_ENTRIES)
            ? (int) validateEvidence(MAX_ENTRIES, body.get(MAX_ENTRIES), LedgerEvidenceThresholds.MIN_VALUE_SET_MAX_ENTRIES, LedgerEvidenceThresholds.MAX_VALUE_SET_MAX_ENTRIES,
                "ranges kept per rule, cell and day; below " + LedgerEvidenceThresholds.MIN_VALUE_SET_MAX_ENTRIES + " almost every cell is too diverse and above "
                + LedgerEvidenceThresholds.MAX_VALUE_SET_MAX_ENTRIES + " a stored set is not measured")
            : storedEntries;
        int minDays = body.containsKey(MIN_DAYS)
            ? (int) validateEvidence(MIN_DAYS, body.get(MIN_DAYS), LedgerEvidenceThresholds.MIN_MIN_VALUE_SET_DAYS, LedgerEvidenceThresholds.MAX_MIN_VALUE_SET_DAYS,
                "covered days of observed values; the value-set window is at most " + LedgerEvidenceThresholds.MAX_MIN_VALUE_SET_DAYS + " days")
            : storedMinDays;
        // A minimum the value-set window cannot hold is a contradicting pair when the request names the minimum: refused. Shortening the
        // window below a stored minimum is accepted with a plain warning (the window write itself is valid).
        if (body.containsKey(MIN_DAYS) && minDays > valueSetDays) {
            throw new Refused("MIN_VALUE_SET_DAYS_ABOVE_RETENTION", MIN_DAYS + " " + minDays + " is above value_set_retention_days " + valueSetDays
                + ": observed value sets are kept only " + valueSetDays + " days, so Observed narrower could never find " + minDays + " days");
        }
        boolean changed = stored.isEmpty() || stored.get().maxRows() != rows || stored.get().maxBytes() != bytes
            || storedValueSetDays != valueSetDays || storedRemovalDays != removalDays
            || storedTolerance != tolerance || storedEntries != entries || storedMinDays != minDays;
        RouLedgerSettingsRepository.Settings after = changed
            ? repository.write(actorFingerprint, rows, bytes, valueSetDays, removalDays, tolerance, entries, minDays) : stored.get();
        cached = null;
        Map<String, Object> out = new LinkedHashMap<>(describe(Optional.of(after)));
        out.put("changed", changed);
        List<String> retentionWarnings = new ArrayList<>();
        if (valueSetDays < storedValueSetDays) retentionWarnings.add(LedgerRetentionWindows.valueSetWarning(valueSetDays, storedValueSetDays));
        if (removalDays < storedRemovalDays) retentionWarnings.add(LedgerRetentionWindows.removalWarning(removalDays, storedRemovalDays));
        List<String> warnings = new ArrayList<>();
        String rowsWarning = LedgerUploadLimits.rowsWarning(after.maxRows());
        if (rowsWarning != null) warnings.add(rowsWarning);
        warnings.addAll(retentionWarnings);
        List<String> evidenceWarnings = new ArrayList<>();
        if (tolerance > storedTolerance) evidenceWarnings.add(LedgerEvidenceThresholds.toleranceWarning(tolerance, storedTolerance));
        if (entries < storedEntries) evidenceWarnings.add(LedgerEvidenceThresholds.capWarning(entries, storedEntries));
        if (minDays > valueSetDays) evidenceWarnings.add(LedgerEvidenceThresholds.minDaysWarning(minDays, valueSetDays));
        warnings.addAll(evidenceWarnings);
        if (!evidenceWarnings.isEmpty()) out.put("evidence_warning", String.join(" ", evidenceWarnings));
        if (!warnings.isEmpty()) out.put("warning", String.join(" ", warnings));
        if (!retentionWarnings.isEmpty()) out.put("retention_warning", String.join(" ", retentionWarnings));
        return out;
    }

    /** A request that names a fixed limit: refused with the closed word of the neighbouring bounds errors (INVALID_ + the field), never stored. */
    private static Refused fixed(String field, long value, String what) {
        return new Refused("INVALID_" + field.toUpperCase(java.util.Locale.ROOT),
            field + " is fixed at " + value + " " + what + " per file and is not a setting: a larger day goes in as several files");
    }

    private static boolean knownKey(String key) {
        return key.equals(ROWS) || key.equals(BYTES) || key.equals(VALUE_SET_DAYS) || key.equals(REMOVAL_DAYS)
            || key.equals(TOLERANCE_BP) || key.equals(MAX_ENTRIES) || key.equals(MIN_DAYS);
    }

    /** A whole JSON number inside the bounds; everything else (a string, a decimal, a boolean, null) is refused with the bound and the unit. */
    static long validateEvidence(String field, Object raw, long min, long max, String reason) {
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            if (value >= min && value <= max) return value;
        }
        throw new Refused("INVALID_" + field.toUpperCase(java.util.Locale.ROOT), field + " must be a whole number from " + min + " to " + max + ": " + reason);
    }

    /** A whole JSON number of days inside the bounds; everything else (a string, a decimal, a boolean, null) is refused with the bound and the reason. */
    static long validateDays(String field, Object raw, long min, long max, String reason) {
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            if (value >= min && value <= max) return value;
        }
        throw new Refused("INVALID_" + field.toUpperCase(java.util.Locale.ROOT), field + " must be a whole number of days from " + min + " to " + max + ": " + reason);
    }

    /** An integer JSON number inside the bounds; everything else (a string, a decimal, a boolean, null) is refused with the bound. */
    static long validate(String field, Object raw, long min, long max) {
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            if (value >= min && value <= max) return value;
        }
        throw new Refused("INVALID_" + field.toUpperCase(java.util.Locale.ROOT),
            field + " must be a whole number from " + min + " to " + max + (field.equals(ROWS) ? " rows" : " bytes")
            + ": values above " + max + " are not measured");
    }

    static String rangeWords() {
        return "send max_rows (" + LedgerUploadLimits.MIN_ROWS + " to " + LedgerUploadLimits.CEILING_ROWS + "), max_bytes ("
            + LedgerUploadLimits.MIN_BYTES + " to " + LedgerUploadLimits.CEILING_BYTES + "), value_set_retention_days ("
            + LedgerRetentionWindows.MIN_VALUE_SET_DAYS + " to " + LedgerRetentionWindows.VALUE_SET_DAYS + ") and/or removal_retention_days ("
            + LedgerRetentionWindows.MIN_REMOVAL_DAYS + " to " + LedgerRetentionWindows.MAX_REMOVAL_DAYS + "), unattributable_tolerance_bp ("
            + LedgerEvidenceThresholds.MIN_TOLERANCE_BP + " to " + LedgerEvidenceThresholds.MAX_TOLERANCE_BP + " basis points), value_set_max_entries ("
            + LedgerEvidenceThresholds.MIN_VALUE_SET_MAX_ENTRIES + " to " + LedgerEvidenceThresholds.MAX_VALUE_SET_MAX_ENTRIES + ") and/or min_value_set_days ("
            + LedgerEvidenceThresholds.MIN_MIN_VALUE_SET_DAYS + " to " + LedgerEvidenceThresholds.MAX_MIN_VALUE_SET_DAYS + ") as whole numbers";
    }

    /** The JSON the settings route answers: the stored values, the defaults, the bounds and the source. */
    static Map<String, Object> describe(Optional<RouLedgerSettingsRepository.Settings> stored) {
        LedgerUploadLimits.Current current = limitsOf(stored);
        LedgerRetentionWindows.Current retention = retentionOf(stored);
        LedgerEvidenceThresholds.Current evidence = evidenceOf(stored);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(ROWS, current.maxRows());
        out.put(BYTES, current.maxBytes());
        out.put("max_compressed_bytes", current.maxCompressedBytes());
        // The two limits of one file that no setting changes (ROU-L14), read-only; "fixed" names them so a screen or the CLI never offers to set them.
        out.put(AGGREGATES, RouLedgerDayIntake.MAX_AGGREGATES);
        out.put(GATEWAY_VALUES, RouLedgerDayIntake.MAX_GATEWAY_VALUES);
        Map<String, Object> fixedLimits = new LinkedHashMap<>();
        fixedLimits.put(AGGREGATES, true); fixedLimits.put(GATEWAY_VALUES, true);
        out.put("fixed", fixedLimits);
        out.put("source", current.source().name());
        out.put(VALUE_SET_DAYS, retention.valueSetDays());
        out.put(REMOVAL_DAYS, retention.removalDays());
        out.put("retention_source", retention.source().name());
        out.put(TOLERANCE_BP, evidence.toleranceBp());
        out.put(MAX_ENTRIES, evidence.valueSetMaxEntries());
        out.put(MIN_DAYS, evidence.minValueSetDays());
        out.put("evidence_source", evidence.source().name());
        Map<String, Object> defaults = new LinkedHashMap<>();
        defaults.put(ROWS, LedgerUploadLimits.MAX_ROWS); defaults.put(BYTES, LedgerUploadLimits.MAX_BYTES);
        defaults.put("max_compressed_bytes", LedgerUploadLimits.MAX_COMPRESSED_BYTES);
        defaults.put(VALUE_SET_DAYS, LedgerRetentionWindows.VALUE_SET_DAYS); defaults.put(REMOVAL_DAYS, LedgerRetentionWindows.REMOVAL_DAYS);
        defaults.put(TOLERANCE_BP, LedgerEvidenceThresholds.DEFAULT_TOLERANCE_BP);
        defaults.put(MAX_ENTRIES, LedgerEvidenceThresholds.DEFAULT_VALUE_SET_MAX_ENTRIES);
        defaults.put(MIN_DAYS, LedgerEvidenceThresholds.DEFAULT_MIN_VALUE_SET_DAYS);
        out.put("defaults", defaults);
        Map<String, Object> bounds = new LinkedHashMap<>();
        bounds.put("min_rows", LedgerUploadLimits.MIN_ROWS); bounds.put("max_rows", LedgerUploadLimits.CEILING_ROWS);
        bounds.put("min_bytes", LedgerUploadLimits.MIN_BYTES); bounds.put("max_bytes", LedgerUploadLimits.CEILING_BYTES);
        bounds.put("min_value_set_retention_days", LedgerRetentionWindows.MIN_VALUE_SET_DAYS);
        bounds.put("max_value_set_retention_days", LedgerRetentionWindows.VALUE_SET_DAYS);
        bounds.put("min_removal_retention_days", LedgerRetentionWindows.MIN_REMOVAL_DAYS);
        bounds.put("max_removal_retention_days", LedgerRetentionWindows.MAX_REMOVAL_DAYS);
        bounds.put("min_unattributable_tolerance_bp", LedgerEvidenceThresholds.MIN_TOLERANCE_BP);
        bounds.put("max_unattributable_tolerance_bp", LedgerEvidenceThresholds.MAX_TOLERANCE_BP);
        bounds.put("min_value_set_max_entries", LedgerEvidenceThresholds.MIN_VALUE_SET_MAX_ENTRIES);
        bounds.put("max_value_set_max_entries", LedgerEvidenceThresholds.MAX_VALUE_SET_MAX_ENTRIES);
        bounds.put("min_min_value_set_days", LedgerEvidenceThresholds.MIN_MIN_VALUE_SET_DAYS);
        bounds.put("max_min_value_set_days", LedgerEvidenceThresholds.MAX_MIN_VALUE_SET_DAYS);
        out.put("bounds", bounds);
        out.put("updated_at", stored.map(RouLedgerSettingsRepository.Settings::updatedAt).map(Instant::toString).orElse(null));
        String warning = LedgerUploadLimits.rowsWarning(current.maxRows());
        if (warning != null) out.put("warning", warning);
        if (evidence.minValueSetDays() > retention.valueSetDays()) {
            out.put("evidence_warning", LedgerEvidenceThresholds.minDaysWarning(evidence.minValueSetDays(), retention.valueSetDays()));
        }
        return out;
    }

    private static LedgerUploadLimits.Current limitsOf(Optional<RouLedgerSettingsRepository.Settings> stored) {
        if (stored.isEmpty()) return LedgerUploadLimits.defaults();
        var s = stored.get();
        // A hand-edited row outside the bounds is not trusted: the table's CHECKs refuse it, and this guard keeps the defaults if one ever got in.
        if (s.maxRows() < LedgerUploadLimits.MIN_ROWS || s.maxRows() > LedgerUploadLimits.CEILING_ROWS
                || s.maxBytes() < LedgerUploadLimits.MIN_BYTES || s.maxBytes() > LedgerUploadLimits.CEILING_BYTES) {
            return LedgerUploadLimits.defaults();
        }
        return LedgerUploadLimits.of(s.maxRows(), s.maxBytes());
    }

    /** The windows of the stored row; a value outside its bounds is not trusted (the table's CHECKs refuse it) and the defaults apply. */
    private static LedgerRetentionWindows.Current retentionOf(Optional<RouLedgerSettingsRepository.Settings> stored) {
        if (stored.isEmpty()) return LedgerRetentionWindows.defaults();
        var s = stored.get();
        if (!LedgerRetentionWindows.inBounds(s.valueSetRetentionDays(), s.removalRetentionDays())) return LedgerRetentionWindows.defaults();
        return LedgerRetentionWindows.of(s.valueSetRetentionDays(), s.removalRetentionDays());
    }

    /** The thresholds of the stored row; a value outside its bounds is not trusted (the table's CHECKs refuse it) and the defaults apply. */
    private static LedgerEvidenceThresholds.Current evidenceOf(Optional<RouLedgerSettingsRepository.Settings> stored) {
        if (stored.isEmpty()) return LedgerEvidenceThresholds.defaults();
        var s = stored.get();
        if (!LedgerEvidenceThresholds.inBounds(s.unattributableToleranceBp(), s.valueSetMaxEntries(), s.minValueSetDays())) return LedgerEvidenceThresholds.defaults();
        return LedgerEvidenceThresholds.of(s.unattributableToleranceBp(), s.valueSetMaxEntries(), s.minValueSetDays());
    }
}
