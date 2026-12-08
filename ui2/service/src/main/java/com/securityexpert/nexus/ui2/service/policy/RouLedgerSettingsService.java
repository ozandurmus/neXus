package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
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
 * (PO 2026-12-02 "configurable, not constant"; the default and the ceilings are {@link LedgerUploadLimits}).
 *
 * <p>{@link #limits()} is the supplier an upload and the summary read at their start. It is cached for {@value #CACHE_SECONDS}
 * seconds against the injected clock and falls back to the defaults on any read failure or a missing row, so a settings problem
 * never fails an upload or the summary. An upload keeps the {@link LedgerUploadLimits.Current} it read at its start; a change
 * made while it runs applies to the next upload. Lowering a limit never touches a day already stored.</p>
 */
@Service
public class RouLedgerSettingsService implements Supplier<LedgerUploadLimits.Current> {
    private static final Logger LOG = LoggerFactory.getLogger(RouLedgerSettingsService.class);

    static final long CACHE_SECONDS = 60;
    static final String ROWS = "max_rows";
    static final String BYTES = "max_bytes";

    /** The 400 words of a refused value; they name the bound. */
    public static final class Refused extends RuntimeException {
        private final String code;

        Refused(String code, String message) {
            super(message, null, false, false);
            this.code = code;
        }

        public String code() { return code; }
    }

    private record Cached(Instant at, LedgerUploadLimits.Current limits) {}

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
        Instant now = clock.instant();
        Cached last = cached;
        if (last != null && now.isBefore(last.at().plusSeconds(CACHE_SECONDS))) return last.limits();
        try {
            LedgerUploadLimits.Current fresh = limitsOf(repository.read());
            cached = new Cached(now, fresh);
            return fresh;
        } catch (RuntimeException e) {
            LOG.warn("rou_ledger_settings_read_failed error_class={}", e.getClass().getSimpleName());
            return LedgerUploadLimits.defaults();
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
     * Sets one or both limits; a key that is absent keeps its stored value. A value that equals the stored one writes nothing.
     * The write is audited by the table's trigger. Returns the stored settings, {@code changed} and, for a row limit above the
     * default, a plain {@code warning} sentence (a warning never refuses).
     */
    public Map<String, Object> set(String actorFingerprint, Map<String, Object> body) {
        if (body == null || body.isEmpty() || !(body.keySet().stream().allMatch(k -> k.equals(ROWS) || k.equals(BYTES)))) throw new Refused("INVALID_LIMITS", rangeWords());
        Optional<RouLedgerSettingsRepository.Settings> stored = repository.read();
        long rows = body.containsKey(ROWS) ? validate(ROWS, body.get(ROWS), LedgerUploadLimits.MIN_ROWS, LedgerUploadLimits.CEILING_ROWS)
            : stored.map(RouLedgerSettingsRepository.Settings::maxRows).orElse(LedgerUploadLimits.MAX_ROWS);
        long bytes = body.containsKey(BYTES) ? validate(BYTES, body.get(BYTES), LedgerUploadLimits.MIN_BYTES, LedgerUploadLimits.CEILING_BYTES)
            : stored.map(RouLedgerSettingsRepository.Settings::maxBytes).orElse(LedgerUploadLimits.MAX_BYTES);
        boolean changed = stored.isEmpty() || stored.get().maxRows() != rows || stored.get().maxBytes() != bytes;
        RouLedgerSettingsRepository.Settings after = changed ? repository.write(actorFingerprint, rows, bytes) : stored.get();
        cached = null;
        Map<String, Object> out = new LinkedHashMap<>(describe(Optional.of(after)));
        out.put("changed", changed);
        String warning = LedgerUploadLimits.rowsWarning(after.maxRows());
        if (warning != null) out.put("warning", warning);
        return out;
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
        return "send max_rows (" + LedgerUploadLimits.MIN_ROWS + " to " + LedgerUploadLimits.CEILING_ROWS + ") and/or max_bytes ("
            + LedgerUploadLimits.MIN_BYTES + " to " + LedgerUploadLimits.CEILING_BYTES + ") as whole numbers";
    }

    /** The JSON the settings route answers: the stored values, the defaults, the bounds and the source. */
    static Map<String, Object> describe(Optional<RouLedgerSettingsRepository.Settings> stored) {
        LedgerUploadLimits.Current current = limitsOf(stored);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(ROWS, current.maxRows());
        out.put(BYTES, current.maxBytes());
        out.put("max_compressed_bytes", current.maxCompressedBytes());
        out.put("source", current.source().name());
        out.put("defaults", Map.of(ROWS, LedgerUploadLimits.MAX_ROWS, BYTES, LedgerUploadLimits.MAX_BYTES,
            "max_compressed_bytes", LedgerUploadLimits.MAX_COMPRESSED_BYTES));
        out.put("bounds", Map.of("min_rows", LedgerUploadLimits.MIN_ROWS, "max_rows", LedgerUploadLimits.CEILING_ROWS,
            "min_bytes", LedgerUploadLimits.MIN_BYTES, "max_bytes", LedgerUploadLimits.CEILING_BYTES));
        out.put("updated_at", stored.map(RouLedgerSettingsRepository.Settings::updatedAt).map(Instant::toString).orElse(null));
        String warning = LedgerUploadLimits.rowsWarning(current.maxRows());
        if (warning != null) out.put("warning", warning);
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
}
