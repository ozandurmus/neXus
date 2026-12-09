package com.securityexpert.nexus.ui2.service.zonematrix;

import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixSettingsRepository;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.StalenessThreshold;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.IntSupplier;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The zone matrix operator settings: the snapshot staleness threshold (docs/design/ZONE_MATRIX_CONTRACT.md sections 5.9 and
 * 6.2 item 9, Amendment 2026-11-23; PO rule 2026-12-02 "configurable, not constant").
 *
 * <p>No stored value means the labelled interim 24 hours ({@link ZoneMatrixStaleness#INTERIM_PO_2026_11_23}), exactly as
 * before the setting existed. A stored value is an operator's, never the bank's: its source says so, and the screen, the
 * summary note and the evidence report print that source. {@link #threshold()} is the supplier the run service reads at the
 * time of each call; it is cached for {@value #CACHE_SECONDS} seconds against the injected clock and falls back to the
 * interim value on any read failure, so a settings problem never fails a summary or a run.</p>
 *
 * <p>The second setting (Amendment 2026-12-09) is the number of days a finding resolved by a version change stays on the
 * Violations and Versions tabs, in the stored summary and in the evidence report sentence: no stored value is the default
 * {@value #DEFAULT_RESOLVED_WINDOW_DAYS}; {@link #resolvedWindowDays()} is its supplier, cached and failing safe the same
 * way.</p>
 */
public final class ZoneMatrixSettingsService implements Supplier<StalenessThreshold>, IntSupplier {
    private static final Logger LOG = LoggerFactory.getLogger(ZoneMatrixSettingsService.class);

    public static final int MIN_HOURS = 1;
    public static final int MAX_HOURS = 720;
    public static final int INTERIM_HOURS = 24;
    public static final int MIN_RESOLVED_WINDOW_DAYS = 1;
    /** The longest the stored resolved findings stay meaningful for a quarter review (engineering range, not a bank value). */
    public static final int MAX_RESOLVED_WINDOW_DAYS = 90;
    public static final int DEFAULT_RESOLVED_WINDOW_DAYS = 7;
    static final long CACHE_SECONDS = 60;
    static final String FIELD = "staleness_hours";
    static final String WINDOW_FIELD = "resolved_window_days";
    static final String WINDOW_RANGE_WORDS = "resolved_window_days must be a whole number of days from "
            + MIN_RESOLVED_WINDOW_DAYS + " to " + MAX_RESOLVED_WINDOW_DAYS + ", or null to use the default "
            + DEFAULT_RESOLVED_WINDOW_DAYS + " days";
    static final String RANGE_WORDS = "staleness_hours must be a whole number of hours from " + MIN_HOURS + " to " + MAX_HOURS
            + ", or null to use the interim " + INTERIM_HOURS + " hours";

    /** What the settings read answers. */
    public record View(Integer stalenessHours, Instant updatedAt, StalenessThreshold threshold, Integer resolvedWindowDays) {
        public View(Integer stalenessHours, Instant updatedAt, StalenessThreshold threshold) {
            this(stalenessHours, updatedAt, threshold, null);
        }

        /** The window in force: the stored operator value, else the default 7. */
        public int resolvedWindowDaysInForce() {
            return resolvedWindowDays == null ? DEFAULT_RESOLVED_WINDOW_DAYS : resolvedWindowDays;
        }
    }

    private record Cached(Instant at, StalenessThreshold threshold, int resolvedWindowDays) {}

    private final ZoneMatrixSettingsRepository repository;
    private final Clock clock;
    private volatile Cached cached;

    public ZoneMatrixSettingsService(ZoneMatrixSettingsRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The threshold in force now (cached, never throws): the stored operator value, else the interim one. */
    public StalenessThreshold threshold() {
        Cached live = live();
        return live == null ? ZoneMatrixStaleness.INTERIM_PO_2026_11_23 : live.threshold();
    }

    /**
     * The days a finding resolved by a version change stays listed, in force now (cached with the threshold, never throws):
     * the stored operator value, else the default {@value #DEFAULT_RESOLVED_WINDOW_DAYS}; a failing read is the default.
     */
    public int resolvedWindowDays() {
        Cached live = live();
        return live == null ? DEFAULT_RESOLVED_WINDOW_DAYS : live.resolvedWindowDays();
    }

    @Override
    public int getAsInt() {
        return resolvedWindowDays();
    }

    /** The cached settings (60 s against the injected clock), or {@code null} when the read fails (logged by class only). */
    private Cached live() {
        Instant now = clock.instant();
        Cached last = cached;
        if (last != null && now.isBefore(last.at().plusSeconds(CACHE_SECONDS))) return last;
        try {
            ZoneMatrixSettingsRepository.Settings stored = repository.read();
            Cached fresh = new Cached(now, thresholdOf(stored), windowOf(stored));
            cached = fresh;
            return fresh;
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_settings_read_failed error_class={}", e.getClass().getSimpleName());
            return null;
        }
    }

    @Override
    public StalenessThreshold get() {
        return threshold();
    }

    /** Reads the stored settings without the cache (the settings route); a read failure is reported, not hidden. */
    public View read() {
        return view(repository.read());
    }

    /**
     * Sets the threshold ({@code raw} is the parsed JSON value: an integer number, or {@code null} to clear). A value
     * equal to the stored one writes nothing. The write is audited by the table's trigger.
     *
     * @return the stored settings and whether anything changed
     */
    public Map<String, Object> set(String actorFingerprint, Object raw) {
        return setValues(actorFingerprint, true, validate(raw), false, null);
    }

    /**
     * Sets either key or both ({@code body} holds at least one of {@code staleness_hours} and {@code resolved_window_days};
     * a {@code null} value clears it to its default). The whole body is validated before anything is stored; a body that
     * changes nothing writes nothing (no audit row); a body naming both keys is one write.
     */
    public Map<String, Object> setSettings(String actorFingerprint, Map<String, Object> body) {
        boolean hasHours = body != null && body.containsKey(FIELD);
        boolean hasDays = body != null && body.containsKey(WINDOW_FIELD);
        if (body == null || (!hasHours && !hasDays) || body.size() != (hasHours ? 1 : 0) + (hasDays ? 1 : 0)) {
            if (hasDays && !hasHours) {
                throw new Refused(400, "INVALID_RESOLVED_WINDOW_DAYS", WINDOW_RANGE_WORDS);
            }
            throw new Refused(400, "INVALID_STALENESS_HOURS", RANGE_WORDS);
        }
        Integer hours = hasHours ? validate(body.get(FIELD)) : null;
        Integer days = hasDays ? validateWindow(body.get(WINDOW_FIELD)) : null;
        return setValues(actorFingerprint, hasHours, hours, hasDays, days);
    }

    private Map<String, Object> setValues(String actorFingerprint, boolean setHours, Integer hours, boolean setDays, Integer days) {
        ZoneMatrixSettingsRepository.Settings stored = repository.read();
        boolean hoursChanged = setHours && !Objects.equals(stored.stalenessHours(), hours);
        boolean daysChanged = setDays && !Objects.equals(stored.resolvedWindowDays(), days);
        ZoneMatrixSettingsRepository.Settings after = stored;
        if (hoursChanged && daysChanged) {
            after = repository.writeBoth(actorFingerprint, hours, days);
        } else if (hoursChanged) {
            after = repository.writeStalenessHours(actorFingerprint, hours);
        } else if (daysChanged) {
            after = repository.writeResolvedWindowDays(actorFingerprint, days);
        }
        cached = null;
        Map<String, Object> out = new LinkedHashMap<>(describe(view(after)));
        out.put("changed", hoursChanged || daysChanged);
        return out;
    }

    /** {@code null} stays {@code null}; an integer number from 1 to 720 is returned; everything else is refused with the range. */
    static Integer validate(Object raw) {
        if (raw == null) return null;
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            if (value >= MIN_HOURS && value <= MAX_HOURS) return (int) value;
        }
        throw new Refused(400, "INVALID_STALENESS_HOURS", RANGE_WORDS);
    }

    /** {@code null} stays {@code null}; an integer number from 1 to 90 is returned; everything else is refused with the range. */
    static Integer validateWindow(Object raw) {
        if (raw == null) return null;
        if (raw instanceof Integer || raw instanceof Long || raw instanceof Short || raw instanceof Byte) {
            long value = ((Number) raw).longValue();
            if (value >= MIN_RESOLVED_WINDOW_DAYS && value <= MAX_RESOLVED_WINDOW_DAYS) return (int) value;
        }
        throw new Refused(400, "INVALID_RESOLVED_WINDOW_DAYS", WINDOW_RANGE_WORDS);
    }

    /** The JSON the settings route answers: the stored value, the interim default, the range and the label the summary prints. */
    public static Map<String, Object> describe(View view) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(FIELD, view.stalenessHours());
        out.put("interim_hours", INTERIM_HOURS);
        out.put("min_hours", MIN_HOURS);
        out.put("max_hours", MAX_HOURS);
        out.put("interim", view.stalenessHours() == null);
        out.put("label", ZoneMatrixSummaryView.thresholdLabel(view.threshold()));
        out.put(WINDOW_FIELD, view.resolvedWindowDays());
        out.put("resolved_window_days_in_force", view.resolvedWindowDaysInForce());
        out.put("resolved_window_days_default", DEFAULT_RESOLVED_WINDOW_DAYS);
        out.put("resolved_window_days_min", MIN_RESOLVED_WINDOW_DAYS);
        out.put("resolved_window_days_max", MAX_RESOLVED_WINDOW_DAYS);
        out.put("resolved_window_days_source", windowLabel(view.resolvedWindowDays()));
        out.put("updated_at", view.updatedAt() == null ? null : view.updatedAt().toString());
        return out;
    }

    /** What the screen prints beside the window: the default, or that an operator set it. */
    public static String windowLabel(Integer stored) {
        return stored == null ? "default" : "set by an operator";
    }

    private static View view(ZoneMatrixSettingsRepository.Settings stored) {
        return new View(stored.stalenessHours(), stored.updatedAt(), thresholdOf(stored), stored.resolvedWindowDays());
    }

    private static int windowOf(ZoneMatrixSettingsRepository.Settings stored) {
        Integer days = stored.resolvedWindowDays();
        return days == null ? DEFAULT_RESOLVED_WINDOW_DAYS : days;
    }

    /** No value is the interim constant itself (the summary labels it interim); a value carries its honest source. */
    static StalenessThreshold thresholdOf(ZoneMatrixSettingsRepository.Settings stored) {
        Integer hours = stored.stalenessHours();
        if (hours == null) return ZoneMatrixStaleness.INTERIM_PO_2026_11_23;
        String on = stored.updatedAt() == null ? "" : " on " + stored.updatedAt().atOffset(ZoneOffset.UTC).toLocalDate();
        return new StalenessThreshold(Duration.ofHours(hours), "set by an operator (security_admin)" + on
                + "; not stated by the bank");
    }
}
