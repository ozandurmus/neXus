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
 */
public final class ZoneMatrixSettingsService implements Supplier<StalenessThreshold> {
    private static final Logger LOG = LoggerFactory.getLogger(ZoneMatrixSettingsService.class);

    public static final int MIN_HOURS = 1;
    public static final int MAX_HOURS = 720;
    public static final int INTERIM_HOURS = 24;
    static final long CACHE_SECONDS = 60;
    static final String FIELD = "staleness_hours";
    static final String RANGE_WORDS = "staleness_hours must be a whole number of hours from " + MIN_HOURS + " to " + MAX_HOURS
            + ", or null to use the interim " + INTERIM_HOURS + " hours";

    /** What the settings read answers. */
    public record View(Integer stalenessHours, Instant updatedAt, StalenessThreshold threshold) {}

    private record Cached(Instant at, StalenessThreshold threshold) {}

    private final ZoneMatrixSettingsRepository repository;
    private final Clock clock;
    private volatile Cached cached;

    public ZoneMatrixSettingsService(ZoneMatrixSettingsRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The threshold in force now (cached, never throws): the stored operator value, else the interim one. */
    public StalenessThreshold threshold() {
        Instant now = clock.instant();
        Cached last = cached;
        if (last != null && now.isBefore(last.at().plusSeconds(CACHE_SECONDS))) return last.threshold();
        try {
            StalenessThreshold fresh = thresholdOf(repository.read());
            cached = new Cached(now, fresh);
            return fresh;
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_settings_read_failed error_class={}", e.getClass().getSimpleName());
            return ZoneMatrixStaleness.INTERIM_PO_2026_11_23;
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
        Integer hours = validate(raw);
        ZoneMatrixSettingsRepository.Settings stored = repository.read();
        boolean changed = !Objects.equals(stored.stalenessHours(), hours);
        ZoneMatrixSettingsRepository.Settings after = changed ? repository.writeStalenessHours(actorFingerprint, hours) : stored;
        cached = null;
        Map<String, Object> out = new LinkedHashMap<>(describe(view(after)));
        out.put("changed", changed);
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

    /** The JSON the settings route answers: the stored value, the interim default, the range and the label the summary prints. */
    public static Map<String, Object> describe(View view) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(FIELD, view.stalenessHours());
        out.put("interim_hours", INTERIM_HOURS);
        out.put("min_hours", MIN_HOURS);
        out.put("max_hours", MAX_HOURS);
        out.put("interim", view.stalenessHours() == null);
        out.put("label", ZoneMatrixSummaryView.thresholdLabel(view.threshold()));
        out.put("updated_at", view.updatedAt() == null ? null : view.updatedAt().toString());
        return out;
    }

    private static View view(ZoneMatrixSettingsRepository.Settings stored) {
        return new View(stored.stalenessHours(), stored.updatedAt(), thresholdOf(stored));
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
