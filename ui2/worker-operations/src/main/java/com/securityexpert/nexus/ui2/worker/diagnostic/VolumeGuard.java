package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;

import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogCollectionRepository.Settings;

/**
 * The free-space guard of one collection run (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 5.1): no chunk is written
 * when less than {@link #percent()} of the artefact volume is free. The percent is the audited setting
 * {@code min_free_percent} (V392; PO rule 2026-12-02: an operational value an operator may change is a setting), taken
 * once per run from the settings the executor already read, so a change applies to later runs only. A missing or
 * nonsense value falls back to the shipped default of 15 %, never to "no guard" (fail closed).
 *
 * <p>A refusal is described by integer keys only, for the run's {@code detail}: {@code free_percent} (the measured free
 * fraction x 100, rounded down) and {@code guard_percent}; a volume that cannot be measured says
 * {@code volume_unreadable: true} and no {@code free_percent} instead of a made-up 0. No path and no name is recorded.
 */
final class VolumeGuard {
    static final int DEFAULT_PERCENT = Settings.DEFAULT_MIN_FREE_PERCENT;
    static final VolumeGuard DEFAULT = new VolumeGuard(DEFAULT_PERCENT);

    private final int percent;

    private VolumeGuard(int percent) {
        this.percent = percent;
    }

    /** The guard of these settings; {@code null} settings or a value outside 5..50 give the default of 15 %. */
    static VolumeGuard of(Settings settings) {
        if (settings == null) return DEFAULT;
        int p = settings.minFreePercent();
        return p >= Settings.MIN_FREE_PERCENT_LOWEST && p <= Settings.MIN_FREE_PERCENT_HIGHEST ? new VolumeGuard(p) : DEFAULT;
    }

    int percent() {
        return percent;
    }

    double fraction() {
        return percent / 100.0;
    }

    /**
     * Empty when the volume has room; otherwise the integer keys of the refusal for the run's detail. A volume that
     * cannot be measured is refused too.
     */
    Optional<Map<String, Object>> refusal(SystemLogArtefactVolume volume) {
        Objects.requireNonNull(volume, "volume");
        OptionalDouble measured;
        try {
            measured = volume.measuredFreeFraction();
        } catch (RuntimeException unreadable) {
            measured = OptionalDouble.empty();
        }
        Map<String, Object> keys = new LinkedHashMap<>();
        if (measured.isEmpty() || Double.isNaN(measured.getAsDouble())) {
            keys.put("volume_unreadable", true);
            keys.put("guard_percent", percent);
            return Optional.of(keys);
        }
        double free = measured.getAsDouble();
        if (free >= fraction()) return Optional.empty();
        keys.put("free_percent", (int) Math.max(0, Math.min(100, Math.floor(free * 100 + 1e-9))));
        keys.put("guard_percent", percent);
        return Optional.of(keys);
    }
}
