package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.OptionalDouble;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogCollectionRepository.Settings;

/** The per-run free-space guard (contract section 5.1, V392): the setting, the fail-closed fallback and the recorded integers. */
class VolumeGuardTest {
    private static SystemLogArtefactVolume volume(OptionalDouble free) {
        return new SystemLogArtefactVolume() {
            @Override public double freeFraction() { return free.orElse(0.0); }
            @Override public OptionalDouble measuredFreeFraction() { return free; }
            @Override public void discard(ArtefactRef ref) { }
        };
    }

    private static Settings guard(int percent) {
        Settings d = Settings.DEFAULTS;
        return new Settings(d.rawRetentionDays(), d.includeManagementServers(), d.deviceCapBytes(), d.hcpRetentionDays(),
                d.spikeDataRetentionDays(), d.spikeDataCapBytes(), d.ledgerRetentionDays(), d.spikeDataEnabled(),
                d.healthCpuP95ThresholdPercent(), d.healthCpuDaysCritical(), d.healthRestartsPerHourAttention(), percent);
    }

    @Test
    void theShippedDefaultIsFifteenPercentAndEqualsTheConstantItReplaced() {
        assertEquals(15, Settings.DEFAULTS.minFreePercent());
        assertEquals(15, VolumeGuard.of(Settings.DEFAULTS).percent());
        assertEquals(SystemLogArtefactVolume.DEFAULT_MIN_FREE_FRACTION, VolumeGuard.of(Settings.DEFAULTS).fraction());
        assertEquals(15, VolumeGuard.of(null).percent(), "no settings: the default, never no guard");
    }

    @Test
    void aValueInsideTheRangeIsUsedAndAnythingOutsideFallsBackToTheDefault() {
        for (int ok : new int[] {5, 15, 30, 50}) assertEquals(ok, VolumeGuard.of(guard(ok)).percent());
        for (int nonsense : new int[] {Integer.MIN_VALUE, -1, 0, 4, 51, 100, Integer.MAX_VALUE})
            assertEquals(15, VolumeGuard.of(guard(nonsense)).percent(), "value " + nonsense);
    }

    @Test
    void aVolumeAtOrAboveTheGuardPassesAndBelowItIsRefusedWithIntegersOnly() {
        var g = VolumeGuard.of(guard(30));
        assertTrue(g.refusal(volume(OptionalDouble.of(0.30))).isEmpty(), "exactly at the guard has room");
        assertTrue(g.refusal(volume(OptionalDouble.of(0.9))).isEmpty());
        assertEquals(Map.of("free_percent", 25, "guard_percent", 30), g.refusal(volume(OptionalDouble.of(0.25))).orElseThrow());
        assertEquals(Map.of("free_percent", 29, "guard_percent", 30), g.refusal(volume(OptionalDouble.of(0.2999))).orElseThrow(),
                "rounded down, never up");
        assertEquals(Map.of("free_percent", 0, "guard_percent", 30), g.refusal(volume(OptionalDouble.of(0.0))).orElseThrow(),
                "a measured empty volume is a real 0");
    }

    @Test
    void anUnmeasurableVolumeIsRefusedAndNeverReportedAsAZero() {
        var g = VolumeGuard.of(guard(20));
        var refused = g.refusal(volume(OptionalDouble.empty())).orElseThrow();
        assertEquals(Map.of("volume_unreadable", true, "guard_percent", 20), refused);
        assertFalse(refused.containsKey("free_percent"));
        assertEquals(refused, g.refusal(volume(OptionalDouble.of(Double.NaN))).orElseThrow());
        var throwing = new SystemLogArtefactVolume() {
            @Override public double freeFraction() { throw new IllegalStateException("synthetic"); }
            @Override public void discard(ArtefactRef ref) { }
        };
        assertEquals(refused, g.refusal(throwing).orElseThrow(), "a failing measurement keeps the refusal");
    }

    @Test
    void aVolumeWithOnlyTheLegacyMeasurementKeepsWorking() {
        var legacy = new SystemLogArtefactVolume() {
            @Override public double freeFraction() { return 0.10; }
            @Override public void discard(ArtefactRef ref) { }
        };
        assertEquals(Map.of("free_percent", 10, "guard_percent", 15), VolumeGuard.of(Settings.DEFAULTS).refusal(legacy).orElseThrow());
    }
}
