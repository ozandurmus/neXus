package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;

/**
 * The DEGRADED lookback the status read uses now ({@code event_trigger_silence_setting.degraded_lookback_days}, V389): the number of
 * days the stored hourly receiver counters are read back, never more than the counters that are kept
 * ({@code event_intake_counter_setting}), and whether that is only the shipped 7 days because the stored setting could not be read.
 *
 * @param days              the days actually read: the stored lookback, or the effective counter retention when that is smaller
 * @param requestedDays     the stored lookback (the shipped 7 when the setting could not be read)
 * @param limitedByRetention {@code true} when the counter retention cut the lookback ({@code days < requestedDays}); the screen says
 *                           "lookback limited by counter retention"
 * @param settingUnreadable {@code true} when the store could not be read and the shipped default applies
 */
public record EffectiveDegradedLookback(int days, int requestedDays, boolean limitedByRetention, boolean settingUnreadable) {

    /** The note the screen shows when the retention cut the lookback. */
    public static final String LIMITED_BY_RETENTION_NOTE = "lookback limited by counter retention";

    /** The shipped 7 days with a readable (or never stored) setting. */
    public static final EffectiveDegradedLookback SHIPPED = new EffectiveDegradedLookback(
            EventLivenessWindows.SHIPPED_DEGRADED_LOOKBACK_DAYS, EventLivenessWindows.SHIPPED_DEGRADED_LOOKBACK_DAYS, false, false);

    public EffectiveDegradedLookback {
        if (days < 1 || requestedDays < days) {
            throw new IllegalArgumentException("days out of range");
        }
    }

    /**
     * The lookback of a stored (or shipped) number against the effective counter retention.
     *
     * @param requestedDays      the stored lookback
     * @param retentionDays      the effective counter retention in days; a number below 1 is not a retention and does not cut the lookback
     * @param settingUnreadable  whether {@code requestedDays} is the shipped default because the store could not be read
     */
    public static EffectiveDegradedLookback of(int requestedDays, int retentionDays, boolean settingUnreadable) {
        boolean limited = retentionDays >= 1 && retentionDays < requestedDays;
        return new EffectiveDegradedLookback(limited ? retentionDays : requestedDays, requestedDays, limited, settingUnreadable);
    }
}
