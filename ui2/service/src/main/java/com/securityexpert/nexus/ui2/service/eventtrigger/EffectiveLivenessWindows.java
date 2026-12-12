package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.Objects;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;

/**
 * The liveness windows the status read uses now ({@code event_trigger_silence_setting}, V386) and whether they are the shipped
 * defaults only because the stored setting could not be read, so the screen says "default in use (setting unreadable)" instead
 * of presenting a guess as the operator's choice.
 *
 * @param windows           the 15 / 5 minute defaults, or the stored numbers
 * @param settingUnreadable {@code true} when the store could not be read and the shipped default applies
 */
public record EffectiveLivenessWindows(EventLivenessWindows windows, boolean settingUnreadable) {

    /** The shipped numbers with a readable (or never stored) setting. */
    public static final EffectiveLivenessWindows SHIPPED = new EffectiveLivenessWindows(EventLivenessWindows.SHIPPED, false);

    public EffectiveLivenessWindows {
        Objects.requireNonNull(windows, "windows");
    }
}
