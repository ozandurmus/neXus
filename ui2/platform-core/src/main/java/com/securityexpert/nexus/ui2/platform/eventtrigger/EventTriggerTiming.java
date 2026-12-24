package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Duration;
import java.time.LocalTime;

import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;

/**
 * The timing values of event-triggered policy collection (PO decision record 2026-11-26 Q6 safeguards 2 to 4; the PO rule of
 * 2026-12-02 01:00 "configurable, not constant"): the backup blackout, the pre-window guard, the debounce, the per-unit cooldown
 * and the hourly caps. {@link #DEFAULTS} are the shipped values and the loosest ones an operator may set; a setting can only make
 * the trigger quieter or more careful. Pure value: no clock, no store. Every number is a whole number; local times are minutes
 * after midnight in {@code Europe/Istanbul}.
 *
 * @param blackoutStartMinute first minute of the backup blackout (inclusive), 0 to 105; the shipped 105 is 01:45
 * @param blackoutEndMinute first minute after the blackout (exclusive), up to 360; the shipped value is the end of the
 *     scheduled backup window ({@link #SHIPPED_BLACKOUT_END_MINUTE}); a stored value below it (180 and up) is read up to it
 * @param guardStartMinute minute of the hour from which the pre-window guard holds before a scheduled hour, 30 to 45
 * @param quietDebounceSeconds quiet time after the last event before one collection, 90 to 600
 * @param maxDebounceWaitSeconds longest wait since the first event of a burst, 600 to 3600, never below the quiet time
 * @param unitCooldownSeconds minimum time between two triggers of one unit, 600 to 7200
 * @param unitHourlyCap most triggers of one unit per UTC hour, 1 to 6
 * @param fleetHourlyCap most triggers fleet-wide per UTC hour, 1 to 30, never below the unit cap
 */
public record EventTriggerTiming(
        int blackoutStartMinute,
        int blackoutEndMinute,
        int guardStartMinute,
        int quietDebounceSeconds,
        int maxDebounceWaitSeconds,
        int unitCooldownSeconds,
        int unitHourlyCap,
        int fleetHourlyCap) {

    /** The blackout never ends before the scheduled backup window does (PO 2026-12-24). */
    public static final int SHIPPED_BLACKOUT_END_MINUTE = ScheduledBackupWindowPolicy.END_TIME.toSecondOfDay() / 60;

    /** The lowest end a stored row may hold (the V367 CHECK): a row written while the window was shorter stays readable. */
    private static final int STORED_MIN_BLACKOUT_END_MINUTE = 180;

    /** The shipped values: today's constants, which are also the loosest allowed. */
    public static final EventTriggerTiming DEFAULTS =
            new EventTriggerTiming(105, SHIPPED_BLACKOUT_END_MINUTE, 45, 90, 600, 600, 6, 30);

    public EventTriggerTiming {
        require(blackoutStartMinute, 0, 105, "blackoutStartMinute");
        require(blackoutEndMinute, STORED_MIN_BLACKOUT_END_MINUTE, 360, "blackoutEndMinute");
        blackoutEndMinute = Math.max(blackoutEndMinute, SHIPPED_BLACKOUT_END_MINUTE);
        require(guardStartMinute, 30, 45, "guardStartMinute");
        require(quietDebounceSeconds, 90, 600, "quietDebounceSeconds");
        require(maxDebounceWaitSeconds, 600, 3600, "maxDebounceWaitSeconds");
        require(unitCooldownSeconds, 600, 7200, "unitCooldownSeconds");
        require(unitHourlyCap, 1, 6, "unitHourlyCap");
        require(fleetHourlyCap, 1, 30, "fleetHourlyCap");
        if (maxDebounceWaitSeconds < quietDebounceSeconds) {
            throw new IllegalArgumentException("maxDebounceWaitSeconds must not be below quietDebounceSeconds");
        }
        if (fleetHourlyCap < unitHourlyCap) {
            throw new IllegalArgumentException("fleetHourlyCap must not be below unitHourlyCap");
        }
    }

    public LocalTime blackoutStart() {
        return LocalTime.of(blackoutStartMinute / 60, blackoutStartMinute % 60);
    }

    /** The first local time after the blackout (exclusive end). */
    public LocalTime blackoutEnd() {
        return LocalTime.of(blackoutEndMinute / 60, blackoutEndMinute % 60);
    }

    public Duration quietDebounce() {
        return Duration.ofSeconds(quietDebounceSeconds);
    }

    public Duration maxDebounceWait() {
        return Duration.ofSeconds(maxDebounceWaitSeconds);
    }

    public Duration unitCooldown() {
        return Duration.ofSeconds(unitCooldownSeconds);
    }

    private static void require(int value, int min, int max, String name) {
        if (value < min || value > max) {
            throw new IllegalArgumentException(name + " must be " + min + " to " + max);
        }
    }
}
