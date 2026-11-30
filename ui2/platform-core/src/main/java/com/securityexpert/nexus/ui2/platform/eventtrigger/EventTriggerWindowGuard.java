package com.securityexpert.nexus.ui2.platform.eventtrigger;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZonedDateTime;
import java.util.Objects;

/**
 * Pure time-window guard for policy-change event triggers, evaluated in {@link JobWindowPolicy#ZONE_ID}
 * ({@code Europe/Istanbul}).
 *
 * <p>Enforces two mandatory guards from the frozen PO decision record (2026-11-26, Q3/Q6 safeguard 3):
 * <ol>
 *   <li>Hard backup blackout from {@code 01:45:00} through {@code 02:59:59.999999999 Europe/Istanbul}
 *       (inclusive of {@code 01:45:00}, open again at {@code 03:00:00}), or whenever an active
 *       backup / {@code cp_mds_export} job is non-terminal on the target -> {@link Outcome#DEFERRED_BACKUP_WINDOW}.</li>
 *   <li>Pre-window guard band {@code XX:45:00} through {@code XX:59:59.999999999} before each 6-hour
 *       scheduled slot ({@code 23:45-23:59}, {@code 05:45-05:59}, {@code 11:45-11:59},
 *       {@code 17:45-17:59 Europe/Istanbul}) -> {@link Outcome#DEFERRED_WINDOW_GUARD}, so pending event
 *       triggers coalesce cleanly into the upcoming {@code 00/06/12/18} scheduled window.</li>
 * </ol>
 */
public final class EventTriggerWindowGuard {

    public static final LocalTime BACKUP_BLACKOUT_START = LocalTime.of(1, 45);
    public static final LocalTime BACKUP_BLACKOUT_END_EXCLUSIVE = LocalTime.of(3, 0);
    public static final Duration PRE_WINDOW_GUARD_DURATION = Duration.ofMinutes(15);
    public static final int REQUIRED_JOB_WINDOW_MINUTES = 60;

    public enum Outcome {
        ELIGIBLE,
        DEFERRED_BACKUP_WINDOW,
        DEFERRED_WINDOW_GUARD
    }

    public record Decision(Outcome outcome, Instant nextEligibleAt) {
        public Decision {
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(nextEligibleAt, "nextEligibleAt");
        }

        public boolean isEligible() {
            return outcome == Outcome.ELIGIBLE;
        }
    }

    private EventTriggerWindowGuard() { }

    /**
     * Evaluates whether an event-triggered collection may dispatch at {@code now}.
     *
     * @param now current UTC instant
     * @param backupOrMdsExportActive true if any fleet backup or {@code cp_mds_export} job is non-terminal on this target
     * @return immutable guard decision with the earliest {@code nextEligibleAt} instant
     */
    public static Decision evaluate(Instant now, boolean backupOrMdsExportActive) {
        Objects.requireNonNull(now, "now");
        ZonedDateTime local = now.atZone(JobWindowPolicy.ZONE_ID);
        LocalTime localTime = local.toLocalTime();

        boolean inBackupBlackout = !localTime.isBefore(BACKUP_BLACKOUT_START)
                && localTime.isBefore(BACKUP_BLACKOUT_END_EXCLUSIVE);
        Instant blackoutEnd = local.toLocalDate()
                .atTime(BACKUP_BLACKOUT_END_EXCLUSIVE)
                .atZone(JobWindowPolicy.ZONE_ID)
                .toInstant();

        if (inBackupBlackout) {
            return new Decision(Outcome.DEFERRED_BACKUP_WINDOW, blackoutEnd);
        }

        if (backupOrMdsExportActive) {
            Instant nextEligible = now;
            ZonedDateTime nextSlotStart = nextScheduledSlotStart(local);
            if (isInPreWindowGuard(nextEligible.atZone(JobWindowPolicy.ZONE_ID))) {
                nextEligible = nextScheduledSlotStart(nextEligible.atZone(JobWindowPolicy.ZONE_ID)).toInstant();
            } else if (isInPreWindowGuard(local) && nextEligible.isBefore(nextSlotStart.toInstant())) {
                nextEligible = nextSlotStart.toInstant();
            }
            return new Decision(Outcome.DEFERRED_BACKUP_WINDOW, nextEligible);
        }

        if (isInPreWindowGuard(local)) {
            Instant nextSlot = nextScheduledSlotStart(local).toInstant();
            return new Decision(Outcome.DEFERRED_WINDOW_GUARD, nextSlot);
        }

        return new Decision(Outcome.ELIGIBLE, now);
    }

    /**
     * Verifies that a {@link JobWindowPolicy} is configured with the contract-mandated
     * {@code UI2_JOB_WINDOW_MINUTES=60} so scheduled windows ({@code 00/06/12/18} for 60 minutes)
     * remain strictly disjoint from the {@code 01:45-03:00} backup blackout and the four
     * {@code XX:45-XX:59} pre-window guard bands.
     */
    public static boolean isAlignedWithJobWindowPolicy(JobWindowPolicy policy) {
        Objects.requireNonNull(policy, "policy");
        return policy.windowMinutes() == REQUIRED_JOB_WINDOW_MINUTES;
    }

    private static boolean isInPreWindowGuard(ZonedDateTime local) {
        ZonedDateTime nextSlot = nextScheduledSlotStart(local);
        ZonedDateTime guardStart = nextSlot.minus(PRE_WINDOW_GUARD_DURATION);
        Instant instant = local.toInstant();
        return !instant.isBefore(guardStart.toInstant()) && instant.isBefore(nextSlot.toInstant());
    }

    private static ZonedDateTime nextScheduledSlotStart(ZonedDateTime local) {
        int currentSlotHour = (local.getHour() / 6) * 6;
        ZonedDateTime currentSlot = local.toLocalDate()
                .atTime(currentSlotHour, 0)
                .atZone(JobWindowPolicy.ZONE_ID);
        return currentSlot.toLocalDateTime().plusHours(6).atZone(JobWindowPolicy.ZONE_ID);
    }
}
