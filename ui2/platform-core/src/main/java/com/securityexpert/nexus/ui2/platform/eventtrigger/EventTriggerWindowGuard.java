package com.securityexpert.nexus.ui2.platform.eventtrigger;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Collection;
import java.util.Objects;
import java.util.Set;

/**
 * Pure time-window, backup blackout, source-contention, and scheduled-run non-starvation guard
 * for event-triggered policy collections (PO Decision Record 2026-11-26 §1.1 Q6 safeguard #3;
 * Design §6.4).
 *
 * <p>Uses {@link JobWindowPolicy#ZONE_ID} ({@code Europe/Istanbul}) without modifying
 * {@link JobWindowPolicy}.</p>
 */
public final class EventTriggerWindowGuard {

    public static final ZoneId ZONE_ID = JobWindowPolicy.ZONE_ID;

    /** Hard backup blackout start (inclusive): 01:45 Europe/Istanbul. */
    public static final LocalTime BACKUP_BLACKOUT_START = LocalTime.of(1, 45);

    /** Hard backup blackout end (exclusive): the end of the scheduled backup window, Europe/Istanbul. */
    public static final LocalTime BACKUP_BLACKOUT_END = ScheduledBackupWindowPolicy.END_TIME;

    /** Minute threshold for pre-window guard band (XX:45 through XX:59 before 00/06/12/18). */
    public static final int PRE_WINDOW_GUARD_START_MINUTE = 45;

    /** Hours immediately preceding the 00:00, 06:00, 12:00, 18:00 scheduled windows. */
    public static final Set<Integer> PRE_WINDOW_GUARD_HOURS = Set.of(23, 5, 11, 17);

    private final Clock clock;

    public EventTriggerWindowGuard(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Clock clock() {
        return clock;
    }

    /** Closed backup / {@code cp_mds_export} job lifecycle states. */
    public enum BackupJobState {
        REQUESTED,
        CLAIMED,
        EXECUTING,
        COMPLETED,
        FAILED,
        REJECTED,
        CANCELLED,
        OUTCOME_UNKNOWN,
        RECONCILED;

        public boolean isNonTerminal() {
            return this == REQUESTED || this == CLAIMED || this == EXECUTING;
        }
    }

    /** Closed decision returned by {@link EventTriggerWindowGuard}. */
    public enum GuardDecision {
        ALLOWED,
        DEFERRED_BACKUP_WINDOW,
        DEFERRED_WINDOW_GUARD,
        DEFERRED_SOURCE_BUSY,
        NOT_TRIGGERED_NO_BASELINE_SNAPSHOT
    }

    /**
     * Pure result of evaluating window, blackout, and contention guards.
     *
     * @param decision closed guard decision
     * @param keepDirty whether {@code event_trigger_scope.dirty} MUST remain {@code true}
     * @param earliestReleaseAt earliest known release instant (e.g. {@link #BACKUP_BLACKOUT_END} for fixed backup
     *     blackout or upcoming {@code 00/06/12/18} slot for pre-window guard; {@code null} when
     *     release depends on completion of an active job or when no baseline snapshot exists)
     */
    public record GuardResult(GuardDecision decision, boolean keepDirty, Instant earliestReleaseAt) {
        public GuardResult {
            Objects.requireNonNull(decision, "decision");
        }
    }

    /** Returns {@code true} if {@code instant} falls in {@code [01:45, 04:00) Europe/Istanbul}. */
    public static boolean isInBackupBlackout(Instant instant) {
        return isInBackupBlackout(instant, EventTriggerTiming.DEFAULTS);
    }

    /** Returns {@code true} if {@code instant} falls in the blackout of {@code timing} (start inclusive, end exclusive, Europe/Istanbul). */
    public static boolean isInBackupBlackout(Instant instant, EventTriggerTiming timing) {
        Objects.requireNonNull(instant, "instant");
        Objects.requireNonNull(timing, "timing");
        LocalTime localTime = instant.atZone(ZONE_ID).toLocalTime();
        return !localTime.isBefore(timing.blackoutStart()) && localTime.isBefore(timing.blackoutEnd());
    }

    /**
     * Returns {@code true} if {@code instant} falls in any pre-window guard band
     * ({@code 23:45–23:59}, {@code 05:45–05:59}, {@code 11:45–11:59}, {@code 17:45–17:59}
     * {@code Europe/Istanbul}).
     */
    public static boolean isInPreWindowGuard(Instant instant) {
        return isInPreWindowGuard(instant, EventTriggerTiming.DEFAULTS);
    }

    /** As {@link #isInPreWindowGuard(Instant)}, with the guard starting at the minute of {@code timing}. */
    public static boolean isInPreWindowGuard(Instant instant, EventTriggerTiming timing) {
        Objects.requireNonNull(instant, "instant");
        Objects.requireNonNull(timing, "timing");
        ZonedDateTime local = instant.atZone(ZONE_ID);
        return PRE_WINDOW_GUARD_HOURS.contains(local.getHour())
                && local.getMinute() >= timing.guardStartMinute();
    }

    /** Returns {@code true} if any supplied backup / {@code cp_mds_export} job state is non-terminal. */
    public static boolean hasNonTerminalBackupJob(Collection<BackupJobState> backupJobStates) {
        Objects.requireNonNull(backupJobStates, "backupJobStates");
        for (BackupJobState state : backupJobStates) {
            // A null (unknown) state fails closed as non-terminal.
            if (state == null || state.isNonTerminal()) {
                return true;
            }
        }
        return false;
    }

    /** Evaluates all guards at {@code clock.instant()}. */
    public GuardResult evaluate(
            Collection<BackupJobState> activeTargetBackupStates,
            boolean sourceBusy,
            boolean hasBaselineSnapshot) {
        return evaluate(clock.instant(), activeTargetBackupStates, sourceBusy, hasBaselineSnapshot);
    }

    /** Evaluates all guards at {@code now} using a collection of target backup job states. */
    public GuardResult evaluate(
            Instant now,
            Collection<BackupJobState> activeTargetBackupStates,
            boolean sourceBusy,
            boolean hasBaselineSnapshot) {
        return evaluate(
                now,
                hasNonTerminalBackupJob(activeTargetBackupStates),
                sourceBusy,
                hasBaselineSnapshot);
    }

    /**
     * Evaluates backup blackout, pre-window guard, source busy, and baseline snapshot rules at
     * {@code now}.
     */
    public GuardResult evaluate(
            Instant now,
            boolean hasNonTerminalBackupOrMdsExport,
            boolean sourceBusy,
            boolean hasBaselineSnapshot) {
        return evaluate(now, hasNonTerminalBackupOrMdsExport, sourceBusy, hasBaselineSnapshot, EventTriggerTiming.DEFAULTS);
    }

    /** As the four-argument form, with the blackout and the guard start of {@code timing}. */
    public GuardResult evaluate(
            Instant now,
            boolean hasNonTerminalBackupOrMdsExport,
            boolean sourceBusy,
            boolean hasBaselineSnapshot,
            EventTriggerTiming timing) {
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(timing, "timing");

        boolean fixedBlackout = isInBackupBlackout(now, timing);
        if (fixedBlackout || hasNonTerminalBackupOrMdsExport) {
            Instant earliestRelease = fixedBlackout ? backupBlackoutReleaseAt(now, timing) : null;
            return new GuardResult(GuardDecision.DEFERRED_BACKUP_WINDOW, true, earliestRelease);
        }

        if (isInPreWindowGuard(now, timing)) {
            return new GuardResult(
                    GuardDecision.DEFERRED_WINDOW_GUARD, true, nextScheduledSlotStart(now));
        }

        if (sourceBusy) {
            return new GuardResult(GuardDecision.DEFERRED_SOURCE_BUSY, true, null);
        }

        if (!hasBaselineSnapshot) {
            return new GuardResult(GuardDecision.NOT_TRIGGERED_NO_BASELINE_SNAPSHOT, false, null);
        }

        return new GuardResult(GuardDecision.ALLOWED, false, now);
    }

    private static Instant backupBlackoutReleaseAt(Instant instant, EventTriggerTiming timing) {
        ZonedDateTime local = instant.atZone(ZONE_ID);
        return local.toLocalDate().atTime(timing.blackoutEnd()).atZone(ZONE_ID).toInstant();
    }

    private static Instant nextScheduledSlotStart(Instant instant) {
        ZonedDateTime local = instant.atZone(ZONE_ID);
        int nextHour = (local.getHour() + 1) % 24;
        if (nextHour == 0) {
            return local.toLocalDate().plusDays(1).atTime(0, 0).atZone(ZONE_ID).toInstant();
        }
        return local.toLocalDate().atTime(nextHour, 0).atZone(ZONE_ID).toInstant();
    }

    /**
     * Pure merge and idle-dispatch priority helper for the durable {@code pending_scheduled_run}
     * non-starvation latch (PO Decision Record 2026-11-26 §1.1 Q6 safeguard #3; Design §6.4).
     */
    public static final class PendingScheduledRunLatch {

        private PendingScheduledRunLatch() { }

        /** Collection mode carried by a scheduled policy run. */
        public enum CollectionMode {
            CHANGED_ONLY,
            FULL
        }

        /** Immutable latched scheduled run record for one {@code source_id}. */
        public record PendingScheduledRun(
                String sourceId,
                String runId,
                CollectionMode mode,
                Instant latchedAt) {
            public PendingScheduledRun {
                if (sourceId == null || sourceId.isBlank()) {
                    throw new IllegalArgumentException("sourceId must not be null or blank");
                }
                if (runId == null || runId.isBlank()) {
                    throw new IllegalArgumentException("runId must not be null or blank");
                }
                Objects.requireNonNull(mode, "mode");
                Objects.requireNonNull(latchedAt, "latchedAt");
            }
        }

        /** Closed idle-dispatch priority choice when a source's active job completes. */
        public enum IdleDispatchChoice {
            DISPATCH_SCHEDULED_RUN,
            DISPATCH_DEFERRED_EVENT_SCOPE,
            IDLE
        }

        /**
         * Merges an incoming scheduled run onto an optional existing latch for the same
         * {@code sourceId}.
         *
         * <p>{@link CollectionMode#FULL} is strictly sticky over
         * {@link CollectionMode#CHANGED_ONLY}: merging {@code CHANGED_ONLY} onto an existing
         * {@code FULL} latch MUST keep {@code FULL}; merging {@code FULL} onto
         * {@code CHANGED_ONLY} upgrades to {@code FULL}.</p>
         */
        public static PendingScheduledRun merge(
                PendingScheduledRun existing, PendingScheduledRun incoming) {
            if (existing == null) {
                return Objects.requireNonNull(incoming, "incoming");
            }
            if (incoming == null) {
                return existing;
            }
            if (!existing.sourceId().equals(incoming.sourceId())) {
                throw new IllegalArgumentException(
                        "Cannot merge pending scheduled runs for different sourceIds");
            }
            CollectionMode effectiveMode =
                    (existing.mode() == CollectionMode.FULL || incoming.mode() == CollectionMode.FULL)
                            ? CollectionMode.FULL
                            : CollectionMode.CHANGED_ONLY;
            return new PendingScheduledRun(
                    existing.sourceId(),
                    incoming.runId(),
                    effectiveMode,
                    incoming.latchedAt());
        }

        /**
         * Determines what to dispatch when {@code source_id} becomes idle.
         *
         * <p>A latched {@code pending_scheduled_run} ALWAYS has strict priority over any
         * {@code DEFERRED_SOURCE_BUSY} event-triggered scope.</p>
         */
        public static IdleDispatchChoice nextDispatchWhenSourceIdle(
                PendingScheduledRun pendingScheduledRun,
                boolean hasDeferredSourceBusyEventScope) {
            if (pendingScheduledRun != null) {
                return IdleDispatchChoice.DISPATCH_SCHEDULED_RUN;
            }
            if (hasDeferredSourceBusyEventScope) {
                return IdleDispatchChoice.DISPATCH_DEFERRED_EVENT_SCOPE;
            }
            return IdleDispatchChoice.IDLE;
        }
    }
}
