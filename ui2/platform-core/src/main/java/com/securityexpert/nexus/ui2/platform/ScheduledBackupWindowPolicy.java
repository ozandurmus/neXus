package com.securityexpert.nexus.ui2.platform;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZonedDateTime;
import java.util.Set;

/**
 * PO 2026-10-10: scheduled full backups have a daily window, separate from polling and manual jobs. PO 2026-12-24: a
 * scheduled backup or MDS export may START (be claimed) until 04:00. Submission stays in the 02 hour ({@link #CRON}).
 */
public final class ScheduledBackupWindowPolicy {
    /** The window opens at this hour, Europe/Istanbul. */
    public static final int START_HOUR = 2;
    /** How long the window lasts. The only owner of the length: every end of the window is derived from it. */
    public static final Duration LENGTH = Duration.ofHours(2);
    /** The local clock time at which the window ends (exclusive). */
    public static final LocalTime END_TIME = LocalTime.of(START_HOUR, 0).plus(LENGTH);
    public static final String CRON = "0 * 2 * * *";
    public static final String ACTOR = "system:backup-scheduler";
    public static final String MDS_ACTOR = "system:mds-export-scheduler";
    public static final String MDS_EXPORT = "cp_mds_export";
    /**
     * The nightly credential canary (V207) is submitted as this actor, as an ordinary class 0 device job of the regular
     * 00:00 job window: 01:45 (15 minutes before the 02:00 slot) lies in neither the 00:00 window (00:00-00:59) nor the
     * backup window, so the canary runs at 00:45, the nearest minutes before the slot that admission and claim both allow
     * (a claim is refused after 00:59, so the last minute itself would leave no time to start).
     */
    public static final String CANARY_ACTOR = "system:credential-canary";
    public static final String CANARY_CRON = "0 45-59 0 * * *";
    public static final int CANARY_START_MINUTE = 45;
    public static final Set<String> FLEET_JOB_TYPES = Set.of(
            "cp_gateway_backup", "cp_spark_sftp_backup", "pan_device_state_backup",
            "fgt_config_backup", "asa_config_backup", "https_vendor_backup", "rdw_cc_config_backup");

    /** {@code terminal_reason} of a scheduled job that was never claimed before its window closed: a missed backup. */
    public static final String WINDOW_MISSED_REASON = "BACKUP_WINDOW_MISSED";

    private ScheduledBackupWindowPolicy() { }

    public static boolean isScheduledBackup(String jobType, String actor) {
        return ACTOR.equals(actor) && FLEET_JOB_TYPES.contains(jobType)
                || MDS_ACTOR.equals(actor) && MDS_EXPORT.equals(jobType);
    }

    public static ZonedDateTime start(Instant instant) {
        return instant.atZone(JobWindowPolicy.ZONE_ID).toLocalDate().atTime(START_HOUR, 0).atZone(JobWindowPolicy.ZONE_ID);
    }

    /** 00:45 local on the day of {@code instant}. */
    public static ZonedDateTime canaryStart(Instant instant) {
        return instant.atZone(JobWindowPolicy.ZONE_ID).toLocalDate().atTime(0, CANARY_START_MINUTE).atZone(JobWindowPolicy.ZONE_ID);
    }

    /** 00:45-00:59 local: inside the 00:00 job window (default 60 minutes), after the canary start. */
    public static boolean isCanaryTime(Instant instant) {
        return !instant.isBefore(canaryStart(instant).toInstant())
                && instant.isBefore(canaryStart(instant).plusMinutes(60 - CANARY_START_MINUTE).toInstant());
    }

    /** The end (exclusive) of the window that opens on the local day of {@code instant}. */
    public static ZonedDateTime end(Instant instant) {
        return start(instant).plus(LENGTH);
    }

    public static boolean isOpen(Instant instant) {
        return !instant.isBefore(start(instant).toInstant()) && instant.isBefore(end(instant).toInstant());
    }

    /** The end of the newest backup window that has closed at {@code instant}: a job submitted before it cannot open. */
    public static Instant lastClosedWindowEnd(Instant instant) {
        var end = end(instant);
        return instant.isBefore(end.toInstant()) ? end.minusDays(1).toInstant() : end.toInstant();
    }

    public static ZonedDateTime nextStart(Instant instant) {
        var start = start(instant);
        return instant.isBefore(start.toInstant()) ? start : start.plusDays(1);
    }
}
