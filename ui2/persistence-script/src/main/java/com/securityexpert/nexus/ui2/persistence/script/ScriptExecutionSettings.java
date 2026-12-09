package com.securityexpert.nexus.ui2.persistence.script;

import java.time.Instant;

/**
 * The singleton Script Execution settings row (V338, {@code script_execution_settings}): how many days a run's captured
 * output is kept (SCRIPT_EXECUTION_CONTRACT.md section 4 item 3), the scheduler's catch-up window (section 3.4) and the
 * timeout a new script starts with (section 2). PO 2026-12-02 01:00 configurable-not-constant rule.
 * {@code updatedAt} and {@code updatedBy} are null for a value that was never written by an operator.
 */
public record ScriptExecutionSettings(int outputRetentionDays, int catchUpWindowSeconds, int defaultTimeoutSeconds,
                                      Instant updatedAt, String updatedBy) {

    /** The contract default (section 4 item 3) and the value the service falls back to when the row cannot be read. */
    public static final int DEFAULT_OUTPUT_RETENTION_DAYS = 30;
    public static final int MIN_OUTPUT_RETENTION_DAYS = 1;
    public static final int MAX_OUTPUT_RETENTION_DAYS = 365;

    /**
     * The scheduler catch-up window (contract section 3.4): a missed slot younger than this is still started, an older one
     * is dropped. The contract value (1 h) is the shipped default AND the ceiling: an operator may only tighten it. The
     * floor is the scheduler tick (60 s).
     */
    public static final int DEFAULT_CATCH_UP_WINDOW_SECONDS = 3600;
    public static final int MIN_CATCH_UP_WINDOW_SECONDS = 60;
    public static final int MAX_CATCH_UP_WINDOW_SECONDS = 3600;

    /** The timeout a new script starts with when its create does not name one (contract section 2): 300 s, 30 to 3600. */
    public static final int DEFAULT_DEFAULT_TIMEOUT_SECONDS = 300;
    public static final int MIN_DEFAULT_TIMEOUT_SECONDS = 30;
    public static final int MAX_DEFAULT_TIMEOUT_SECONDS = 3600;

    /** A row as it was before the run timing columns existed: they read as their shipped defaults. */
    public ScriptExecutionSettings(int outputRetentionDays, Instant updatedAt, String updatedBy) {
        this(outputRetentionDays, DEFAULT_CATCH_UP_WINDOW_SECONDS, DEFAULT_DEFAULT_TIMEOUT_SECONDS, updatedAt, updatedBy);
    }

    public static boolean isAllowedDays(int days) {
        return days >= MIN_OUTPUT_RETENTION_DAYS && days <= MAX_OUTPUT_RETENTION_DAYS;
    }

    public static boolean isAllowedCatchUpWindowSeconds(int seconds) {
        return seconds >= MIN_CATCH_UP_WINDOW_SECONDS && seconds <= MAX_CATCH_UP_WINDOW_SECONDS;
    }

    public static boolean isAllowedDefaultTimeoutSeconds(int seconds) {
        return seconds >= MIN_DEFAULT_TIMEOUT_SECONDS && seconds <= MAX_DEFAULT_TIMEOUT_SECONDS;
    }
}
