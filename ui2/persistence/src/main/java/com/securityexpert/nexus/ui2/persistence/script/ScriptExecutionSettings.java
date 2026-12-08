package com.securityexpert.nexus.ui2.persistence.script;

import java.time.Instant;

/**
 * The singleton Script Execution settings row (V338, {@code script_execution_settings}): how many days a run's captured
 * output is kept (SCRIPT_EXECUTION_CONTRACT.md section 4 item 3; PO 2026-12-02 01:00 configurable-not-constant rule).
 * {@code updatedAt} and {@code updatedBy} are null for a value that was never written by an operator.
 */
public record ScriptExecutionSettings(int outputRetentionDays, Instant updatedAt, String updatedBy) {

    /** The contract default (section 4 item 3) and the value the service falls back to when the row cannot be read. */
    public static final int DEFAULT_OUTPUT_RETENTION_DAYS = 30;
    public static final int MIN_OUTPUT_RETENTION_DAYS = 1;
    public static final int MAX_OUTPUT_RETENTION_DAYS = 365;

    public static boolean isAllowedDays(int days) {
        return days >= MIN_OUTPUT_RETENTION_DAYS && days <= MAX_OUTPUT_RETENTION_DAYS;
    }
}
