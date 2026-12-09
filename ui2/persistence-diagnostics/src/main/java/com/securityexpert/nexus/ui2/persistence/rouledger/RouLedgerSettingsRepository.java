package com.securityexpert.nexus.ui2.persistence.rouledger;

import java.time.Instant;
import java.util.Optional;

/**
 * Storage of the rule object usage ledger's operator settings: the one {@code rou_ledger_settings} row holding the daily
 * upload limits (rows and decompressed bytes per file) and the two retention windows (observed value sets, removed rules and
 * members); PO 2026-12-02 "configurable, not constant". The bounds that
 * make a value acceptable live in the service ({@code LedgerUploadLimits}); the table's CHECK constraints repeat them as
 * the last line of defence.
 */
public interface RouLedgerSettingsRepository {
    /** The stored limits; {@code updatedAt} and {@code updatedBy} may be {@code null} on a hand-made row. */
    record Settings(long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays, int unattributableToleranceBp,
            int valueSetMaxEntries, int minValueSetDays, Instant updatedAt, String updatedBy) {
        /** The tolerance in basis points (hundredths of a percent), the cap and the minimum days of today's behaviour. */
        public static final int DEFAULT_TOLERANCE_BP = 0, DEFAULT_VALUE_SET_MAX_ENTRIES = 200, DEFAULT_MIN_VALUE_SET_DAYS = 30;

        /** A row of the limits and the retention windows with the evidence thresholds at their defaults. */
        public Settings(long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays, Instant updatedAt, String updatedBy) {
            this(maxRows, maxBytes, valueSetRetentionDays, removalRetentionDays, DEFAULT_TOLERANCE_BP, DEFAULT_VALUE_SET_MAX_ENTRIES,
                DEFAULT_MIN_VALUE_SET_DAYS, updatedAt, updatedBy);
        }
    }

    /** The settings row, or empty when it is missing (the service then uses the defaults). */
    Optional<Settings> read();

    /**
     * Stores the limits, both retention windows and the three evidence thresholds in one audited statement
     * ({@code trg_audit_rou_ledger_settings} writes the audit row) and returns what is stored.
     */
    Settings write(String actorFingerprint, long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays,
            int unattributableToleranceBp, int valueSetMaxEntries, int minValueSetDays);

    /** The same write with the evidence thresholds at their defaults (a caller that does not know them). */
    default Settings write(String actorFingerprint, long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays) {
        return write(actorFingerprint, maxRows, maxBytes, valueSetRetentionDays, removalRetentionDays, Settings.DEFAULT_TOLERANCE_BP,
            Settings.DEFAULT_VALUE_SET_MAX_ENTRIES, Settings.DEFAULT_MIN_VALUE_SET_DAYS);
    }
}
