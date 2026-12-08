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
    record Settings(long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays, Instant updatedAt, String updatedBy) {}

    /** The settings row, or empty when it is missing (the service then uses the defaults). */
    Optional<Settings> read();

    /**
     * Stores the limits and both retention windows in one audited statement ({@code trg_audit_rou_ledger_settings} writes the
     * audit row) and returns what is stored.
     */
    Settings write(String actorFingerprint, long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays);
}
