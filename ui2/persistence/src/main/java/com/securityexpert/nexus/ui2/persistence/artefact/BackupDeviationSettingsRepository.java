package com.securityexpert.nexus.ui2.persistence.artefact;

import java.time.Instant;
import java.util.Optional;

/**
 * Storage of the Backups "major configuration changes" window: the one {@code backup_deviation_settings} row (PO rule
 * 2026-12-02 "configurable, not constant"). The row is seeded with the default of 7 days; a missing row reads as "no row".
 */
public interface BackupDeviationSettingsRepository {

    /** The stored window in days (1 to 30 by the table's CHECK), when it was last written and by whom. */
    record Settings(int windowDays, Instant updatedAt, String updatedBy) {}

    /** Reads the settings row; empty when the row is missing. */
    Optional<Settings> read();

    /**
     * Sets the window in days in one audited statement (the {@code trg_audit_backup_deviation_settings} trigger writes the
     * audit row, with this actor and action) and returns what is stored.
     */
    Settings writeWindowDays(String actorFingerprint, int windowDays);
}
