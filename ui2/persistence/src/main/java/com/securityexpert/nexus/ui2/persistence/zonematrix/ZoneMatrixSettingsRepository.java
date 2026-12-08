package com.securityexpert.nexus.ui2.persistence.zonematrix;

import java.time.Instant;

/**
 * Storage of the zone matrix operator settings: the one {@code zone_matrix_settings} row
 * (docs/design/ZONE_MATRIX_CONTRACT.md section 5.9, Amendment 2026-11-23). Today it holds the snapshot staleness
 * threshold; {@code NULL} hours means "no value set", which the service reads as the labelled interim 24 hours.
 */
public interface ZoneMatrixSettingsRepository {
    /**
     * The stored settings. {@code stalenessHours} is {@code null} when none is set; {@code updatedAt} and
     * {@code updatedBy} are {@code null} only when the row is missing.
     */
    record Settings(Integer stalenessHours, Instant updatedAt, String updatedBy) {}

    /** Reads the settings row; a missing row reads as "no value set". */
    Settings read();

    /**
     * Sets the staleness threshold in hours ({@code null} clears it back to the interim value) in one audited statement
     * (the {@code trg_audit_zone_matrix_settings} trigger writes the audit row) and returns what is stored.
     */
    Settings writeStalenessHours(String actorFingerprint, Integer hours);
}
