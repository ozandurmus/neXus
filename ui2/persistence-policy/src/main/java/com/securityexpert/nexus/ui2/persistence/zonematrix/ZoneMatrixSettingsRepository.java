package com.securityexpert.nexus.ui2.persistence.zonematrix;

import java.time.Instant;

/**
 * Storage of the zone matrix operator settings: the one {@code zone_matrix_settings} row
 * (docs/design/ZONE_MATRIX_CONTRACT.md section 5.9, Amendment 2026-11-23, and Amendment 2026-12-09). It holds the snapshot
 * staleness threshold and the days a finding resolved by a version change stays listed; {@code NULL} means "no value set",
 * which the service reads as the labelled interim 24 hours and the default 7 days.
 */
public interface ZoneMatrixSettingsRepository {
    /**
     * The stored settings. {@code stalenessHours} is {@code null} when none is set; {@code updatedAt} and
     * {@code updatedBy} are {@code null} only when the row is missing. {@code resolvedWindowDays} is {@code null} when none
     * is set (the default 7 days).
     */
    record Settings(Integer stalenessHours, Instant updatedAt, String updatedBy, Integer resolvedWindowDays) {
        /** A row from before the resolved-by-version window existed: no window value set. */
        public Settings(Integer stalenessHours, Instant updatedAt, String updatedBy) {
            this(stalenessHours, updatedAt, updatedBy, null);
        }
    }

    /** Reads the settings row; a missing row reads as "no value set". */
    Settings read();

    /**
     * Sets the staleness threshold in hours ({@code null} clears it back to the interim value) in one audited statement
     * (the {@code trg_audit_zone_matrix_settings} trigger writes the audit row) and returns what is stored.
     */
    Settings writeStalenessHours(String actorFingerprint, Integer hours);

    /**
     * Sets the resolved-by-version window in days ({@code null} clears it back to the default 7) in one audited statement
     * and returns what is stored; the staleness threshold is left as it is.
     */
    Settings writeResolvedWindowDays(String actorFingerprint, Integer days);

    /**
     * Sets both values in one audited statement (a body naming both keys is one write, one audit row). A {@code null}
     * clears its value back to the default.
     */
    Settings writeBoth(String actorFingerprint, Integer hours, Integer days);
}
