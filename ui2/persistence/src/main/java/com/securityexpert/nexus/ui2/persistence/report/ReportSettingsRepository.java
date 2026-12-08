package com.securityexpert.nexus.ui2.persistence.report;

import java.time.Instant;
import java.util.Optional;

/**
 * The one {@code report_settings} row: how many days a newly generated report file stays available (REPORTS_R1_CONTRACT.md
 * A3, amendment 2026-12-05). A change never reaches a stored run: each run and its artefact keep the expiry they were
 * created with.
 */
public interface ReportSettingsRepository {

    /** The audit action id of a write; it is also the {@code ActionRegistry} id of the route. */
    String WRITE_ACTION = "report_settings_write";

    /** The stored values; {@code updatedAt} and {@code updatedBy} are what the row says (the seed row names the migration). */
    record Settings(int retentionDays, Instant updatedAt, String updatedBy) {
    }

    /** The row, or empty when it is missing. A read failure throws; the caller decides what that means. */
    Optional<Settings> read();

    /** Stores the days on the one row in one audited transaction and answers the row as stored. */
    Settings writeRetentionDays(String actorFingerprint, int retentionDays);
}
