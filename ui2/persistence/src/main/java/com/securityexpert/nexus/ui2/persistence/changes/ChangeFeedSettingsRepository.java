package com.securityexpert.nexus.ui2.persistence.changes;

import java.time.Instant;
import java.util.Optional;

/**
 * The one {@code change_feed_settings} row: how many hours the newest successful configuration read of a device may
 * age before the Changes screen names it as possibly hiding changes. The bounds mirror the table's CHECK constraint.
 */
public interface ChangeFeedSettingsRepository {
    /** The action id under which the audit trigger records a write (also the route's action). */
    String WRITE_ACTION = "change_feed_settings_write";
    int DEFAULT_STALE_AFTER_HOURS = 48;
    int MIN_STALE_AFTER_HOURS = 6;
    int MAX_STALE_AFTER_HOURS = 720;

    /**
     * @param updatedAt when an operator last wrote the row; {@code null} for the row the migration seeded
     * @param updatedBy the actor fingerprint of the last operator write; {@code null} for the seeded row
     */
    record Settings(int staleAfterHours, Instant updatedAt, String updatedBy) {
    }

    /** The stored row, or empty when there is none. A read failure throws; the caller decides the fallback. */
    Optional<Settings> read();

    /** One audited upsert of the hours (the audit trigger records it under {@link #WRITE_ACTION}); returns the stored row. */
    Settings write(String actorFingerprint, int staleAfterHours);
}
