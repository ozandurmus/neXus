package com.securityexpert.nexus.ui2.persistence.changes;

import java.time.Instant;
import java.util.Optional;

/**
 * The one {@code change_feed_settings} row: how many hours the newest successful configuration read of a device may
 * age before the Changes screen names it as possibly hiding changes, the feed's default range (hours), its longest
 * range (days) and the look-back for failed configuration reads (days). The bounds mirror the table's CHECK constraints.
 */
public interface ChangeFeedSettingsRepository {
    /** The action id under which the audit trigger records a write (also the route's action). */
    String WRITE_ACTION = "change_feed_settings_write";
    int DEFAULT_STALE_AFTER_HOURS = 48;
    int MIN_STALE_AFTER_HOURS = 6;
    int MAX_STALE_AFTER_HOURS = 720;
    /** The range a request without {@code from} spans. */
    int DEFAULT_DEFAULT_RANGE_HOURS = 24;
    int MIN_DEFAULT_RANGE_HOURS = 1;
    int MAX_DEFAULT_RANGE_HOURS = 168;
    /** The longest range a request may span; 31 days is the size the feed was built and measured for. */
    int DEFAULT_MAX_RANGE_DAYS = 31;
    int MIN_MAX_RANGE_DAYS = 1;
    int MAX_MAX_RANGE_DAYS = 31;
    /** How far back failed configuration jobs are looked for. */
    int DEFAULT_FAILURE_LOOKBACK_DAYS = 7;
    int MIN_FAILURE_LOOKBACK_DAYS = 1;
    int MAX_FAILURE_LOOKBACK_DAYS = 31;

    /** The four operator values together (what a write stores). */
    record Values(int staleAfterHours, int defaultRangeHours, int maxRangeDays, int failureLookbackDays) {
        public static final Values DEFAULTS = new Values(DEFAULT_STALE_AFTER_HOURS, DEFAULT_DEFAULT_RANGE_HOURS,
                DEFAULT_MAX_RANGE_DAYS, DEFAULT_FAILURE_LOOKBACK_DAYS);
    }

    /**
     * @param updatedAt when an operator last wrote the row; {@code null} for the row the migration seeded
     * @param updatedBy the actor fingerprint of the last operator write; {@code null} for the seeded row
     */
    record Settings(int staleAfterHours, int defaultRangeHours, int maxRangeDays, int failureLookbackDays, Instant updatedAt,
            String updatedBy) {
        public Values values() {
            return new Values(staleAfterHours, defaultRangeHours, maxRangeDays, failureLookbackDays);
        }
    }

    /** The stored row, or empty when there is none. A read failure throws; the caller decides the fallback. */
    Optional<Settings> read();

    /** One audited upsert of the four values (the audit trigger records it under {@link #WRITE_ACTION}); returns the stored row. */
    Settings write(String actorFingerprint, Values values);
}
