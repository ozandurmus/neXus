package com.securityexpert.nexus.ui2.service.changes;

import java.time.Instant;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;

/** An in-memory {@code change_feed_settings} row for the service and controller tests: counts reads and writes, can fail a read. */
final class FakeChangeFeedSettingsRepository implements ChangeFeedSettingsRepository {
    Optional<Settings> row = Optional.empty();
    boolean failRead;
    boolean failWrite;
    int reads;
    int writes;
    String lastActor;

    /** The row as an operator left it. */
    FakeChangeFeedSettingsRepository set(int hours) {
        row = Optional.of(new Settings(hours, DEFAULT_DEFAULT_RANGE_HOURS, DEFAULT_MAX_RANGE_DAYS, DEFAULT_FAILURE_LOOKBACK_DAYS,
                Instant.parse("2026-12-05T09:00:00Z"), "actor-synthetic"));
        return this;
    }

    /** The row as an operator left it with the three feed windows (stale window at its default). */
    FakeChangeFeedSettingsRepository setWindows(int defaultRangeHours, int maxRangeDays, int failureLookbackDays) {
        row = Optional.of(new Settings(DEFAULT_STALE_AFTER_HOURS, defaultRangeHours, maxRangeDays, failureLookbackDays,
                Instant.parse("2026-12-05T09:00:00Z"), "actor-synthetic"));
        return this;
    }

    /** The row as the migration seeds it: 48 hours, nobody has written it. */
    FakeChangeFeedSettingsRepository seeded() {
        row = Optional.of(new Settings(DEFAULT_STALE_AFTER_HOURS, DEFAULT_DEFAULT_RANGE_HOURS, DEFAULT_MAX_RANGE_DAYS,
                DEFAULT_FAILURE_LOOKBACK_DAYS, null, null));
        return this;
    }

    @Override
    public Optional<Settings> read() {
        reads++;
        if (failRead) throw new IllegalStateException("db down");
        return row;
    }

    @Override
    public Settings write(String actorFingerprint, Values values) {
        if (failWrite) throw new IllegalStateException("db down");
        writes++;
        lastActor = actorFingerprint;
        row = Optional.of(new Settings(values.staleAfterHours(), values.defaultRangeHours(), values.maxRangeDays(),
                values.failureLookbackDays(), Instant.parse("2026-12-05T10:00:00Z"), actorFingerprint));
        return row.get();
    }
}
