package com.securityexpert.nexus.ui2.service.zonematrix;

import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixSettingsRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** In-memory {@link ZoneMatrixSettingsRepository} for service and route tests: counts reads, can be made to fail. */
final class FakeZoneMatrixSettingsRepository implements ZoneMatrixSettingsRepository {
    private final Clock clock;
    Integer hours;
    Integer days;
    Instant updatedAt;
    String updatedBy;
    boolean failReads;
    int reads;
    final List<String> writes = new ArrayList<>();

    FakeZoneMatrixSettingsRepository(Clock clock) { this.clock = clock; }

    FakeZoneMatrixSettingsRepository(Clock clock, Integer hours) {
        this(clock);
        this.hours = hours;
        this.updatedAt = clock.instant();
        this.updatedBy = "seed";
    }

    @Override public Settings read() {
        reads++;
        if (failReads) throw new IllegalStateException("settings store down");
        return new Settings(hours, updatedAt, updatedBy, days);
    }

    @Override public Settings writeStalenessHours(String actorFingerprint, Integer newHours) {
        writes.add(actorFingerprint + ":" + newHours);
        hours = newHours;
        updatedAt = clock.instant();
        updatedBy = actorFingerprint;
        return read();
    }

    @Override public Settings writeResolvedWindowDays(String actorFingerprint, Integer newDays) {
        writes.add(actorFingerprint + ":days:" + newDays);
        days = newDays;
        updatedAt = clock.instant();
        updatedBy = actorFingerprint;
        return read();
    }

    @Override public Settings writeBoth(String actorFingerprint, Integer newHours, Integer newDays) {
        writes.add(actorFingerprint + ":" + newHours + ":days:" + newDays);
        hours = newHours;
        days = newDays;
        updatedAt = clock.instant();
        updatedBy = actorFingerprint;
        return read();
    }
}
