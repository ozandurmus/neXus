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
        return new Settings(hours, updatedAt, updatedBy);
    }

    @Override public Settings writeStalenessHours(String actorFingerprint, Integer newHours) {
        writes.add(actorFingerprint + ":" + newHours);
        hours = newHours;
        updatedAt = clock.instant();
        updatedBy = actorFingerprint;
        return read();
    }
}
