package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeLimitStore;

/** A limit store for tests: one row in memory, every audited call recorded, read and write can be made to fail. */
final class InMemoryEventIntakeLimitStore implements EventIntakeLimitStore {
    static final Instant AT = Instant.parse("2026-12-05T10:00:00Z");

    final List<String> calls = new ArrayList<>();
    LimitRow row;
    RuntimeException readFailure;
    RuntimeException writeFailure;

    @Override
    public Optional<LimitRow> readLimits() {
        if (readFailure != null) throw readFailure;
        return Optional.ofNullable(row);
    }

    @Override
    public LimitRow writeLimits(String actor, int perSourceRate, int perSourceBurst, int globalRate, int globalBurst, String reason) {
        if (writeFailure != null) throw writeFailure;
        calls.add(String.join("|", LIMITS_SET_ACTION, actor, String.valueOf(perSourceRate), String.valueOf(perSourceBurst),
                String.valueOf(globalRate), String.valueOf(globalBurst), reason));
        row = new LimitRow(perSourceRate, perSourceBurst, globalRate, globalBurst, reason, actor, AT);
        return row;
    }
}
