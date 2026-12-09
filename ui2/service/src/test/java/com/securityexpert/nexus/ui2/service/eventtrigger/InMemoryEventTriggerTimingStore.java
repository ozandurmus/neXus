package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerTimingStore;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;

/** A timing store for tests: one row in memory, every audited call and every read counted, read and write can be made to fail. */
final class InMemoryEventTriggerTimingStore implements EventTriggerTimingStore {
    static final Instant AT = Instant.parse("2026-12-09T10:00:00Z");

    final List<String> calls = new ArrayList<>();
    int reads;
    TimingRow row;
    RuntimeException readFailure;
    RuntimeException writeFailure;

    @Override
    public Optional<TimingRow> readTiming() {
        reads++;
        if (readFailure != null) throw readFailure;
        return Optional.ofNullable(row);
    }

    @Override
    public TimingRow writeTiming(String actor, EventTriggerTiming timing, String reason) {
        if (writeFailure != null) throw writeFailure;
        calls.add(String.join("|", TIMING_SET_ACTION, actor, String.valueOf(timing.blackoutStartMinute()),
                String.valueOf(timing.blackoutEndMinute()), String.valueOf(timing.guardStartMinute()),
                String.valueOf(timing.quietDebounceSeconds()), String.valueOf(timing.maxDebounceWaitSeconds()),
                String.valueOf(timing.unitCooldownSeconds()), String.valueOf(timing.unitHourlyCap()),
                String.valueOf(timing.fleetHourlyCap()), reason));
        row = new TimingRow(timing, reason, actor, AT);
        return row;
    }
}
