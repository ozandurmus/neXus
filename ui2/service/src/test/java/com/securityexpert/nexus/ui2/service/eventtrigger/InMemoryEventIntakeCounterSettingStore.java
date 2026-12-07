package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore;

/** The counter retention setting in memory: records every write (action, actor, days, reason) and can fail reads and writes. */
final class InMemoryEventIntakeCounterSettingStore implements EventIntakeCounterSettingStore {
    final List<String> writes = new ArrayList<>();
    int reads;
    SettingRow row;
    boolean failReads;
    boolean failWrites;

    @Override
    public Optional<SettingRow> read() {
        reads++;
        if (failReads) throw new IllegalStateException("store down");
        return Optional.ofNullable(row);
    }

    @Override
    public SettingRow writeRetentionDays(String actorFingerprint, int days, String reason) {
        if (failWrites) throw new IllegalStateException("store down");
        writes.add(RETENTION_SET_ACTION + "|" + actorFingerprint + "|" + days + "|" + reason);
        row = new SettingRow(days, reason, actorFingerprint, Instant.parse("2026-12-05T10:00:00Z"));
        return row;
    }
}
