package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore;

/**
 * The silent-source notice setting in memory: records every write (action, actor, days, reason; and the four numbers in
 * {@link #numbers}) and can fail reads and writes.
 */
final class InMemoryEventTriggerSilenceSettingStore implements EventTriggerSilenceSettingStore {
    final List<String> writes = new ArrayList<>();
    /** One "days/heartbeat/grace/lookback" entry per write. */
    final List<String> numbers = new ArrayList<>();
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
    public SettingRow write(String actorFingerprint, int silenceDays, int heartbeatWindowMinutes, int reconnectGraceMinutes,
            int degradedLookbackDays, String reason) {
        if (failWrites) throw new IllegalStateException("store down");
        writes.add(SILENCE_SET_ACTION + "|" + actorFingerprint + "|" + silenceDays + "|" + reason);
        numbers.add(silenceDays + "/" + heartbeatWindowMinutes + "/" + reconnectGraceMinutes + "/" + degradedLookbackDays);
        row = new SettingRow(silenceDays, heartbeatWindowMinutes, reconnectGraceMinutes, degradedLookbackDays, reason, actorFingerprint,
                Instant.parse("2026-12-05T10:00:00Z"));
        return row;
    }
}
