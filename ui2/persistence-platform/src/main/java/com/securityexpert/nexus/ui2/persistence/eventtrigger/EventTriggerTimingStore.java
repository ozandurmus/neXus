package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;

/**
 * The {@code event_trigger_timing_setting} row (V367): the stored timing values of event-triggered policy collection (backup
 * blackout, pre-window guard, debounce, cooldown, hourly caps; PO rule 2026-12-02 01:00). A write is one audited transaction (the
 * audit trigger records the actor; the reason and the actor are tier-2 redacted, the eight numbers are audited in full). The
 * authorisation of the caller, the safe envelope and the reason's length are the service's decisions; the table CHECKs are the
 * backstop. No row means the shipped values.
 */
public interface EventTriggerTimingStore {

    /** The audit action id of {@link #writeTiming}. */
    String TIMING_SET_ACTION = "event_trigger_timing_set";

    /** The stored values with the reason, the actor and the time of the last change. */
    record TimingRow(EventTriggerTiming timing, String reason, String updatedBy, Instant updatedAt) {
    }

    /** The stored timing; empty when none was ever stored (the shipped values then apply). */
    Optional<TimingRow> readTiming();

    /** Stores all eight values in one audited transaction. */
    TimingRow writeTiming(String actorFingerprint, EventTriggerTiming timing, String reason);
}
