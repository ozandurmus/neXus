package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Optional;

/**
 * The {@code event_trigger_silence_setting} row (V380, V386): after how many days without a policy-install event a source gets the
 * informational notice (1 to 90), the relay heartbeat window (2 to 120 minutes, default 15) and the reconnect grace (1 to 60
 * minutes, default 5) of the source liveness, and (V389) the DEGRADED lookback (1 to 14 days, default 7). A write is one audited transaction (the audit trigger records the actor; the reason and the
 * actor are tier-2 redacted). The caller's authorisation and the value rules are the service's decisions; the table CHECK is
 * the backstop.
 */
public interface EventTriggerSilenceSettingStore {

    /** The audit action id of {@link #write}. */
    String SILENCE_SET_ACTION = "event_trigger_silence_days_set";

    /** The stored setting. */
    record SettingRow(int silenceDays, int heartbeatWindowMinutes, int reconnectGraceMinutes, int degradedLookbackDays,
            String reason, String updatedBy, Instant updatedAt) {

        /** A row with the shipped DEGRADED lookback (7 days), for a caller that only knows the silence days and the liveness windows. */
        public SettingRow(int silenceDays, int heartbeatWindowMinutes, int reconnectGraceMinutes, String reason, String updatedBy,
                Instant updatedAt) {
            this(silenceDays, heartbeatWindowMinutes, reconnectGraceMinutes, 7, reason, updatedBy, updatedAt);
        }

        /** A row with the shipped liveness windows (15 and 5 minutes), for a caller that only knows the silence days. */
        public SettingRow(int silenceDays, String reason, String updatedBy, Instant updatedAt) {
            this(silenceDays, 15, 5, reason, updatedBy, updatedAt);
        }
    }

    /** The stored setting; empty when none was ever stored (the default applies). */
    Optional<SettingRow> read();

    /** Stores the four numbers in one audited transaction (the caller passes the unchanged ones as they are stored). */
    SettingRow write(String actorFingerprint, int silenceDays, int heartbeatWindowMinutes, int reconnectGraceMinutes,
            int degradedLookbackDays, String reason);
}
