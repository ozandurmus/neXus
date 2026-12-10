package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Optional;

/**
 * The {@code event_trigger_silence_setting} row (V380): after how many days without a policy-install event a source gets the
 * informational notice (1 to 90). A write is one audited transaction (the audit trigger records the actor; the reason and the
 * actor are tier-2 redacted). The caller's authorisation and the value rules are the service's decisions; the table CHECK is
 * the backstop.
 */
public interface EventTriggerSilenceSettingStore {

    /** The audit action id of {@link #writeSilenceDays}. */
    String SILENCE_SET_ACTION = "event_trigger_silence_days_set";

    /** The stored setting. */
    record SettingRow(int silenceDays, String reason, String updatedBy, Instant updatedAt) {
    }

    /** The stored setting; empty when none was ever stored (the default applies). */
    Optional<SettingRow> read();

    /** Stores the silence day count in one audited transaction. */
    SettingRow writeSilenceDays(String actorFingerprint, int days, String reason);
}
