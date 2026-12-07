package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Optional;

/**
 * The {@code event_intake_counter_setting} row (V326): how many days the hourly receiver counters are kept (14 to 90). A write is
 * one audited transaction (the audit trigger records the actor; the reason and the actor are tier-2 redacted). The caller's
 * authorisation and the value rules are the service's decisions; the table CHECK is the backstop.
 */
public interface EventIntakeCounterSettingStore {

    /** The audit action id of {@link #writeRetentionDays}. */
    String RETENTION_SET_ACTION = "event_intake_counter_retention_set";

    /** The stored setting. */
    record SettingRow(int counterRetentionDays, String reason, String updatedBy, Instant updatedAt) {
    }

    /** The stored setting; empty when none was ever stored (the default applies). */
    Optional<SettingRow> read();

    /** Stores the retention in days in one audited transaction. */
    SettingRow writeRetentionDays(String actorFingerprint, int days, String reason);
}
