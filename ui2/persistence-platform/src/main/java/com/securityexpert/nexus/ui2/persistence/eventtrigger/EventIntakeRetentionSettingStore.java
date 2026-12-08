package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Optional;

/**
 * The {@code event_intake_retention_setting} row (V325): how many days the durable direct-syslog events and idle scopes are
 * kept (PO rule 2026-12-02: retention days are settings). A write is one audited transaction (the audit trigger records the
 * actor; the reason and the actor are tier-2 redacted). The authorisation of the caller, the bounds and the reason's length are
 * the service's decisions; the table CHECKs are the backstop.
 */
public interface EventIntakeRetentionSettingStore {

    /** The audit action id of {@link #write}. */
    String RETENTION_SET_ACTION = "event_intake_retention_set";

    /** The stored setting. */
    record Row(int eventRetentionDays, String reason, String updatedBy, Instant updatedAt) {
    }

    /** The stored setting; empty when none was ever stored (the default applies). */
    Optional<Row> read();

    /** Stores the setting (insert or update of the singleton row) in one audited transaction. */
    Row write(String actorFingerprint, int eventRetentionDays, String reason);
}
