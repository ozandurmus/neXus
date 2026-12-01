package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The {@code event_trigger_settings} rows (V290): the runtime kill-switch of event-triggered policy collection (PO
 * 2026-11-26 Q6 safeguard 4). The store only reads rows and changes rows that exist; the authorisation of the caller and
 * the reason's length are the service's decisions.
 */
public interface EventTriggerSettingsStore {

    /** The audit action id of {@link #update}. */
    String SET_ACTION = "event_trigger_settings_set";

    /** One stored switch. {@code key} is an opaque identifier; {@code level} is GLOBAL, VENDOR or EVENT_SOURCE. */
    record Row(String level, String key, boolean enabled, String reason, String updatedBy, Instant updatedAt) {
    }

    /** Every stored row; throws when the table cannot be read. */
    List<Row> readAll();

    /**
     * Sets the flag of an existing row in one audited transaction (the audit trigger records actor, old and new
     * values). Empty when no row has this level and key: a switch is never created here.
     */
    Optional<Row> update(String actorFingerprint, String level, String key, boolean enabled, String reason);
}
