package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Optional;

/**
 * The {@code event_intake_limit_setting} row (the migration that follows V307): the stored rate caps of the direct Check Point
 * syslog receiver, per source and global, each as a rate per second and a burst (PO 2026-12-02 section 2 control 4 and
 * section 2.1). A write is one audited transaction (the audit trigger records the actor; the reason and the actor are tier-2
 * redacted, the four numbers are audited in full). The authorisation of the caller, the ceilings and the reason's length are
 * the service's decisions; the table CHECKs are the backstop. No row means the shipped values.
 */
public interface EventIntakeLimitStore {

    /** The audit action id of {@link #writeLimits}. */
    String LIMITS_SET_ACTION = "event_intake_limits_set";

    /** The stored rate caps with the reason, the actor and the time of the last change. */
    record LimitRow(
            int perSourceRatePerSec,
            int perSourceBurst,
            int globalRatePerSec,
            int globalBurst,
            String reason,
            String updatedBy,
            Instant updatedAt
    ) {
    }

    /** The stored rate caps; empty when none were ever stored (the shipped values then apply). */
    Optional<LimitRow> readLimits();

    /** Stores all four values in one audited transaction. */
    LimitRow writeLimits(String actorFingerprint, int perSourceRatePerSec, int perSourceBurst, int globalRatePerSec,
            int globalBurst, String reason);
}
