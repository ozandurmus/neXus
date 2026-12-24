package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.util.Objects;

/**
 * BK-12 / BW-4: what admitted one backup job, kept with the job so the worker can check it again when it claims the job.
 * A {@link #PERSON} request carries the authority that held {@code role:backup_admin} at admission (opaque ids only;
 * {@code authority} is null when it could not be established, which the claim never treats as allowed). A
 * {@link #SCHEDULE} request carries no person: the backup schedule itself is its authorization.
 */
public record BackupJobAuthorization(String origin, String reason, String authority, String bindingId) {

    public static final String PERSON = "PERSON";
    public static final String SCHEDULE = "SCHEDULE";

    public BackupJobAuthorization {
        Objects.requireNonNull(origin, "origin");
        Objects.requireNonNull(reason, "reason");
    }

    public static BackupJobAuthorization schedule(String reason) {
        return new BackupJobAuthorization(SCHEDULE, reason, null, null);
    }

    public static BackupJobAuthorization person(String reason, String authority, String bindingId) {
        return new BackupJobAuthorization(PERSON, reason, authority, bindingId);
    }
}
