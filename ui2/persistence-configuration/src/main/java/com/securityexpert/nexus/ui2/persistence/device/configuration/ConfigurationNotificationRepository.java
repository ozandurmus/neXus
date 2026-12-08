package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.util.List;

/**
 * {@code configuration_notification} persistence (migration V16, 14G
 * CG-7d): one notification per device per run that carried at least one
 * {@code src=local} override. No functional notification surface existed
 * in this repository before this movement (WORKER.md scope note) -- this
 * is the minimal table/repository this movement adds for it.
 */
public interface ConfigurationNotificationRepository {

    void record(String deviceId, String runId, String summary, List<String> overridePaths, String actorFingerprint,
            String actionId);

    /** Most recent notifications first, across every device -- the shell badge / {@code GET /notifications} read model. */
    List<ConfigurationNotification> listRecent(int limit);

    /**
     * Marks notifications read: the listed ids, or every unread row when {@code all} is true (then {@code ids} is
     * ignored). Only a row whose {@code read_at} is null is written, so a row that was read keeps its first time and a
     * repeat is a no-op. The read state is one per installation: the table has no user column. One audited transaction.
     */
    MarkReadResult markRead(List<String> ids, boolean all, String actorFingerprint, String actionId);

    /**
     * What {@link #markRead} did: rows it marked now, rows that were already read, and (for an id list) ids that match
     * no row.
     */
    record MarkReadResult(int marked, int alreadyRead, int unknown) {
    }
}
