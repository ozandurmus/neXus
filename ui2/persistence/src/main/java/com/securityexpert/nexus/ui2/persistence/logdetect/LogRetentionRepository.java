package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

/**
 * The storage port of the log detection retention pass (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 8.5, V295).
 * Every method is one bounded batch in its own transaction: a failed batch leaves the batches before it committed and the
 * tables consistent, because a batch moves counts and removes the rows it moved in the same statement. Counters, days and
 * table names only: no device name, token, pointer or line crosses this port.
 */
public interface LogRetentionRepository {
    /** The tables the pass manages, in the order the read lists them. */
    List<String> TABLES = List.of("log_event_count", "log_event_count_daily", "log_finding", "log_finding_action", "log_coverage");

    /** What a batch of the roll-up did: raw rows removed and daily rows written or added to. */
    record Rolled(int rawRows, int dailyRows) {
    }

    /** What a batch of the finding removal did. */
    record FindingsRemoved(int findings, int actions) {
    }

    /** One table's retention facts: its row count, the oldest device-local day it holds, and what the last pass did. */
    record TableState(String table, long rows, LocalDate oldestDay, Instant lastPassAt, Long rowsRemoved, Long rowsRolled,
            String lastOutcome) {
    }

    /**
     * Rolls up to {@code maxRows} {@code log_event_count} rows whose device-local bucket day is before {@code beforeDay} into
     * {@code log_event_count_daily} (added to an existing day row) and removes those rows, in one transaction. Rows being
     * rewritten by an index pass are skipped and left for the next batch. An empty batch (0, 0) means nothing is left.
     */
    Rolled rollUpEventCounts(LocalDate beforeDay, int maxRows);

    /** Audited (system actor): removes up to {@code maxRows} daily roll-up rows of a device-local day before {@code beforeDay}. */
    int deleteDailyBefore(String actorFingerprint, LocalDate beforeDay, int maxRows);

    /**
     * Audited (system actor): removes up to {@code maxFindings} findings whose device-local window day is before
     * {@code beforeDay} and whose stored review state is not {@code OPEN}, with their action rows, in one transaction. A
     * finding that is still OPEN is never removed, whatever its age.
     */
    FindingsRemoved deleteFindingsBefore(String actorFingerprint, LocalDate beforeDay, int maxFindings);

    /**
     * Audited (system actor): removes up to {@code maxRows} action rows created before {@code before} whose finding no longer
     * exists (an action of a finding that is kept stays with it).
     */
    int deleteOrphanActionsBefore(String actorFingerprint, Instant before, int maxRows);

    /** Audited (system actor): removes up to {@code maxRows} coverage rows whose window day is before {@code beforeDay}. */
    int deleteCoverageBefore(String actorFingerprint, LocalDate beforeDay, int maxRows);

    /** Records what a pass did to one table; one row per table, replaced by the next pass. */
    void recordPass(String table, Instant at, long removed, long rolled, String outcome);

    /** Row count, oldest day and last pass of each managed table, in {@link #TABLES} order. */
    List<TableState> states();
}
