package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The store of the Tufin rule queries (V427): each run with what was asked, one row per firewall or policy, and its result
 * rows, and the queries saved under a name. The input, result, summary and rule values are JSON texts the caller wrote; this store does not read them. No Tufin
 * answer is kept.
 */
public interface TufinRuleQueryStore {

    /** Ended runs beyond this many are removed when a new one is queued. */
    int KEPT_RUNS = 50;

    /** {@code requestedBy} is not returned: the audit holds it. */
    record Run(String runId, String kind, String inputJson, String state, String failureCode, Instant requestedAt,
            Instant finishedAt, boolean cancelRequested, String resultJson, int firewalls, int done, int notRead,
            Instant firstReadAt, Instant lastReadAt) {
    }

    /** {@code state}: {@code PENDING}, {@code DONE} or {@code NOT_READ}. */
    record Firewall(int firewallNo, String tufinDeviceId, String name, String vendor, String domain, String state,
            String notReadReason, String summaryJson, Instant readAt) {
    }

    /** {@code section}: {@code HIT} or {@code NOT_EVALUATED}. */
    record ResultRow(String section, String group, String ruleJson) {
    }

    record Claim(String runId, String claimToken, String kind, String inputJson) {
    }

    /** A query kept under a name; its input is what a run of it is asked with. */
    record SavedQuery(String queryId, String name, String inputJson, Instant updatedAt) {
    }

    /** The queries that are not retired, by name. */
    List<SavedQuery> savedQueries();

    String saveQuery(String actor, String name, String inputJson);

    /** False when there is no such query or it is retired. */
    boolean updateQuery(String actor, String queryId, String name, String inputJson);

    boolean retireQuery(String actor, String queryId);

    String queue(String actor, String kind, String inputJson);

    /** Newest first. */
    List<Run> runs(int limit);

    Optional<Run> run(String runId);

    List<Firewall> firewalls(String runId);

    default List<ResultRow> rows(String runId, int firewallNo, String section, int offset, int limit) {
        return rows(runId, firewallNo, section, null, false, offset, limit);
    }

    /**
     * Result rows in firewall order, then rule order.
     *
     * @param firewallNo 0: every firewall of the run
     * @param group      {@code null}: every group
     * @param nonWebOnly only rules that certainly open a port other than 80 and 8080
     */
    List<ResultRow> rows(String runId, int firewallNo, String section, String group, boolean nonWebOnly, int offset, int limit);

    /** A queued run is cancelled at once, a running one before its next firewall. False when it already ended. */
    boolean cancel(String actor, String runId);

    // ------------------------------------------------------------------ the worker

    /** The oldest waiting run; empty while a run of this kind or an access path run holds a live lease. */
    Optional<Claim> claim(Duration lease);

    /** Extends the lease. False: the claim is lost or the run was cancelled. */
    boolean proceed(Claim claim, Duration lease);

    /** The firewalls of a run and what is said of the run as a whole; written once. False when the claim is lost. */
    boolean plan(Claim claim, List<Firewall> firewalls, String resultJson);

    /** One evaluated or unread firewall with its rows; false when the claim is lost. */
    boolean save(Claim claim, Firewall firewall, List<ResultRow> rows);

    void finish(Claim claim, String state, String failureCode);

    /** Hands a claimed run back to the queue (worker stopping). */
    void release(Claim claim);
}
