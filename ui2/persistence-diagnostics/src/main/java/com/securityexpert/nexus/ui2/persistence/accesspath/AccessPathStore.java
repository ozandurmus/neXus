package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The store of the access path report (V422, V424): the Tufin connection row, saved queries, their runs and results. The list
 * values and members of a rule row and the detail of a pair are JSON texts the caller wrote; this store does not read them.
 */
public interface AccessPathStore {

    int KEPT_RUNS_PER_QUERY = 20;
    int KEPT_UNSAVED_QUERIES = 20;

    record Settings(String host, int port, boolean enabled, String credentialReferenceId, Instant updatedAt) {
        /** Never prints the endpoint. */
        @Override public String toString() {
            return "Settings[enabled=" + enabled + "]";
        }
    }

    /**
     * {@code accessesJson}: {@code null} for a list query, else the accesses of a line query as
     * {@code [["source","destination","service"], ...]}; its {@code sources}, {@code destinations} and {@code service} then
     * hold the first access only. {@code unreadableLines}: the pasted lines that could not be read.
     */
    record Query(String queryId, String name, List<String> sources, List<String> destinations, String service, Instant updatedAt,
            Instant retiredAt, String accessesJson, List<Integer> unreadableLines, boolean saved) {
        public Query(String queryId, String name, List<String> sources, List<String> destinations, String service,
                Instant updatedAt, Instant retiredAt, String accessesJson, List<Integer> unreadableLines) {
            this(queryId, name, sources, destinations, service, updatedAt, retiredAt, accessesJson, unreadableLines, true);
        }
    }

    /** {@code pairsDone} counts every answered pair, failed ones included; {@code pairsFailed} is that failed part. */
    record Run(String runId, String queryId, String source, String state, String failureCode, String service, Instant requestedAt,
            Instant finishedAt, boolean cancelRequested, int pairsTotal, int pairsDone, int pairsFailed,
            Map<String, Integer> verdicts, int excludedUserRules, int ciscoListsIgnored, Instant firstReadAt, Instant lastReadAt) {
    }

    record Pair(int pairNo, String sourceIp, String destinationIp, String service, String state, String failureCode, String verdict,
            Instant readAt, String detailJson, int excludedUserRules, int ciscoListsIgnored, int unverifiedSourceRules,
            List<RuleRow> rules) {
    }

    record RuleRow(String firewall, String vendor, String role, String ruleNumber, String ruleName, String ruleUid,
            String sourcesJson, boolean sourceNegated, String destinationsJson, boolean destinationNegated, String servicesJson,
            boolean serviceNegated, String applicationsJson, String action, String listName, String note,
            boolean sourceUnverified, String tufinRuleId, String detailUnreadable, String membersJson) {
    }

    /** A claimed run: only the holder of {@code claimToken} writes to it. */
    record Claim(String runId, String claimToken, String service) {
    }

    /** One pair still to ask. */
    record PendingPair(int pairNo, String sourceIp, String destinationIp, String service) {
    }

    /** The rule of one hop of a path record, only what says which firewall the hop is. */
    record HopRule(String firewall, String vendor, String ruleName, String ruleUid) {
        /** Never prints a name. */
        @Override public String toString() {
            return "HopRule[redacted]";
        }
    }

    /** One stored, answered pair: the flow asked about, the answer's detail and its rules. */
    record PathRecord(String sourceIp, String destinationIp, Instant readAt, String detailJson, List<HopRule> rules) {
        /** Never prints an address or a name. */
        @Override public String toString() {
            return "PathRecord[redacted]";
        }
    }

    /** Changes when an answered pair is added or removed. */
    record PathRecordStamp(int pairs, Instant newest) {
    }

    // ------------------------------------------------------------------ the stored path records (read only)

    /** The newest answered Tufin pairs over all runs, one per source and destination, newest first. */
    default List<PathRecord> newestPathRecords(int limit) {
        return List.of();
    }

    default PathRecordStamp pathRecordStamp() {
        return new PathRecordStamp(0, null);
    }

    // ------------------------------------------------------------------ the connection row

    Optional<Settings> settings();

    void saveSettings(String actor, String host, int port, boolean enabled, String credentialReferenceId);

    // ------------------------------------------------------------------ saved queries

    List<Query> queries();

    Optional<Query> query(String queryId);

    String create(String actor, String name, List<String> sources, List<String> destinations, String service,
            String accessesJson, List<Integer> unreadableLines);

    /** False when there is no such query or it is retired. */
    boolean update(String actor, String queryId, String name, List<String> sources, List<String> destinations, String service,
            String accessesJson, List<Integer> unreadableLines);

    boolean retire(String actor, String queryId);

    /**
     * Marks a query as an unsaved check (a saved query has a name its author chose), and retires all but the newest
     * {@link #KEPT_UNSAVED_QUERIES} unsaved ones. {@link #update} saves a query again.
     */
    void markUnsaved(String actor, String queryId);

    // ------------------------------------------------------------------ runs

    /** A new QUEUED run with every pair PENDING; older runs beyond the kept number are removed. Empty: no live query. */
    Optional<String> queueRun(String actor, String queryId, String source);

    /** A CANCELLED or FAILED run is queued again; answered pairs stay, failed ones are asked again. */
    boolean resumeRun(String actor, String queryId, String runId);

    /** A run of a query that is still waiting or running. */
    Optional<String> openRun(String queryId);

    List<Run> runs(String queryId);

    Optional<Run> run(String runId);

    List<Pair> pairs(String runId, int offset, int limit);

    /** A queued run is cancelled at once, a running one before its next pair. False when it already ended. */
    boolean cancel(String actor, String runId);

    // ------------------------------------------------------------------ the worker

    /** The oldest waiting run, or a running one whose lease passed; empty while another run holds a live lease. */
    Optional<Claim> claim(Duration lease);

    /** Extends the lease. False: the claim is lost or the run was cancelled, and nothing more may be asked. */
    boolean proceed(Claim claim, Duration lease);

    List<PendingPair> pendingPairs(String runId);

    /** Stores one answered or failed pair; false when the claim is lost. */
    boolean savePair(Claim claim, Pair pair);

    /** Ends a claimed run as DONE, CANCELLED or FAILED. */
    void finish(Claim claim, String state, String failureCode);

    /** Hands a claimed run back to the queue (worker stopping). */
    void release(Claim claim);
}
