package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The storage port of the Policy Insights cleanup runs (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 3;
 * V413): the run header and its append-only step chain. A run records approvals and observed outcomes; nothing here is executed
 * against a device. Ids are UUID text, digests lowercase hex, times instants; a step's detail travels as a JSON object text that
 * holds identifiers, closed words, counts, dates, digests and hit numbers only. Every write is one audited transaction that
 * touches the header (so the header's audit trigger records it).
 */
public interface PolicyCleanupRunRepository {
    String OPEN = "OPEN";
    String STAGE_APPROVED = "STAGE_APPROVED";
    String CLOSED_COMPLETE = "CLOSED_COMPLETE";
    String CLOSED_PARTIAL = "CLOSED_PARTIAL";
    String CANCELLED = "CANCELLED";

    String KIND_SCOPE = "SCOPE";
    String KIND_SELECTION = "SELECTION";
    String KIND_ACTION = "ACTION";
    String KIND_REPORT = "REPORT";
    String KIND_FINAL_REPORT = "FINAL_REPORT";
    String KIND_OBSERVATION = "OBSERVATION";
    String KIND_CLOSE = "CLOSE";

    int MAX_LIST = 100;

    /** One run header. */
    record RunRow(String runId, String correlationId, String flow, String policyId, String sourceId, String containerId,
            String vendor, int thresholdDays, int waitDays, Instant snapshotCollectedAt, boolean snapshotComplete,
            String snapshotSha256Hex, Instant countersCollectedAt, String state, String closeReason, String createdBy,
            Instant createdAt, Instant updatedAt, String closedBy, Instant closedAt) {
    }

    /** One step; {@code seq} is assigned by the store on append (ignored on input). */
    record StepRow(String stepId, String runId, int seq, String kind, Integer stage, String proposalId, String reportRunId,
            String reportSha256Hex, Instant reportGeneratedAt, Instant reportExpiresAt, String previousStepId, String detailJson,
            String actor, Instant occurredAt) {
    }

    /** A run with its steps in {@code seq} order. */
    record Run(RunRow header, List<StepRow> steps) {
        public Run {
            steps = List.copyOf(steps);
        }
    }

    /** Stores a new OPEN run with its first steps (in order), in one audited transaction. */
    Run create(String actor, RunRow header, List<StepRow> steps);

    Optional<Run> find(String runId);

    /** The run whose ACTION step links this proposal, or empty. */
    Optional<Run> findByProposal(String proposalId);

    /** Newest first, at most {@link #MAX_LIST} headers of one policy. */
    List<RunRow> list(String policyId);

    /** Every run in state {@link #STAGE_APPROVED}: the runs a later collection may move. */
    List<String> awaitingRunIds();

    /**
     * Appends steps to a run that is not closed and moves it to {@code newState} (null keeps the state), under a row lock, in one
     * audited transaction. {@code closeReason} is set only with a closed state. Empty when the run does not exist or is closed,
     * or when a unique rule (one approval or report per stage, one final report) would be broken. A FINAL_REPORT step may be
     * appended to a closed run.
     */
    Optional<Run> append(String actor, String runId, List<StepRow> steps, String newState, String closeReason, Instant at);
}
