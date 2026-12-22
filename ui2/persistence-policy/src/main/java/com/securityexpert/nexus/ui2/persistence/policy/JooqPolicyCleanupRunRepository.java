package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link PolicyCleanupRunRepository} over {@code policy_cleanup_run} and {@code policy_cleanup_run_step} (V413). The header carries
 * the audit trigger; every write runs in one audited transaction under the run's correlation id and updates the header. The V413
 * guard triggers refuse an edit of a step and of a closed run even if this class were wrong.
 */
public final class JooqPolicyCleanupRunRepository implements PolicyCleanupRunRepository {
    public static final String WRITE_ACTION = "policy_proposal_write";
    public static final String APPROVE_ACTION = "policy_proposal_approve";
    public static final String OBSERVE_ACTION = "policy_proposal_observe";

    private static final String HEADER_COLUMNS = "run_id::text as run_id, correlation_id::text as correlation_id, flow, policy_id, "
            + "source_id, container_id, vendor, threshold_days, wait_days, snapshot_collected_at, snapshot_complete, "
            + "encode(snapshot_sha256, 'hex') as snapshot_sha256, counters_collected_at, state, close_reason, created_by, created_at, "
            + "updated_at, closed_by, closed_at";
    private static final String STEP_COLUMNS = "step_id::text as step_id, run_id::text as run_id, seq, kind, stage, "
            + "proposal_id::text as proposal_id, report_run_id::text as report_run_id, encode(report_sha256, 'hex') as report_sha256, "
            + "report_generated_at, report_expires_at, previous_step_id::text as previous_step_id, detail_json::text as detail_json, "
            + "actor, occurred_at";
    private static final Set<String> CLOSED = Set.of(CLOSED_COMPLETE, CLOSED_PARTIAL, CANCELLED);

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqPolicyCleanupRunRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Run create(String actor, RunRow h, List<StepRow> steps) {
        return audited.inTransaction(actor, WRITE_ACTION, h.correlationId(), dsl -> {
            dsl.execute("insert into policy_cleanup_run(run_id, correlation_id, flow, policy_id, source_id, container_id, vendor, "
                    + "threshold_days, wait_days, snapshot_collected_at, snapshot_complete, snapshot_sha256, counters_collected_at, "
                    + "state, created_by, created_at, updated_at) values (cast({0} as uuid), cast({1} as uuid), {2}, {3}, {4}, {5}, {6}, "
                    + "{7}, {8}, {9}, {10}, decode({11}, 'hex'), cast({12} as timestamptz), {13}, {14}, {15}, {15})",
                    h.runId(), h.correlationId(), h.flow(), h.policyId(), h.sourceId(), h.containerId(), h.vendor(), h.thresholdDays(),
                    h.waitDays(), utc(h.snapshotCollectedAt()), h.snapshotComplete(), h.snapshotSha256Hex(),
                    utc(h.countersCollectedAt()), OPEN, h.createdBy(), utc(h.createdAt()));
            insertSteps(dsl, h.runId(), steps);
            return load(dsl, h.runId()).orElseThrow();
        });
    }

    @Override
    public Optional<Run> find(String runId) {
        return transactions.inTransaction(dsl -> load(dsl, runId));
    }

    @Override
    public Optional<Run> findByProposal(String proposalId) {
        return transactions.inTransaction(dsl -> dsl.fetchOptional("select run_id::text as run_id from policy_cleanup_run_step "
                + "where kind = 'ACTION' and proposal_id = cast({0} as uuid) limit 1", proposalId)
                .flatMap(r -> load(dsl, r.get("run_id", String.class))));
    }

    @Override
    public List<RunRow> list(String policyId) {
        return transactions.inTransaction(dsl -> dsl.fetch("select " + HEADER_COLUMNS + " from policy_cleanup_run "
                + "where policy_id = {0} order by created_at desc, run_id limit " + MAX_LIST, policyId)
                .map(JooqPolicyCleanupRunRepository::header));
    }

    @Override
    public List<String> awaitingRunIds() {
        return transactions.inTransaction(dsl -> dsl.fetch("select run_id::text as run_id from policy_cleanup_run "
                + "where state = 'STAGE_APPROVED' order by created_at, run_id limit 1000")
                .map(r -> r.get("run_id", String.class)));
    }

    @Override
    public Optional<Run> append(String actor, String runId, List<StepRow> steps, String newState, String closeReason, Instant at) {
        Optional<RunRow> current = find(runId).map(Run::header);
        if (current.isEmpty()) return Optional.empty();
        boolean finalOnly = !steps.isEmpty() && steps.stream().allMatch(s -> KIND_FINAL_REPORT.equals(s.kind()));
        String action = newState != null && STAGE_APPROVED.equals(newState) ? APPROVE_ACTION
                : steps.stream().anyMatch(s -> KIND_OBSERVATION.equals(s.kind())) ? OBSERVE_ACTION : WRITE_ACTION;
        return audited.inTransaction(actor, action, current.get().correlationId(), dsl -> {
            Optional<String> state = dsl.fetchOptional("select state from policy_cleanup_run where run_id = cast({0} as uuid) for update", runId)
                    .map(r -> r.get("state", String.class));
            if (state.isEmpty() || CLOSED.contains(state.get()) && !(finalOnly && newState == null)) return Optional.<Run>empty();
            for (StepRow s : steps) {
                if (conflicts(dsl, runId, s)) return Optional.<Run>empty();
            }
            insertSteps(dsl, runId, steps);
            boolean closes = newState != null && CLOSED.contains(newState);
            if (CLOSED.contains(state.get())) {
                dsl.execute("update policy_cleanup_run set updated_at = {1} where run_id = cast({0} as uuid)", runId, utc(at));
            } else if (closes) {
                dsl.execute("update policy_cleanup_run set state = {1}, close_reason = {2}, closed_by = {3}, closed_at = {4}, updated_at = {4} "
                        + "where run_id = cast({0} as uuid)", runId, newState, closeReason, actor, utc(at));
            } else {
                dsl.execute("update policy_cleanup_run set state = coalesce({1}, state), updated_at = {2} where run_id = cast({0} as uuid)",
                        runId, newState, utc(at));
            }
            return load(dsl, runId);
        });
    }

    /** The unique rules of V413, checked under the header lock so a second writer gets an empty answer and not an error. */
    private static boolean conflicts(DSLContext dsl, String runId, StepRow s) {
        if (KIND_ACTION.equals(s.kind()) || KIND_REPORT.equals(s.kind())) {
            return dsl.fetchOptional("select 1 as x from policy_cleanup_run_step where run_id = cast({0} as uuid) and kind = {1} "
                    + "and stage = cast({2} as smallint)", runId, s.kind(), s.stage()).isPresent();
        }
        if (KIND_FINAL_REPORT.equals(s.kind())) {
            return dsl.fetchOptional("select 1 as x from policy_cleanup_run_step where run_id = cast({0} as uuid) and kind = 'FINAL_REPORT'",
                    runId).isPresent();
        }
        return false;
    }

    private static void insertSteps(DSLContext dsl, String runId, List<StepRow> steps) {
        for (StepRow s : steps) {
            dsl.execute("insert into policy_cleanup_run_step(step_id, run_id, seq, kind, stage, proposal_id, report_run_id, report_sha256, "
                    + "report_generated_at, report_expires_at, previous_step_id, detail_json, actor, occurred_at) values "
                    + "(cast({0} as uuid), cast({1} as uuid), "
                    + "(select coalesce(max(seq), 0) + 1 from policy_cleanup_run_step where run_id = cast({1} as uuid)), "
                    + "{2}, cast({3} as smallint), cast({4} as uuid), cast({5} as uuid), decode(cast({6} as text), 'hex'), cast({7} as timestamptz), cast({8} as timestamptz), cast({9} as uuid), "
                    + "cast({10} as jsonb), {11}, {12})",
                    s.stepId(), runId, s.kind(), s.stage(), s.proposalId(), s.reportRunId(), s.reportSha256Hex(),
                    utc(s.reportGeneratedAt()), utc(s.reportExpiresAt()), s.previousStepId(), s.detailJson(), s.actor(),
                    utc(s.occurredAt()));
        }
    }

    private static Optional<Run> load(DSLContext dsl, String runId) {
        Optional<RunRow> header = dsl.fetchOptional("select " + HEADER_COLUMNS + " from policy_cleanup_run where run_id = cast({0} as uuid)", runId)
                .map(JooqPolicyCleanupRunRepository::header);
        if (header.isEmpty()) return Optional.empty();
        List<StepRow> steps = new ArrayList<>(dsl.fetch("select " + STEP_COLUMNS + " from policy_cleanup_run_step "
                + "where run_id = cast({0} as uuid) order by seq", runId).map(JooqPolicyCleanupRunRepository::step));
        return Optional.of(new Run(header.get(), steps));
    }

    private static RunRow header(Record r) {
        return new RunRow(r.get("run_id", String.class), r.get("correlation_id", String.class), r.get("flow", String.class),
                r.get("policy_id", String.class), r.get("source_id", String.class), r.get("container_id", String.class),
                r.get("vendor", String.class), r.get("threshold_days", Integer.class), r.get("wait_days", Integer.class),
                instant(r, "snapshot_collected_at"), r.get("snapshot_complete", Boolean.class), r.get("snapshot_sha256", String.class),
                instant(r, "counters_collected_at"), r.get("state", String.class), r.get("close_reason", String.class),
                r.get("created_by", String.class), instant(r, "created_at"), instant(r, "updated_at"), r.get("closed_by", String.class),
                instant(r, "closed_at"));
    }

    private static StepRow step(Record r) {
        Number stage = (Number) r.get("stage");
        return new StepRow(r.get("step_id", String.class), r.get("run_id", String.class), r.get("seq", Integer.class),
                r.get("kind", String.class), stage == null ? null : stage.intValue(), r.get("proposal_id", String.class),
                r.get("report_run_id", String.class), r.get("report_sha256", String.class), instant(r, "report_generated_at"),
                instant(r, "report_expires_at"), r.get("previous_step_id", String.class), r.get("detail_json", String.class),
                r.get("actor", String.class), instant(r, "occurred_at"));
    }

    private static OffsetDateTime utc(Instant at) {
        return at == null ? null : at.truncatedTo(ChronoUnit.MICROS).atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(Record r, String column) {
        OffsetDateTime at = r.get(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }
}
