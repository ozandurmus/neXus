package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository;

/** An in-memory {@link PolicyCleanupRunRepository} for the service unit tests; the V413 rules are proved on PostgreSQL. */
final class InMemoryPolicyCleanupRunRepository implements PolicyCleanupRunRepository {
    final Map<String, Run> runs = new LinkedHashMap<>();

    @Override
    public Run create(String actor, RunRow header, List<StepRow> steps) {
        List<StepRow> numbered = new ArrayList<>();
        for (StepRow s : steps) numbered.add(numbered(s, numbered.size() + 1));
        runs.put(header.runId(), new Run(header, numbered));
        return runs.get(header.runId());
    }

    @Override
    public Optional<Run> find(String runId) {
        return Optional.ofNullable(runs.get(runId));
    }

    @Override
    public Optional<Run> findByProposal(String proposalId) {
        return runs.values().stream().filter(r -> r.steps().stream()
                .anyMatch(s -> KIND_ACTION.equals(s.kind()) && proposalId.equals(s.proposalId()))).findFirst();
    }

    @Override
    public List<RunRow> list(String policyId) {
        return runs.values().stream().map(Run::header).filter(h -> h.policyId().equals(policyId)).toList();
    }

    @Override
    public List<String> awaitingRunIds() {
        return runs.values().stream().map(Run::header).filter(h -> STAGE_APPROVED.equals(h.state())).map(RunRow::runId).toList();
    }

    @Override
    public Optional<Run> append(String actor, String runId, List<StepRow> steps, String newState, String closeReason, Instant at) {
        Run run = runs.get(runId);
        if (run == null) return Optional.empty();
        RunRow h = run.header();
        boolean closed = !OPEN.equals(h.state()) && !STAGE_APPROVED.equals(h.state());
        if (closed && !steps.stream().allMatch(s -> KIND_FINAL_REPORT.equals(s.kind()))) return Optional.empty();
        List<StepRow> all = new ArrayList<>(run.steps());
        for (StepRow s : steps) {
            boolean unique = KIND_ACTION.equals(s.kind()) || KIND_REPORT.equals(s.kind());
            if (unique && all.stream().anyMatch(x -> x.kind().equals(s.kind()) && java.util.Objects.equals(x.stage(), s.stage()))) {
                return Optional.empty();
            }
            all.add(numbered(s, all.size() + 1));
        }
        String state = newState == null ? h.state() : newState;
        boolean closing = newState != null && !OPEN.equals(newState) && !STAGE_APPROVED.equals(newState);
        RunRow next = new RunRow(h.runId(), h.correlationId(), h.flow(), h.policyId(), h.sourceId(), h.containerId(), h.vendor(),
                h.thresholdDays(), h.waitDays(), h.snapshotCollectedAt(), h.snapshotComplete(), h.snapshotSha256Hex(),
                h.countersCollectedAt(), state, closing ? closeReason : h.closeReason(), h.createdBy(), h.createdAt(), at,
                closing ? actor : h.closedBy(), closing ? at : h.closedAt());
        runs.put(runId, new Run(next, all));
        return Optional.of(runs.get(runId));
    }

    private static StepRow numbered(StepRow s, int seq) {
        return new StepRow(s.stepId(), s.runId(), seq, s.kind(), s.stage(), s.proposalId(), s.reportRunId(), s.reportSha256Hex(),
                s.reportGeneratedAt(), s.reportExpiresAt(), s.previousStepId(), s.detailJson(), s.actor(), s.occurredAt());
    }
}
