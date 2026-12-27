package com.securityexpert.nexus.ui2.worker.rulechange;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates;

/**
 * Tests only: the four stores of a run in memory. They stand in for the database, so they keep their content when the run
 * dies; the ledger can be told to "kill the process" around one of its writes.
 */
public final class InMemoryRunRecords implements ApprovedJobs, ChangeLedger, RuleCopies, RunStates {

    /** Where the process dies at the n-th ledger row (from 1). */
    public enum Kill {
        AFTER_THE_ROW_BEFORE_THE_REQUEST, AFTER_THE_REQUEST_BEFORE_THE_COMPLETION, AFTER_THE_COMPLETION
    }

    /** An {@link Error}, so no handler of the run takes it. */
    public static final class Killed extends Error {
        Killed() {
            super("killed by the test", null, false, false);
        }
    }

    private final Map<String, ApprovedJob> jobs = new HashMap<>();
    private final Map<String, Decision> decisions = new HashMap<>();
    private final List<Row> rows = new ArrayList<>();
    private final Map<String, Stored> copies = new LinkedHashMap<>();
    private final Map<String, JobStatus> jobStates = new HashMap<>();
    private final Map<String, BatchStatus> batchStates = new HashMap<>();
    private final Map<String, RuleStatus> ruleStates = new HashMap<>();
    private final Map<String, String> ruleNotes = new HashMap<>();
    public final List<String> notices = new ArrayList<>();
    public final List<String> reasons = new ArrayList<>();
    private int killAt;
    private Kill kill;
    public boolean copiesFail;
    /** What {@link #leftExecuting} gives: the engine jobs a test says a dead process left behind. */
    public final List<LeftExecuting> leftExecuting = new ArrayList<>();
    /** By engine job, the end state and reason it was settled with. */
    public final Map<String, String> ended = new HashMap<>();
    /** Proven digests by rule UID. */
    public final Map<String, String> proven = new HashMap<>();

    public synchronized void approve(String engineJobId, ApprovedJob job) {
        jobs.put(engineJobId, job);
        jobStates.putIfAbsent(job.jobId(), JobStatus.APPROVED);
    }

    public synchronized void decide(String jobId, Decision decision) {
        decisions.put(jobId, decision);
    }

    /** At the {@code row}-th row written from now on. */
    public synchronized void killAt(int row, Kill where) {
        killAt = rows.size() + row;
        kill = where;
    }

    public synchronized String note(String jobId, int batch, String uid) {
        return ruleNotes.get(jobId + "/" + batch + "/" + uid);
    }

    @Override
    public synchronized Optional<ApprovedJob> approved(String engineJobId) {
        return Optional.ofNullable(jobs.get(engineJobId));
    }

    @Override
    public synchronized Optional<Decision> takeDecision(String jobId) {
        return Optional.ofNullable(decisions.remove(jobId));
    }

    @Override
    public synchronized long intent(Key key, String requestSha256) {
        if (rows.stream().anyMatch(r -> r.key().equals(key)
                && !r.outcome().equals(Optional.of(Outcome.NOT_SENT)))) {
            throw new IllegalStateException("this request already has its row");
        }
        rows.add(new Row(rows.size() + 1, key, requestSha256, Optional.empty(), ""));
        die(rows.size(), Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST);
        return rows.size();
    }

    @Override
    public synchronized void complete(long rowId, Outcome outcome, String detail) {
        die((int) rowId, Kill.AFTER_THE_REQUEST_BEFORE_THE_COMPLETION);
        Row row = rows.get((int) rowId - 1);
        if (row.outcome().isPresent()) {
            throw new IllegalStateException("completed twice");
        }
        rows.set((int) rowId - 1,
                new Row(rowId, row.key(), row.requestSha256(), Optional.of(outcome), detail));
        die((int) rowId, Kill.AFTER_THE_COMPLETION);
    }

    private void die(int row, Kill here) {
        if (row == killAt && kill == here) {
            killAt = 0;
            throw new Killed();
        }
    }

    @Override
    public synchronized List<Row> rows(String jobId) {
        return rows.stream().filter(r -> r.key().jobId().equals(jobId)).toList();
    }

    @Override
    public synchronized void store(String jobId, int batch, Stored stored) {
        if (copiesFail || copies.putIfAbsent(jobId + "/" + batch, stored) != null) {
            throw new IllegalStateException("not stored");
        }
    }

    @Override
    public synchronized Optional<Stored> read(String jobId, int batch) {
        return Optional.ofNullable(copies.get(jobId + "/" + batch));
    }

    @Override
    public synchronized Optional<RuleCopy> copyOf(String sourceJobId, String ruleUid) {
        return copies.entrySet().stream().filter(e -> e.getKey().startsWith(sourceJobId + "/"))
                .flatMap(e -> e.getValue().copies().stream()).filter(c -> c.ruleUid().equals(ruleUid)).findFirst();
    }

    @Override
    public synchronized List<LeftExecuting> leftExecuting() {
        return List.copyOf(leftExecuting);
    }

    @Override
    public synchronized void endLeftExecuting(LeftExecuting left, String endState, String reason) {
        if (!JobState.EXECUTING.canTransitionTo(JobState.valueOf(endState))) {
            throw new AssertionError("forbidden engine transition to " + endState);
        }
        if (!leftExecuting.remove(left)) {
            throw new AssertionError("ended twice: it is no longer listed");
        }
        ended.put(left.engineJobId(), endState + " " + reason);
    }

    @Override
    public synchronized JobStatus job(String jobId) {
        return jobStates.getOrDefault(jobId, JobStatus.DRAFT);
    }

    @Override
    public synchronized boolean moveJob(String jobId, JobStatus from, JobStatus to, String reason) {
        if (job(jobId) != from) {
            return false;
        }
        permitted(RuleChangeTransitions.JOB, from.name(), to.name());
        jobStates.put(jobId, to);
        reasons.add(reason);
        return true;
    }

    @Override
    public synchronized BatchStatus batch(String jobId, int batch) {
        return batchStates.getOrDefault(jobId + "/" + batch, BatchStatus.PLANNED);
    }

    @Override
    public synchronized void setBatch(String jobId, int batch, BatchStatus status) {
        permitted(RuleChangeTransitions.BATCH, batch(jobId, batch).name(), status.name());
        batchStates.put(jobId + "/" + batch, status);
    }

    @Override
    public synchronized RuleStatus rule(String jobId, int batch, String ruleUid) {
        return ruleStates.getOrDefault(jobId + "/" + batch + "/" + ruleUid, RuleStatus.PLANNED);
    }

    @Override
    public synchronized void setRule(String jobId, int batch, String ruleUid, RuleStatus status, String note) {
        permitted(RuleChangeTransitions.RULE, rule(jobId, batch, ruleUid).name(), status.name());
        ruleStates.put(jobId + "/" + batch + "/" + ruleUid, status);
        ruleNotes.put(jobId + "/" + batch + "/" + ruleUid, note);
    }

    @Override
    public synchronized void provenContent(String jobId, int batch, String ruleUid, String contentDigest) {
        proven.put(ruleUid, contentDigest);
    }

    @Override
    public synchronized void notice(String jobId, Notice notice, int rules) {
        notices.add(notice.name());
    }

    /** The database refuses anything else (V466), so no scenario may rely on it. */
    private static void permitted(Map<String, Set<String>> table, String from, String to) {
        if (!RuleChangeTransitions.allowed(table, from, to)) {
            throw new AssertionError("forbidden transition " + from + " -> " + to);
        }
    }
}
