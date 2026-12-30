package com.securityexpert.nexus.ui2.worker.rulechange;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.Optional;

import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * Tests only: the stores of a run in memory. They stand in for the database, so they keep their content when the run
 * dies; the ledger can be told to "kill the process" around one of its writes.
 */
public final class InMemoryRunRecords implements ApprovedJobs, ChangeLedger, RuleCopies, RunStates, WriteRecords {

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
    private final Map<String, String> jobReasons = new HashMap<>();
    /** What a refused commit of our changes only left to say, by job and batch. */
    public final Map<String, Integer> pendingRules = new HashMap<>();
    private final Map<String, Decision> takenDecisions = new HashMap<>();
    private final Set<String> releaseEngineJobs = new HashSet<>();
    /** Whether another job of the manager is running or waiting. */
    public boolean anotherAtWork;
    private int killAt;
    private Kill kill;
    public boolean copiesFail;
    /** What {@link #leftExecuting} gives: the engine jobs a test says a dead process left behind. */
    public final List<LeftExecuting> leftExecuting = new ArrayList<>();
    /** By engine job, the end state and reason it was settled with. */
    public final Map<String, String> ended = new HashMap<>();
    /** Proven digests by rule UID. */
    public final Map<String, String> proven = new HashMap<>();

    private final Map<String, ItemState> items = new HashMap<>();
    /** The existing object each reused item stands for, by {@code job/seq}. */
    public final Map<String, String> usedNames = new HashMap<>();
    /** What rehearsals showed, by {@code job test fact}. */
    public final Map<String, String> facts = new LinkedHashMap<>();
    /** The managers on which a rehearsal of the order that is run ended {@code DONE}. */
    public final Set<String> rehearsed = new HashSet<>();
    public int newRulesBefore;
    public int dayLimit = 200;
    public int jobLimit = 3;
    /** What the rehearsal of a job's order showed, for a manager in {@link #rehearsed}; a test changes single facts. */
    public final Map<String, String> rehearsalFacts = new HashMap<>(Stream.of("T1 NAME_SEARCH_ANSWERED",
            "T2 READ_HOST", "T2 READ_NETWORK", "T2 READ_ADDRESS_RANGE", "T2 READ_SERVICE_TCP",
            "T2 READ_SERVICE_UDP", "T4 HOST_READ_BACK_SAME", "T4 NETWORK_READ_BACK_SAME",
            "T4 ADDRESS_RANGE_READ_BACK_SAME", "T5 SERVICE_TCP_MATCH_FOR_ANY_FALSE", "T5 SERVICE_TCP_PLAIN_PORT",
            "T5 SERVICE_UDP_MATCH_FOR_ANY_FALSE", "T5 SERVICE_UDP_PLAIN_PORT", "T6 PLACED_ABOVE", "T6 NAME_KEPT",
            "T6 COMMENT_KEPT", "T6 UNSENT_TIME_IS_ANY", "T6 UNSENT_VPN_IS_ANY", "T6 UNSENT_CONTENT_IS_ANY",
            "T8 SESSIONS_UNDERSTOOD", "T9 LOCK_RELEASED", "T9 RULES_GONE", "T9 OBJECTS_GONE")
            .collect(Collectors.toMap(key -> key, key -> "YES")));
    public final Set<String> rehearsalReused = new HashSet<>();

    public synchronized void approve(String engineJobId, ApprovedJob job) {
        jobs.put(engineJobId, job);
        jobStates.putIfAbsent(job.jobId(), JobStatus.APPROVED);
    }

    private final Map<String, ValidationAnswer> validationAnswers = new HashMap<>();
    /** Run each time a waiting run asks for the answer to a validation warning: a test acts as the person here. */
    public Runnable whenAsked = () -> { };

    public synchronized void answerValidation(String jobId, boolean goOn, String by, String reason) {
        validationAnswers.put(jobId, new ValidationAnswer(goOn, by, reason));
    }

    /** As the database does: an answer is taken only while the job waits for it, and once. */
    @Override
    public synchronized Optional<ValidationAnswer> takeValidationAnswer(String jobId) {
        whenAsked.run();
        return job(jobId) == JobStatus.WAITING_FOR_PERSON
                ? Optional.ofNullable(validationAnswers.remove(jobId)) : Optional.empty();
    }

    public synchronized void decide(String jobId, Decision decision) {
        decisions.put(jobId, decision);
    }

    /** The release of an ended job's lock, asked for under this engine job. */
    public synchronized void askRelease(String engineJobId, ApprovedJob job) {
        jobs.put(engineJobId, job);
        releaseEngineJobs.add(engineJobId);
        decisions.put(job.jobId(), Decision.RELEASE_LOCK);
    }

    @Override
    public synchronized boolean releasesLock(String engineJobId) {
        return releaseEngineJobs.contains(engineJobId);
    }

    @Override
    public synchronized boolean anotherJobAtWork(String jobId) {
        return anotherAtWork;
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
        Optional<Decision> taken = Optional.ofNullable(decisions.remove(jobId));
        taken.ifPresent(decision -> takenDecisions.put(jobId, decision));
        return taken;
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
    public synchronized String reason(String jobId) {
        return jobReasons.get(jobId);
    }

    @Override
    public synchronized boolean takeBackRun(String engineJobId) {
        ApprovedJob job = jobs.get(engineJobId);
        return job != null && takenDecisions.get(job.jobId()) == Decision.TAKE_BACK;
    }

    @Override
    public synchronized boolean moveJob(String jobId, JobStatus from, JobStatus to, String reason) {
        if (job(jobId) != from) {
            return false;
        }
        permitted(RuleChangeTransitions.JOB, from.name(), to.name());
        jobStates.put(jobId, to);
        reasons.add(reason);
        jobReasons.put(jobId, reason);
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
    public synchronized void pendingRules(String jobId, int batch, int count) {
        pendingRules.put(jobId + "/" + batch, count);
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

    @Override
    public synchronized ItemState item(String jobId, int seq) {
        return items.getOrDefault(jobId + "/" + seq, new ItemState(RuleStatus.PLANNED, "", null));
    }

    @Override
    public synchronized void takenBack(String sourceJobId, int seq, String note) {
        ItemState old = item(sourceJobId, seq);
        if (old.state() == RuleStatus.PROVEN) {
            items.put(sourceJobId + "/" + seq, new ItemState(RuleStatus.TAKEN_BACK, note, old.managerUid()));
        }
    }

    @Override
    public synchronized void setItem(String jobId, int seq, RuleStatus state, String note, String managerUid) {
        ItemState old = item(jobId, seq);
        if (!RuleChangeTransitions.writeItemAllowed(old.state().name(), state.name())) {
            throw new AssertionError("forbidden item transition " + old.state() + " -> " + state);
        }
        items.put(jobId + "/" + seq, new ItemState(state, note, managerUid == null ? old.managerUid() : managerUid));
    }

    @Override
    public synchronized void reused(String jobId, int seq, String note, String managerUid, String usedName) {
        setItem(jobId, seq, RuleStatus.SKIPPED, note, managerUid);
        usedNames.put(jobId + "/" + seq, usedName);
    }

    @Override
    public synchronized void fact(String jobId, String test, String fact, String value) {
        // The checks of the table of V474: no name, address or part of an answer fits them.
        if (!test.matches("T([1-9]|10)") || !fact.matches("[A-Z0-9_]{1,60}")
                || !value.matches("[A-Za-z0-9_ .,:=-]{0,80}")) {
            throw new AssertionError("not a rehearsal fact: " + test + " " + fact);
        }
        facts.putIfAbsent(jobId + " " + test + " " + fact, value);
    }

    @Override
    public synchronized int newRulesSince(String managerId, Instant since) {
        return newRulesBefore;
    }

    @Override
    public synchronized int dailyLimit(String managerId) {
        return dayLimit;
    }

    @Override
    public synchronized int jobLimit(String managerId) {
        return jobLimit;
    }

    @Override
    public synchronized Optional<RehearsalProof.Rehearsal> rehearsal(String jobId) {
        return jobs.values().stream().filter(job -> job.jobId().equals(jobId))
                .filter(job -> rehearsed.contains(job.managerDeviceId())).findFirst()
                .map(job -> {
                    Map<String, String> seen = new HashMap<>(rehearsalFacts);
                    seen.putIfAbsent("T7 LOCK_SEEN_BY_OTHERS", "LOCKED_BY_OTHER_SESSION");
                    return new RehearsalProof.Rehearsal(seen, rehearsalReused);
                });
    }

    /** The database refuses anything else (V466), so no scenario may rely on it. */
    private static void permitted(Map<String, Set<String>> table, String from, String to) {
        if (!RuleChangeTransitions.allowed(table, from, to)) {
            throw new AssertionError("forbidden transition " + from + " -> " + to);
        }
    }
}
