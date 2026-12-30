package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeJob;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLeftLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRunExecutor;
import com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder;

/**
 * The shared run of a rule change job: the batch loop, the decisions of a person, the restart and the end states. The
 * engine job stays {@code CLAIMED} while the run lasts, so a job whose process died is queued again and claimed anew; the
 * stored job state {@code RUNNING} then says it is a restart, which only reads.
 *
 * <p>{@code ui2-change} joins it with the database job records, ledger and copies only.</p>
 */
public final class RuleChangeRun implements RuleChangeRunExecutor {

    static final String ACTION_ID = "rule_change_run";
    private static final String ACTOR = "system:worker";
    private static final Logger LOG = Logger.getLogger(RuleChangeRun.class.getName());
    private static final Pattern CODE_WORD = Pattern.compile("[A-Z][A-Z0-9_]*");
    /** The codes with which a take back run waits without having begun to take anything back. */
    private static final Set<String> NOTHING_BEGUN = Set.of("NOTHING_TO_TAKE_BACK", "NO_DECISION");

    private final JobLeaseRepository leases;
    private final RuleChangeRequestGate gate;
    private final ApprovedJobs jobs;
    private final ChangeLedger ledger;
    private final RuleCopies copies;
    private final RunStates states;
    private final Map<RuleChangeVendor, VendorDriver> drivers;
    private final Function<String, JobLiveRecorder.Sink> live;
    private final RunFrame.Pace pace;
    private final Set<String> lookedAt = new HashSet<>();

    public RuleChangeRun(JobLeaseRepository leases, RuleChangeRequestGate gate, ApprovedJobs jobs, ChangeLedger ledger,
            RuleCopies copies, RunStates states, List<VendorDriver> drivers, Function<String, JobLiveRecorder.Sink> live,
            RunFrame.Pace pace) {
        this.leases = Objects.requireNonNull(leases, "leases");
        this.gate = Objects.requireNonNull(gate, "gate");
        this.jobs = Objects.requireNonNull(jobs, "jobs");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.copies = Objects.requireNonNull(copies, "copies");
        this.states = Objects.requireNonNull(states, "states");
        this.drivers = drivers.stream().collect(Collectors.toMap(VendorDriver::vendor, Function.identity()));
        this.live = Objects.requireNonNull(live, "live");
        this.pace = Objects.requireNonNull(pace, "pace");
    }

    @Override
    public void execute(ClaimedJob claimed, BooleanSupplier leaseLost) {
        Optional<ApprovedJobs.ApprovedJob> approved = jobs.approved(claimed.jobId());
        if (approved.isEmpty()) {
            jobs.giveBack(claimed.jobId());
            reject(claimed, "RULE_CHANGE_NOT_APPROVED");
            return;
        }
        ApprovedJobs.ApprovedJob job = approved.get();
        VendorDriver driver = drivers.get(job.vendor());
        if (driver == null) {
            reject(claimed, RuleChangeRefusal.RULE_CHANGE_RUN_NOT_BUILT.name());
            return;
        }
        JobLiveRecorder recorder = JobLiveRecorder.forItems(live.apply(claimed.jobId()),
                job.batches().stream().mapToInt(batch -> batch.rules().size()).sum());
        RunFrame frame = new RunFrame(job, gate, ledger, states, copies, recorder, leaseLost,
                () -> leases.cancellationRequested(claimed.jobId(), claimed.leaseEpoch())
                        || leases.cancelledByRequest(claimed.jobId(), claimed.leaseEpoch())
                        || states.job(job.jobId()) != RunStates.JobStatus.UNCLEAR
                                && states.cancelRequested(job.jobId()), pace);
        try {
            if (jobs.releasesLock(claimed.jobId())) {
                releaseLeftLock(claimed, frame, driver);
                return;
            }
            switch (states.job(job.jobId())) {
                case APPROVED -> {
                    if (!ledger.rows(job.jobId()).isEmpty()) {
                        move(job, RunStates.JobStatus.APPROVED, RunStates.JobStatus.RUNNING, "RESTART");
                        restart(frame, driver.open(frame));
                    } else if (move(job, RunStates.JobStatus.APPROVED, RunStates.JobStatus.RUNNING, "STARTED")) {
                        start(frame, driver);
                    }
                }
                case RUNNING -> restart(frame, driver.open(frame));
                case WAITING_FOR_PERSON -> {
                    // The run that asked about a validation warning died: its session is gone, so this is a restart.
                    if (!asksInsideTheRun(job.jobId())) {
                        decided(frame, driver);
                    } else if (move(job, RunStates.JobStatus.WAITING_FOR_PERSON, RunStates.JobStatus.RUNNING,
                            "RESTART")) {
                        restart(frame, driver.open(frame));
                    }
                }
                // STOPPED: only the comparison of a settled job is answered by ApprovedJobs.
                case UNCLEAR, STOPPED -> {
                    compare(claimed, frame, driver);
                    return;
                }
                default -> recorder.note("nothing to run in this state");
            }
        } catch (RunFrame.Abandoned lost) {
            return;
        }
        finish(claimed, job, states.job(job.jobId()));
    }

    /**
     * A cancellation ends the engine job at once (and the reconciler does it for a lost one), so a run whose process died
     * meanwhile is never claimed again. Such a job still says {@code RUNNING}: it is settled here as after a restart, by
     * reading only. Each job is looked at once per process.
     */
    @Override
    public void settleCancelled() {
        for (ClaimedJob claimed : leases.findCancelledAfterClaim(RuleChangeJob.CAPABILITIES)) {
            if (lookedAt.contains(claimed.jobId())) {
                continue;
            }
            Optional<ApprovedJobs.ApprovedJob> job = jobs.approved(claimed.jobId());
            if (job.isPresent() && (states.job(job.get().jobId()) == RunStates.JobStatus.RUNNING
                    || states.job(job.get().jobId()) == RunStates.JobStatus.WAITING_FOR_PERSON
                            && asksInsideTheRun(job.get().jobId()))) {
                execute(claimed, () -> false);
            }
            lookedAt.add(claimed.jobId());
        }
    }

    /**
     * A process that died between the two engine state changes of {@link #finish} (or of a comparison) leaves its engine job
     * {@code EXECUTING}: no one claims it again, it keeps a place among the running jobs, and the job page takes a
     * decision's run for one still on its way. It is ended here from the stored state alone, and only when the rule change
     * job has ended or waits for a person; the rule change job, its batches, ledger and lock stay as they are and nothing
     * is sent to a manager. A comparison is ended as failed, because whether all of it was stored is not known.
     */
    @Override
    public void settleLeftExecuting() {
        for (RunStates.LeftExecuting left : states.leftExecuting()) {
            Ending end = switch (left.job()) {
                case DONE, WAITING_FOR_PERSON, UNCLEAR, STOPPED, CANCELLED ->
                        ending(left.job(), left.reason(), left.takeBack());
                case DRAFT, CHECKED, APPROVED, RUNNING -> null;
            };
            if (end == null) {
                continue;
            }
            // An executing engine job is ended as failed, not as cancelled, as before.
            boolean failed = left.comparison() || end.state() == JobState.CANCELLED;
            states.endLeftExecuting(left, (failed ? JobState.FAILED : end.state()).name(),
                    left.comparison() ? "COMPARE_END_NOT_STORED" : end.reason());
        }
    }

    private boolean asksInsideTheRun(String jobId) {
        return RuleChangeTransitions.WAITING_FOR_VALIDATION_ANSWER.equals(states.reason(jobId));
    }

    // ---- the ways into a run ------------------------------------------------------------------------------------

    private void start(RunFrame frame, VendorDriver driver) {
        ApprovedJobs.ApprovedJob job = frame.job();
        states.notice(job.jobId(), RunStates.Notice.STARTED, count(job));
        VendorDriver.VendorRun run = driver.open(frame);
        guarded(frame, () -> {
            for (ApprovedJobs.ApprovedBatch batch : job.batches()) {
                frame.target(batch.targetName());
                for (RuleChangeRequestLine line : driver.lines(job)) {
                    gate.admit(frame.scope(), line).ifPresent(refusal -> {
                        throw RunStop.stopped(refusal.name());
                    });
                }
            }
            forward(frame, run);
        });
    }

    private void forward(RunFrame frame, VendorDriver.VendorRun run) {
        ApprovedJobs.ApprovedJob job = frame.job();
        for (int i = 0; i < job.batches().size(); i++) {
            ApprovedJobs.ApprovedBatch batch = job.batches().get(i);
            if (states.batch(job.jobId(), batch.number()) == RunStates.BatchStatus.DONE) {
                continue;
            }
            frame.target(batch.targetName());
            frame.check();
            frame.note("batch " + batch.number() + " of " + job.batches().size() + ", "
                    + job.orderedRules().orElse(batch.rules().size()) + " rules");
            run.run(batch);
            done(frame, batch);
            if (job.settings().pauseAfterBatch() && i + 1 < job.batches().size()) {
                end(job, RunStates.JobStatus.WAITING_FOR_PERSON, "BATCH_PAUSE");
                return;
            }
        }
        boolean unclear = job.batches().stream().anyMatch(batch -> batch.rules().stream().anyMatch(rule ->
                states.rule(job.jobId(), batch.number(), rule.uid()) == RunStates.RuleStatus.UNCLEAR));
        end(job, unclear ? RunStates.JobStatus.UNCLEAR : RunStates.JobStatus.DONE,
                unclear ? "RULE_UNCLEAR" : run.doneReason());
    }

    /** A batch the vendor run proved: whatever was never written in it is named as skipped. */
    private void done(RunFrame frame, ApprovedJobs.ApprovedBatch batch) {
        String jobId = frame.job().jobId();
        for (ApprovedJobs.ApprovedRule rule : batch.rules()) {
            if (states.rule(jobId, batch.number(), rule.uid()) == RunStates.RuleStatus.PLANNED) {
                states.setRule(jobId, batch.number(), rule.uid(), RunStates.RuleStatus.SKIPPED, "NOT_WRITTEN");
            }
        }
        states.setBatch(jobId, batch.number(), RunStates.BatchStatus.DONE);
        // A write job and its take back say at their end whether anything was published.
        if (frame.job().orderedRules().isEmpty()) {
            states.notice(jobId, RunStates.Notice.BATCH_COMMITTED, batch.rules().size());
        }
    }

    private void decided(RunFrame frame, VendorDriver driver) {
        ApprovedJobs.ApprovedJob job = frame.job();
        if (!move(job, RunStates.JobStatus.WAITING_FOR_PERSON, RunStates.JobStatus.RUNNING, "DECIDED")) {
            return;
        }
        Optional<ApprovedJobs.Decision> decision = jobs.takeDecision(job.jobId());
        if (decision.isEmpty()) {
            move(job, RunStates.JobStatus.RUNNING, RunStates.JobStatus.WAITING_FOR_PERSON, "NO_DECISION");
            return;
        }
        frame.nextRound();
        VendorDriver.VendorRun run = driver.open(frame);
        Optional<ApprovedJobs.ApprovedBatch> unfinished = job.batches().stream().filter(batch -> {
            RunStates.BatchStatus status = states.batch(job.jobId(), batch.number());
            return status != RunStates.BatchStatus.DONE && status != RunStates.BatchStatus.PLANNED;
        }).findFirst();
        guarded(frame, () -> {
            switch (decision.get()) {
                case CONTINUE -> {
                    if (unfinished.isPresent()) {
                        end(job, RunStates.JobStatus.WAITING_FOR_PERSON, "BATCH_NOT_FINISHED");
                        return;
                    }
                    release(frame, run);
                    forward(frame, run);
                }
                case COMMIT_AGAIN -> {
                    if (unfinished.isPresent()) {
                        frame.target(unfinished.get().targetName());
                        frame.lockHeld(true);
                        run.commitAgain(unfinished.get());
                        done(frame, unfinished.get());
                    }
                    release(frame, run);
                    forward(frame, run);
                }
                case COMMIT_ALL -> {
                    if (unfinished.isEmpty()) {
                        end(job, RunStates.JobStatus.WAITING_FOR_PERSON, "BATCH_NOT_FINISHED");
                        return;
                    }
                    frame.target(unfinished.get().targetName());
                    frame.lockHeld(true);
                    run.commitEverything(unfinished.get());
                    done(frame, unfinished.get());
                    release(frame, run);
                    forward(frame, run);
                }
                case COMPARE -> end(job, RunStates.JobStatus.WAITING_FOR_PERSON, "NOT_UNCLEAR");
                // The release of a lock is asked for ended jobs only and runs before this switch.
                case RELEASE_LOCK -> end(job, RunStates.JobStatus.WAITING_FOR_PERSON, "NOT_ENDED");
                case TAKE_BACK -> {
                    if (unfinished.isEmpty()) {
                        end(job, RunStates.JobStatus.WAITING_FOR_PERSON, "NOTHING_TO_TAKE_BACK");
                        return;
                    }
                    frame.target(unfinished.get().targetName());
                    frame.lockHeld(true);
                    run.takeBack(unfinished.get());
                    states.setBatch(job.jobId(), unfinished.get().number(), RunStates.BatchStatus.STOPPED);
                    end(job, RunStates.JobStatus.STOPPED, "TAKEN_BACK");
                }
            }
        });
    }

    /**
     * Contract section 4: the comparison a person asks for before settling an {@code UNCLEAR} job, or again for a settled
     * one. Reads only; the job and its batches stay as they are, and only the engine job ends. A rule the job may have
     * changed and that is seen in the wanted state becomes proven; every other rule keeps its state.
     */
    private void compare(ClaimedJob claimed, RunFrame frame, VendorDriver driver) {
        ApprovedJobs.ApprovedJob job = frame.job();
        if (!jobs.takeDecision(job.jobId()).equals(Optional.of(ApprovedJobs.Decision.COMPARE))) {
            reject(claimed, "NO_COMPARISON_ASKED");
            return;
        }
        frame.note("comparison with the manager: reading only, nothing that changes is sent");
        boolean complete = true;
        VendorDriver.VendorRun run = driver.open(frame);
        for (ApprovedJobs.ApprovedBatch batch : job.batches()) {
            if (copies.read(job.jobId(), batch.number()).isEmpty()) {
                continue;
            }
            frame.target(batch.targetName());
            try {
                run.compare(batch);
            } catch (RunFrame.Abandoned lost) {
                return;
            } catch (RuntimeException unread) {
                // No text of an unexpected cause: it may quote what a manager answered.
                frame.note("batch " + batch.number() + " could not be compared"
                        + (unread instanceof RunStop stop ? ": " + stop.reason() : ""));
                complete = false;
            }
        }
        endBeside(claimed, complete, complete ? "COMPARED" : "COMPARE_INCOMPLETE");
    }

    /**
     * Contract section 6.1: the release a person asked for of the lock an ended job left. The job and its batches stay as
     * they are; the ledger gets the removal's row and only the engine job ends. The decision is taken before anything is
     * sent, so a run claimed again never sends a second removal.
     */
    private void releaseLeftLock(ClaimedJob claimed, RunFrame frame, VendorDriver driver) {
        ApprovedJobs.ApprovedJob job = frame.job();
        if (!jobs.takeDecision(job.jobId()).equals(Optional.of(ApprovedJobs.Decision.RELEASE_LOCK))) {
            reject(claimed, "NO_RELEASE_ASKED");
            return;
        }
        frame.note("release of this job's configuration lock: nothing but the removal of that lock is sent, "
                + "no rule is touched and nothing is committed");
        List<Integer> left = RuleChangeLeftLock.batches(job.batches().stream().collect(Collectors.toMap(
                        ApprovedJobs.ApprovedBatch::number, ApprovedJobs.ApprovedBatch::targetName)),
                ledger.rows(job.jobId()).stream().map(row -> new RuleChangeLeftLock.Entry(row.key().batch(),
                        row.key().step().name(), row.outcome().map(Enum::name).orElse(null))).toList());
        boolean released = true;
        if (left.isEmpty()) {
            frame.note("the ledger shows no lock of this job that could still stand: nothing was sent");
        } else if (states.anotherJobAtWork(job.jobId())) {
            frame.note("not released: another rule change job of this manager is running or waiting and the removal "
                    + "could take its lock away; nothing was sent");
            released = false;
        } else {
            frame.nextRound();
            VendorDriver.VendorRun run = driver.open(frame);
            for (ApprovedJobs.ApprovedBatch batch : job.batches()) {
                if (!left.contains(batch.number())) {
                    continue;
                }
                frame.target(batch.targetName());
                try {
                    released &= run.releaseLeftLock(batch);
                } catch (RunFrame.Abandoned lost) {
                    throw lost;
                } catch (RuntimeException failed) {
                    // No text of an unexpected cause: it may quote what a manager answered.
                    frame.note("not released" + (failed instanceof RunStop stop ? ": " + stop.reason() : "")
                            + "; the lock may still stand");
                    released = false;
                }
            }
        }
        endBeside(claimed, released, released ? "LOCK_RELEASE_DONE" : "LOCK_NOT_RELEASED");
    }

    /** Ends an engine job that ran beside the rule change job and leaves the job's own state as it is. */
    private void endBeside(ClaimedJob claimed, boolean complete, String reason) {
        if (leases.transitionState(claimed.jobId(), claimed.leaseEpoch(), JobState.CLAIMED, JobState.EXECUTING, ACTOR,
                ACTION_ID)) {
            leases.transitionState(claimed.jobId(), claimed.leaseEpoch(), JobState.EXECUTING,
                    complete ? JobState.COMPLETED : JobState.FAILED, ACTOR, ACTION_ID, reason);
        }
    }

    private void release(RunFrame frame, VendorDriver.VendorRun run) {
        for (ApprovedJobs.ApprovedBatch batch : frame.job().batches()) {
            if (states.batch(frame.job().jobId(), batch.number()) == RunStates.BatchStatus.DONE) {
                frame.target(batch.targetName());
                run.releaseLock(batch);
            }
        }
    }

    /** Contract section 6.3: reads, shows and waits; never a changing request, never {@code DONE}. */
    private void restart(RunFrame frame, VendorDriver.VendorRun run) {
        ApprovedJobs.ApprovedJob job = frame.job();
        frame.note("restart after an interrupted run: reading only, nothing that changes is sent");
        frame.settling();
        guarded(frame, () -> {
            boolean proven = true;
            for (ApprovedJobs.ApprovedBatch batch : job.batches()) {
                if (frame.rows(batch.number()).isEmpty()) {
                    if (states.batch(job.jobId(), batch.number()) != RunStates.BatchStatus.DONE) {
                        states.setBatch(job.jobId(), batch.number(), RunStates.BatchStatus.PLANNED);
                    }
                    continue;
                }
                frame.target(batch.targetName());
                try {
                    proven &= run.inspect(batch);
                } catch (RunStop stop) {
                    frame.note("the state of batch " + batch.number() + " could not be read: " + stop.reason());
                    states.setBatch(job.jobId(), batch.number(), RunStates.BatchStatus.UNCLEAR);
                    proven = false;
                }
            }
            // A cancelled job with a sent request that has no answer is never CANCELLED (contract section 4).
            boolean unanswered = frame.cancelled()
                    && ledger.rows(job.jobId()).stream().anyMatch(row -> row.outcome().isEmpty());
            boolean clear = proven && !unanswered;
            RunStates.JobStatus to = run.endAfterRestart(clear).orElseGet(() -> !clear ? RunStates.JobStatus.UNCLEAR
                    : frame.cancelled() && !frame.lockHeld() ? RunStates.JobStatus.CANCELLED
                            : RunStates.JobStatus.WAITING_FOR_PERSON);
            end(job, to, to == RunStates.JobStatus.DONE ? run.doneReason() : "RESTART");
        });
    }

    // ---- ends ---------------------------------------------------------------------------------------------------

    private void guarded(RunFrame frame, Runnable body) {
        try {
            body.run();
        } catch (RunStop stop) {
            stopped(frame, stop);
        } catch (RunFrame.Abandoned lost) {
            throw lost;
        } catch (RuntimeException unexpected) {
            // No text of the cause: it may quote what a manager answered.
            LOG.warning("rule_change_run_failed: " + unexpected.getClass().getSimpleName());
            stopped(frame, RunStop.unclear("RUN_FAILED"));
        }
    }

    private void stopped(RunFrame frame, RunStop stop) {
        ApprovedJobs.ApprovedJob job = frame.job();
        frame.warning("stopped: " + stop.reason());
        boolean unclear = stop.unclear() || frame.unsettled();
        for (ApprovedJobs.ApprovedBatch batch : job.batches()) {
            RunStates.BatchStatus status = states.batch(job.jobId(), batch.number());
            if (status != RunStates.BatchStatus.DONE && status != RunStates.BatchStatus.PLANNED) {
                states.setBatch(job.jobId(), batch.number(),
                        unclear ? RunStates.BatchStatus.UNCLEAR : RunStates.BatchStatus.STOPPED);
            }
        }
        if (unclear) {
            end(job, RunStates.JobStatus.UNCLEAR, stop.reason());
        } else if (frame.lockHeld()) {
            end(job, RunStates.JobStatus.WAITING_FOR_PERSON, stop.reason());
        } else {
            end(job, frame.cancelled() ? RunStates.JobStatus.CANCELLED : RunStates.JobStatus.STOPPED, stop.reason());
        }
    }

    private void end(ApprovedJobs.ApprovedJob job, RunStates.JobStatus to, String reason) {
        if (move(job, RunStates.JobStatus.RUNNING, to, reason)) {
            RunStates.Notice notice = switch (to) {
                case WAITING_FOR_PERSON -> RunStates.Notice.WAITING_FOR_PERSON;
                case STOPPED, UNCLEAR, CANCELLED -> RunStates.Notice.STOPPED_OR_UNCLEAR;
                default -> RunStates.Notice.FINISHED;
            };
            states.notice(job.jobId(), notice, count(job));
        }
    }

    private boolean move(ApprovedJobs.ApprovedJob job, RunStates.JobStatus from, RunStates.JobStatus to, String reason) {
        return states.moveJob(job.jobId(), from, to, reason);
    }

    private static int count(ApprovedJobs.ApprovedJob job) {
        return job.orderedRules()
                .orElseGet(() -> job.batches().stream().mapToInt(batch -> batch.rules().size()).sum());
    }

    private void reject(ClaimedJob claimed, String reason) {
        leases.transitionState(claimed.jobId(), claimed.leaseEpoch(), JobState.CLAIMED, JobState.REJECTED, ACTOR,
                ACTION_ID, reason);
    }

    private void finish(ClaimedJob claimed, ApprovedJobs.ApprovedJob job, RunStates.JobStatus status) {
        Ending end = ending(status, states.reason(job.jobId()), states.takeBackRun(claimed.jobId()));
        if (end.state() == JobState.CANCELLED) {
            leases.transitionState(claimed.jobId(), claimed.leaseEpoch(), JobState.CLAIMED, JobState.CANCELLED, ACTOR,
                    ACTION_ID, end.reason());
            return;
        }
        if (leases.transitionState(claimed.jobId(), claimed.leaseEpoch(), JobState.CLAIMED, JobState.EXECUTING, ACTOR,
                ACTION_ID)) {
            leases.transitionState(claimed.jobId(), claimed.leaseEpoch(), JobState.EXECUTING, end.state(), ACTOR,
                    ACTION_ID, end.reason());
        }
    }

    /** How an engine job ends. */
    private record Ending(JobState state, String reason) {
    }

    /**
     * The engine job's end for the rule change job's stored state and code: the reason says why, as
     * {@code <state>:<code>}. A take back that took everything back is completed; one a person asked for that stopped
     * before its end is not, also where the rule change job waits for a person. An unclear end stays as it was.
     */
    private static Ending ending(RunStates.JobStatus status, String code, boolean takeBack) {
        return switch (status) {
            case DONE -> new Ending(JobState.COMPLETED, why(status.name(), code));
            case WAITING_FOR_PERSON -> takeBack && !NOTHING_BEGUN.contains(String.valueOf(code))
                    ? new Ending(JobState.FAILED, why(RunStates.JobStatus.STOPPED.name(), code))
                    : new Ending(JobState.COMPLETED, why(status.name(), code));
            case STOPPED -> "TAKEN_BACK".equals(code) ? new Ending(JobState.COMPLETED, code)
                    : new Ending(JobState.FAILED, why(status.name(), code));
            case CANCELLED -> new Ending(JobState.CANCELLED, why(status.name(), code));
            case UNCLEAR, RUNNING -> new Ending(JobState.OUTCOME_UNKNOWN, status.name());
            case DRAFT, CHECKED, APPROVED -> new Ending(JobState.FAILED, status.name());
        };
    }

    /** Only a code word goes behind the state: never a manager's text or a name. */
    private static String why(String state, String code) {
        return code != null && CODE_WORD.matcher(code).matches() ? state + ":" + code : state;
    }
}
