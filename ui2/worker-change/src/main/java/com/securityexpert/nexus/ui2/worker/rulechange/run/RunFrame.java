package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder;

/**
 * What both vendor runs share: the switch check, the ledger row before every changing request, the live lines, and the
 * beat of a long wait. One frame belongs to one job on one thread; only the beat runs beside it.
 *
 * <p>Names of device groups, rules and accounts go only into the typed {@code target} field of a live line, never into its
 * text, so the masked view can mask them: every {@code operation} and {@code text} passed here is a fixed wording with
 * numbers and code words.</p>
 */
public final class RunFrame {

    /** How often a commit is asked for, and how often the live view gets a line while it runs (at most 15 s apart). */
    public record Pace(Duration poll, Duration line) {
        public static final Pace CONTRACT = new Pace(Duration.ofSeconds(5), Duration.ofSeconds(10));
    }

    /** The lease is gone: another process may own the job, so nothing is sent and nothing is written. */
    static final class Abandoned extends RuntimeException {
        Abandoned() {
            super("lease lost", null, false, false);
        }
    }

    private final ApprovedJobs.ApprovedJob job;
    private final RuleChangeRequestGate gate;
    private final ChangeLedger ledger;
    private final RunStates states;
    private final RuleCopies copies;
    private final JobLiveRecorder live;
    private final BooleanSupplier leaseLost;
    private final BooleanSupplier cancelled;
    private final Pace pace;

    private volatile RuleChangeRequestGate.Scope scope;
    private ChangeLedger.Key pending;
    private Runnable intended;
    private Long row;
    private boolean lockHeld;
    private boolean unsettled;
    private boolean settling;
    private volatile boolean cleaning;
    private int round;

    RunFrame(ApprovedJobs.ApprovedJob job, RuleChangeRequestGate gate, ChangeLedger ledger, RunStates states,
            RuleCopies copies, JobLiveRecorder live, BooleanSupplier leaseLost, BooleanSupplier cancelled, Pace pace) {
        this.job = Objects.requireNonNull(job, "job");
        this.gate = Objects.requireNonNull(gate, "gate");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.states = Objects.requireNonNull(states, "states");
        this.copies = Objects.requireNonNull(copies, "copies");
        this.live = Objects.requireNonNull(live, "live");
        this.leaseLost = Objects.requireNonNull(leaseLost, "leaseLost");
        this.cancelled = Objects.requireNonNull(cancelled, "cancelled");
        this.pace = Objects.requireNonNull(pace, "pace");
    }

    public ApprovedJobs.ApprovedJob job() {
        return job;
    }

    public RunStates states() {
        return states;
    }

    public RuleCopies copies() {
        return copies;
    }

    public Pace pace() {
        return pace;
    }

    void target(String targetName) {
        scope = new RuleChangeRequestGate.Scope(job.vendor(), job.managerDeviceId(), targetName,
                job.credentialReferenceId());
    }

    RuleChangeRequestGate.Scope scope() {
        return scope;
    }

    /** Every switch of contract section 3, the lease and a cancellation, read afresh. */
    public boolean switchedOn() {
        if (cancelled.getAsBoolean()) {
            return (settling || cleaning) && gate.switchesRefusal(scope).isEmpty();
        }
        return !leaseLost.getAsBoolean() && gate.switchesRefusal(scope).isEmpty();
    }

    /** The result of the comparison, kept as the rule's note; the rule's state stays as it is. */
    public boolean compared(int batch, RuleCopies.RuleCopy copy, VendorDriver.Compared result) {
        RunStates.RuleStatus was = states.rule(job.jobId(), batch, copy.ruleUid());
        // Only a change this job may have sent can be proven by a read: a rule never written stays as it is.
        boolean proven = result == VendorDriver.Compared.WANTED_STATE && (was == RunStates.RuleStatus.INTENT
                || was == RunStates.RuleStatus.WRITTEN || was == RunStates.RuleStatus.UNCLEAR
                || was == RunStates.RuleStatus.PROVEN);
        states.setRule(job.jobId(), batch, copy.ruleUid(), proven ? RunStates.RuleStatus.PROVEN : was,
                "COMPARE_" + result.name());
        tell("compare the rule with what the job wanted and what it was", copy.ruleName(), result.name());
        return proven;
    }

    boolean cancelled() {
        return cancelled.getAsBoolean();
    }

    /**
     * Waits inside the run for a person's answer, at most {@code limit}: the job is {@code WAITING_FOR_PERSON} with
     * {@code code} while the run keeps its session and its lock, and is {@code RUNNING} again before anything else is
     * done, also when the wait is stopped. Nothing is sent while it waits. Empty: nobody answered in time.
     */
    public <T> Optional<T> awaitPerson(String code, Duration limit, String words, int rules,
            Supplier<Optional<T>> answer) {
        String before = states.reason(job.jobId());
        if (!states.moveJob(job.jobId(), RunStates.JobStatus.RUNNING, RunStates.JobStatus.WAITING_FOR_PERSON, code)) {
            throw RunStop.stopped("WAIT_NOT_STARTED");
        }
        states.notice(job.jobId(), RunStates.Notice.WAITING_FOR_PERSON, rules);
        Optional<T> given;
        try {
            given = polled(limit, words, answer);
        } catch (Abandoned lost) {
            // Another process may own the job: nothing is written.
            throw lost;
        } catch (RuntimeException stopped) {
            waitOver(before);
            throw stopped;
        }
        waitOver(before);
        return given;
    }

    private <T> Optional<T> polled(Duration limit, String words, Supplier<Optional<T>> answer) {
        long deadline = System.nanoTime() + limit.toNanos();
        try (Beat beat = beat(words)) {
            while (true) {
                leaseCheck();
                if (cancelled()) {
                    throw RunStop.stopped("CANCELLED");
                }
                Optional<T> given = answer.get();
                long left = deadline - System.nanoTime();
                if (given.isPresent() || left <= 0) {
                    return given;
                }
                try {
                    Thread.sleep(Math.max(1, Math.min(pace.poll().toMillis(), left / 1_000_000L)));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw RunStop.stopped("WAIT_INTERRUPTED");
                }
            }
        }
    }

    private void waitOver(String before) {
        states.moveJob(job.jobId(), RunStates.JobStatus.WAITING_FOR_PERSON, RunStates.JobStatus.RUNNING,
                before == null ? "" : before);
    }

    /** A cancelled engine job can be claimed by nobody else: its holder goes on to record what it had done. */
    public void leaseCheck() {
        if (leaseLost.getAsBoolean() && !cancelled.getAsBoolean()) {
            throw new Abandoned();
        }
    }

    /** Stops the run before the next request when a switch, the lease or a cancellation says so. */
    public void check() {
        leaseCheck();
        if (cancelled.getAsBoolean() && !settling) {
            throw RunStop.stopped("CANCELLED");
        }
        gate.switchesRefusal(scope).ifPresent(refusal -> {
            throw RunStop.stopped(refusal.name());
        });
    }

    // ---- requests -----------------------------------------------------------------------------------------------

    /** A request that changes nothing. */
    public <T> Reply<T> read(String operation, String target, Supplier<Reply<T>> call) {
        check();
        return spoken(operation, target, call);
    }

    /** A read that follows a commit already sent, or that looks at what a stopped run leaves behind: a switch turned off meanwhile does not stop it. */
    public <T> Reply<T> followUp(String operation, String target, Supplier<Reply<T>> call) {
        leaseCheck();
        return spoken(operation, target, call);
    }

    /**
     * A changing request. The vendor client calls {@link #journal} just before the request leaves; that writes the ledger
     * row for {@code key}, and this completes it with the answer. A switch that is off stops here, before any row.
     */
    public <T> Reply<T> change(ChangeLedger.Key key, String operation, String target, Supplier<Reply<T>> call,
            Function<T, String> detail) {
        check();
        return ledgered(key, operation, target, call, detail);
    }

    /**
     * A changing request of a job that writes new rules: {@code intent} marks its item right after the ledger row is
     * written and before the request leaves.
     */
    public <T> Reply<T> change(ChangeLedger.Key key, String operation, String target, Supplier<Reply<T>> call,
            Function<T, String> detail, Runnable intent) {
        check();
        intended = Objects.requireNonNull(intent, "intent");
        try {
            return ledgered(key, operation, target, call, detail);
        } finally {
            intended = null;
        }
    }

    /**
     * The one changing request a cancelled run still sends: the removal of what only this job's own session holds. Every
     * switch still stops it.
     */
    public <T> Reply<T> cleanup(ChangeLedger.Key key, String operation, String target, Supplier<Reply<T>> call,
            Function<T, String> detail) {
        leaseCheck();
        gate.switchesRefusal(scope).ifPresent(refusal -> {
            throw RunStop.stopped(refusal.name());
        });
        return cleaning(() -> ledgered(key, operation, target, call, detail));
    }

    /**
     * Runs the removal of what only this job made, with its reads and its proof: a vendor client that asks
     * {@link #switchedOn} itself lets these requests through a cancellation too. Every switch still stops them.
     */
    public <T> T cleaning(Supplier<T> removal) {
        boolean was = cleaning;
        cleaning = true;
        try {
            return removal.get();
        } finally {
            cleaning = was;
        }
    }

    private <T> Reply<T> ledgered(ChangeLedger.Key key, String operation, String target, Supplier<Reply<T>> call,
            Function<T, String> detail) {
        pending = key;
        row = null;
        try {
            Reply<T> reply = spoken(operation, target, call);
            if (row == null) {
                if (!(reply instanceof Reply.NotSent<T>)) {
                    throw new IllegalStateException("a changing request left without its ledger row");
                }
                return reply;
            }
            switch (reply) {
                case Reply.Accepted<T> accepted -> ledger.complete(row, ChangeLedger.Outcome.ACCEPTED,
                        detail.apply(accepted.value()));
                case Reply.Refused<T> refused -> {
                    ledger.complete(row, ChangeLedger.Outcome.REFUSED, refused.code());
                    if (!refused.text().isBlank()) {
                        live.note(RuleChangeLiveLines.refusal(key.ruleUid(), refused.text()));
                    }
                }
                case Reply.Unclear<T> unclear -> {
                    unsettled = true;
                    ledger.complete(row, ChangeLedger.Outcome.UNCLEAR, unclear.reason());
                }
                case Reply.NotSent<T> notSent -> ledger.complete(row, ChangeLedger.Outcome.NOT_SENT, notSent.reason());
            }
            return reply;
        } finally {
            pending = null;
            row = null;
        }
    }

    /**
     * The driver's word that a read proved what the last unanswered request did. Until then every stop of the run, also
     * a cancellation or a switch, ends {@code UNCLEAR}.
     */
    public void settled() {
        unsettled = false;
    }

    boolean unsettled() {
        return unsettled;
    }

    /** After a restart: reads go out also when the engine job is cancelled; nothing that changes is sent. */
    void settling() {
        settling = true;
    }

    /** No row, no request: throws when no changing request was announced. */
    public void journal(String requestSha256) {
        if (pending == null || row != null) {
            throw new IllegalStateException("no ledger row may be written for this request");
        }
        try {
            row = ledger.intent(pending, requestSha256);
        } catch (RuntimeException unwritten) {
            throw RunStop.stopped("LEDGER_ROW_NOT_WRITTEN");
        }
        if (intended != null) {
            intended.run();
        } else if (!pending.ruleUid().isEmpty() && !pending.takeBack()
                && states.rule(job.jobId(), pending.batch(), pending.ruleUid()) == RunStates.RuleStatus.PLANNED) {
            states.setRule(job.jobId(), pending.batch(), pending.ruleUid(), RunStates.RuleStatus.INTENT, "");
        }
    }

    private <T> Reply<T> spoken(String operation, String target, Supplier<Reply<T>> call) {
        live.sent(operation, target);
        long started = System.nanoTime();
        Reply<T> reply = call.get();
        String words = switch (reply) {
            case Reply.Accepted<T> accepted -> "accepted";
            case Reply.Refused<T> refused -> "refused by the manager, code " + refused.code();
            case Reply.Unclear<T> unclear -> "no clear answer: " + unclear.reason();
            case Reply.NotSent<T> notSent -> "not sent: " + notSent.reason();
        };
        live.answer(operation, target, words, -1, (System.nanoTime() - started) / 1_000_000L);
        return reply;
    }

    /** What the run found out about one thing, without a request: the name stays in {@code target}. */
    public void tell(String operation, String target, String outcome) {
        live.answer(operation, target, outcome, -1, 0);
    }

    public void note(String text) {
        live.note(text);
    }

    public void warning(String text) {
        live.warning(text);
    }

    /** A warning about somebody: the name stays in {@code target}, so the masked view can mask it. */
    public void warning(String text, String operation, String target) {
        live.warning(text, operation, target);
    }

    /** The code word the running job's state shows: what it waits for, or what it found. It stays {@code RUNNING}. */
    public void jobReason(String code) {
        states.moveJob(job.jobId(), RunStates.JobStatus.RUNNING, RunStates.JobStatus.RUNNING, code);
    }

    public String jobReason() {
        return states.reason(job.jobId());
    }

    /** Writes a line at once and then every {@link Pace#line()} until closed, also while a read blocks. */
    public Beat beat(String words) {
        ScheduledExecutorService ticker = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "rule-change-live-beat");
            thread.setDaemon(true);
            return thread;
        });
        long started = System.nanoTime();
        live.note(words);
        ticker.scheduleAtFixedRate(() -> live.note(words + ", "
                        + Duration.ofNanos(System.nanoTime() - started).toSeconds() + " s"),
                pace.line().toMillis(), pace.line().toMillis(), TimeUnit.MILLISECONDS);
        return ticker::shutdownNow;
    }

    public interface Beat extends AutoCloseable {
        @Override
        void close();
    }

    // ---- what the run holds -------------------------------------------------------------------------------------

    /** Whether this job's configuration lock may stand on the manager; a stop then waits for a person. */
    public void lockHeld(boolean held) {
        lockHeld = held;
    }

    boolean lockHeld() {
        return lockHeld;
    }

    void nextRound() {
        round = 1 + ledger.rows(job.jobId()).stream().mapToInt(r -> r.key().round()).max().orElse(0);
    }

    /** The round of the ledger keys is 0 as approved, the next free number after a person's decision. */
    public ChangeLedger.Key key(int batch, String ruleUid, ChangeLedger.Step step, boolean takeBack) {
        return new ChangeLedger.Key(job.jobId(), batch, ruleUid, step, takeBack, round);
    }

    public List<ChangeLedger.Row> rows(int batch) {
        return ledger.rows(job.jobId()).stream().filter(r -> r.key().batch() == batch).toList();
    }
}
