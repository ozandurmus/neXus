package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P1;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P2;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P3;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P4;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P5;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P6;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P7;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P8;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.P9;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.PanRuleWriting;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedRule;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.Reply;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStop;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * The Panorama batch of {@code RULE_CHANGE_JOBS_CONTRACT} 6.1, and its part of 6.3. A changing request is sent once; an
 * unclear answer is settled by a read. Before the first write a stop removes our lock again; after it the lock stays.
 *
 * <p>The job that writes new rules and the take back of a committed one are other runs ({@link PanWriteRun},
 * {@link PanTakeBackRun}); they take the lock and leave it as this one does.</p>
 *
 * <p>A listed lock is ours by its holder and the job's text; its place is compared only when it can be read (contract 6.1,
 * amendment of 2026-12-29 about the lock).</p>
 *
 * <p>A lock that stands in the way is waited for, never removed, inside the job's longest wait for a commit. A refused
 * commit of our changes only is followed by a commit of everything to Panorama only on a person's decision (contract 6.1,
 * amendment of 2026-12-29 about waiting and asking). Nothing is ever pushed to a firewall.</p>
 */
public final class PanRunDriver implements VendorDriver {

    private static final Logger LOG = Logger.getLogger(PanRunDriver.class.getName());
    /** A place written as a configuration path that names a device group. */
    private static final Pattern GROUP_PATH =
            Pattern.compile("device-group/entry\\[@name=(?:'([^']*)'|\"([^\"]*)\")]");
    /** The holders of a lock that are named one by one; the rest are counted. */
    private static final int HOLDERS_NAMED = 5;

    private final PanConnector connector;
    /** The records of a job that writes new rules; null: this driver opens no such job. */
    private final WriteRecords records;
    private final boolean realRunSwitchedOn;

    public PanRunDriver(PanConnector connector) {
        this(connector, null);
    }

    public PanRunDriver(PanConnector connector, WriteRecords records) {
        this(connector, records, PanRuleWriting.REAL_RUN_SWITCHED_ON);
    }

    PanRunDriver(PanConnector connector, WriteRecords records, boolean realRunSwitchedOn) {
        this.connector = Objects.requireNonNull(connector, "connector");
        this.records = records;
        this.realRunSwitchedOn = realRunSwitchedOn;
    }

    @Override
    public RuleChangeVendor vendor() {
        return RuleChangeVendor.PALO_ALTO;
    }

    @Override
    public List<RuleChangeRequestLine> lines(ApprovedJobs.Action action) {
        RuleChangeRequestLine write = switch (action) {
            case DISABLE -> P5;
            case ENABLE -> P6;
            case DELETE -> P7;
            case CREATE -> P8;
            case WRITE, TAKE_BACK -> throw new IllegalArgumentException(
                    "a job that writes new rules has its lines in its order");
        };
        return List.of(P1, P2, P3, P4, write, P9);
    }

    @Override
    public VendorRun open(RunFrame frame) {
        boolean takeBack = frame.job().action() == ApprovedJobs.Action.TAKE_BACK;
        if (frame.job().action() != ApprovedJobs.Action.WRITE && !takeBack) {
            return new Run(frame);
        }
        if (records == null) {
            throw new IllegalStateException("this driver has no records for a job that writes new rules");
        }
        if (takeBack) {
            return new PanTakeBackRun(new Run(frame), frame, records);
        }
        return new PanWriteRun(new Run(frame), frame, records, realRunSwitchedOn);
    }

    enum Commit {
        SUCCEEDED, FAILED, QUEUED, UNKNOWN
    }

    /** A lock that stands in the way of the job: a commit lock or a configuration lock, and its holder. */
    record Standing(boolean commit, String holder) {
    }

    final class Run implements VendorRun {

        private final RunFrame frame;
        private final ApprovedJobs.ApprovedJob job;
        private final ApprovedJobs.Action action;
        private final String jobId;
        private final String lockText;
        private PanRuleChangeClient client;
        private PanSession session;
        /** The lock of the batch under way was accepted, or listed after an unclear answer. */
        private boolean lockSet;
        /** The list showed the lock of the batch under way, so a later list can prove that it is gone. */
        private boolean lockRecognised;
        /** A read of the lock list after the removal showed our lock gone. */
        private boolean lockRemovalRead;

        private Run(RunFrame frame) {
            this.frame = frame;
            this.job = frame.job();
            this.action = job.action();
            this.jobId = job.jobId();
            this.lockText = "Overwatch rule change job " + jobId;
        }

        /** The client of the sign-in, for the runs of a job with an order. */
        PanRuleChangeClient client() {
            return client;
        }

        PanSession session() {
            return session;
        }

        /** Whether the lock of the batch under way was accepted or listed. */
        boolean lockRemovalRead() {
            return lockRemovalRead;
        }

        boolean lockSet() {
            return lockSet;
        }

        /** Before the lock of a batch: nothing is held yet. */
        void newBatch() {
            lockSet = false;
            lockRecognised = false;
            lockRemovalRead = false;
        }

        /** The next sign-in is a new one, as the proof after a commit needs. */
        void signInAgain() {
            session = null;
            signIn();
        }

        // ---- 6.1 ------------------------------------------------------------------------------------------------

        @Override
        public void run(ApprovedBatch batch) {
            String group = batch.targetName();
            signIn();
            checkBeforeLock(group);
            status(batch, BatchStatus.WRITING);
            newBatch();
            List<RuleCopies.RuleCopy> written;
            try {
                written = writeUnderLock(batch);
                if (written.isEmpty()) {
                    releaseOwnLock(batch);
                    return;
                }
            } catch (RunStop stop) {
                throw lockSet && nothingWritten(batch) ? abandonLock(batch, stop) : stop;
            } catch (RuntimeException unexpected) {
                frame.leaseCheck();
                if (!lockSet || !nothingWritten(batch)) {
                    throw unexpected;
                }
                // No text of the cause: it may quote what a manager answered.
                LOG.warning("rule_change_run_failed: " + unexpected.getClass().getSimpleName());
                throw abandonLock(batch, RunStop.unclear("RUN_FAILED"));
            }
            commitAndProve(batch, stored(batch), written, false);
        }

        /** Steps 2 to 5 up to the last write; the rules that are written, none when none was left or taken. */
        private List<RuleCopies.RuleCopy> writeUnderLock(ApprovedBatch batch) {
            String group = batch.targetName();
            lock(batch);
            Map<PanRulebase.Position, List<PanRule>> candidate = readAll(group, PanRuleChangeClient.View.CANDIDATE);
            Map<PanRulebase.Position, List<PanRule>> running = readAll(group, PanRuleChangeClient.View.RUNNING);
            sayPending(candidate, running);
            List<RuleCopies.RuleCopy> selected = select(batch, candidate);
            if (selected.isEmpty()) {
                frame.note("no rule of this batch is left to change");
                return selected;
            }
            store(batch, selected, candidate, running);
            write(batch, selected, names(candidate));
            return inState(batch, selected, RuleStatus.WRITTEN);
        }

        /** No rule request of the batch has changed anything, or may have. */
        private boolean nothingWritten(ApprovedBatch batch) {
            return batch.rules().stream().map(rule -> frame.states().rule(jobId, batch.number(), rule.uid()))
                    .noneMatch(status -> status == RuleStatus.INTENT || status == RuleStatus.WRITTEN
                            || status == RuleStatus.UNCLEAR);
        }

        @Override
        public void commitAgain(ApprovedBatch batch) {
            commitStanding(batch, false);
        }

        @Override
        public void commitEverything(ApprovedBatch batch) {
            commitStanding(batch, true);
        }

        /** A person's decision on a batch that is written and not committed. */
        private void commitStanding(ApprovedBatch batch, boolean everything) {
            signIn();
            Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, batch.number());
            List<RuleCopies.RuleCopy> written = stored
                    .map(s -> inState(batch, s.copies(), RuleStatus.WRITTEN)).orElse(List.of());
            if (written.isEmpty()) {
                releaseOwnLock(batch);
                skipUnwritten(batch);
                return;
            }
            requireOwnLock(batch, stored.get());
            commitAndProve(batch, stored.get(), written, everything);
        }

        @Override
        public void takeBack(ApprovedBatch batch) {
            signIn();
            Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, batch.number());
            List<RuleCopies.RuleCopy> written = stored
                    .map(s -> inState(batch, s.copies(), RuleStatus.WRITTEN)).orElse(List.of());
            if (!written.isEmpty()) {
                requireOwnLock(batch, stored.get());
                Set<String> present = names(readAll(batch.targetName(), PanRuleChangeClient.View.CANDIDATE));
                Map<String, String> lastInGap = new HashMap<>();
                for (RuleCopies.RuleCopy copy : ordered(written)) {
                    if (!writeRule(batch, copy, true, present, lastInGap)) {
                        throw RunStop.stopped("TAKE_BACK_REFUSED");
                    }
                    rule(batch, copy.ruleUid(), RuleStatus.TAKEN_BACK, "");
                }
            }
            if (stored.isPresent()) {
                List<RuleCopies.RuleCopy> back = inState(batch, stored.get().copies(), RuleStatus.TAKEN_BACK);
                Map<PanRulebase.Position, List<PanRule>> candidate =
                        readAll(batch.targetName(), PanRuleChangeClient.View.CANDIDATE);
                if (!proves(stored.get(), candidate, back, true)) {
                    throw RunStop.stopped("CANDIDATE_DIFFERS");
                }
                frame.note("the candidate is as it was before the batch");
            }
            releaseOwnLock(batch);
        }

        /** A state counts only when the candidate and the running rulebase both show it. */
        @Override
        public void compare(ApprovedBatch batch) {
            RuleCopies.Stored stored = stored(batch);
            signIn();
            List<Map<PanRulebase.Position, List<PanRule>>> views = new ArrayList<>();
            for (PanRuleChangeClient.View view : PanRuleChangeClient.View.values()) {
                views.add(readAll(batch.targetName(), view));
            }
            for (RuleCopies.RuleCopy copy : ordered(stored.copies())) {
                boolean wanted = views.stream().allMatch(view -> PanRuleState.done(action, false,
                        PanRuleState.find(view.get(position(copy.rulebase())), copy.ruleName()), copy,
                        wantedText(copy, false)));
                boolean earlier = views.stream().allMatch(view -> PanRuleState.done(action, true,
                        PanRuleState.find(view.get(position(copy.rulebase())), copy.ruleName()), copy,
                        wantedText(copy, true)));
                if (frame.compared(batch.number(), copy, wanted ? Compared.WANTED_STATE
                        : earlier ? Compared.EARLIER_STATE : Compared.NEITHER)) {
                    // The running view, as the run's own proof reads it.
                    provenContent(batch, copy, PanRuleState.find(views.get(
                            PanRuleChangeClient.View.RUNNING.ordinal()).get(position(copy.rulebase())), copy.ruleName()));
                }
            }
        }

        @Override
        public void releaseLock(ApprovedBatch batch) {
            signIn();
            releaseOwnLock(batch);
        }

        /**
         * 6.1, the lock an ended job left: a listed lock of this job is removed once; one the list does not show is removed
         * once all the same, as the removal takes only the signed-in account's lock of this device group. So it is not sent
         * while the list shows a lock of that account on the group with another text.
         */
        @Override
        public boolean releaseLeftLock(ApprovedBatch batch) {
            String group = batch.targetName();
            signIn();
            List<PanLock> before = locks(group, false);
            boolean listed = before.stream().anyMatch(lock -> own(lock, group));
            if (!listed && before.stream().anyMatch(lock -> otherText(lock) && covers(lock, group))) {
                frame.note("not released: the list shows a configuration lock of this job's account with another text on "
                        + "the device group and the removal would take that one away; nothing was sent");
                return false;
            }
            frame.note(listed ? "this job's lock is listed: the removal is sent once"
                    : "this job's lock is not in the list of configuration locks: the removal is sent once for the device "
                            + "group without the lock being listed");
            Reply<Void> reply = frame.change(key(batch, "", Step.LOCK_REMOVE, false), "remove our configuration lock",
                    group, () -> reply(client.removeConfigLock(session, group)), ignored -> "");
            if (reply instanceof Reply.NotSent<Void> notSent) {
                frame.note("not released: the removal was not sent (" + notSent.reason() + "); the lock may still stand");
                return false;
            }
            String answered = switch (reply) {
                case Reply.Accepted<Void> accepted -> "the manager accepted the removal";
                case Reply.Refused<Void> refused -> "the manager refused the removal, code " + refused.code();
                default -> "the removal had no clear answer";
            };
            Reply<List<PanLock>> read = frame.followUp("ask for configuration locks", "",
                    () -> shaped("configuration lock list", client.configLocks(session)));
            if (!(read instanceof Reply.Accepted<List<PanLock>> after)) {
                frame.note("unknown: " + answered + " and the lock list could not be read again; look at the manager");
                return false;
            }
            if (after.value().stream().anyMatch(lock -> own(lock, group))) {
                frame.note("still listed: " + answered + " and this job's lock is still in the list; look at the manager");
                return false;
            }
            if (reply instanceof Reply.Accepted<Void>) {
                lockRemovalRead = true;
                frame.note("released: " + answered + " and the list does not show the lock"
                        + (listed ? "" : " (it was not listed before the removal either)"));
                return true;
            }
            if (reply instanceof Reply.Refused<Void>) {
                frame.note("was not there: the list does not show this job's lock and " + answered
                        + "; if commits are still refused there, look at the manager");
                lockRemovalRead = listed;
                return listed;
            }
            if (listed) {
                lockRemovalRead = true;
                frame.settled();
                frame.note("released: " + answered + ", and the list showed the lock before and does not show it now");
                return true;
            }
            frame.note("unknown: " + answered + " and the lock was not listed before; look at the manager");
            return false;
        }

        /** A lock of the job's account that carries a text, and not the job's. */
        private boolean otherText(PanLock lock) {
            return lock.holder().equals(session.account())
                    && lock.comment().map(text -> !text.strip().equals(lockText)).orElse(false);
        }

        // ---- 6.3 ------------------------------------------------------------------------------------------------

        @Override
        public boolean inspect(ApprovedBatch batch) {
            String group = batch.targetName();
            List<ChangeLedger.Row> rows = frame.rows(batch.number());
            signIn();
            boolean listed = ownLockListed(group);
            frame.lockHeld(listed);
            frame.note(listed ? "our configuration lock is on the manager" : "our configuration lock is not on the manager");
            boolean proven = !(unanswered(rows, Step.LOCK_ADD) && !listed || unanswered(rows, Step.LOCK_REMOVE) && listed);
            if (frame.states().batch(jobId, batch.number()) == BatchStatus.DONE) {
                return proven;
            }
            Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, batch.number());
            Map<PanRulebase.Position, List<PanRule>> candidate = readAll(group, PanRuleChangeClient.View.CANDIDATE);
            for (ApprovedRule approved : batch.rules()) {
                List<ChangeLedger.Row> own = rows.stream().filter(r -> r.key().ruleUid().equals(approved.uid())).toList();
                if (!own.isEmpty()) {
                    proven &= inspectRule(batch, approved, own, stored.orElse(null), candidate);
                }
            }
            Optional<ChangeLedger.Row> commit = rows.stream().filter(r -> r.key().step() == Step.COMMIT)
                    .reduce((first, last) -> last);
            boolean committed = false;
            if (commit.isPresent() && stored.isPresent()) {
                List<RuleCopies.RuleCopy> written = inState(batch, stored.get().copies(), RuleStatus.WRITTEN);
                ChangeLedger.Outcome outcome = commit.get().outcome().orElse(ChangeLedger.Outcome.UNCLEAR);
                if (outcome == ChangeLedger.Outcome.ACCEPTED) {
                    Commit end = follow(group, new PanJobId(commit.get().detail()));
                    committed = end == Commit.SUCCEEDED && proveRunning(batch, stored.get(), written, candidate);
                    proven &= end == Commit.FAILED || committed;
                } else if (outcome == ChangeLedger.Outcome.UNCLEAR) {
                    committed = proveRunning(batch, stored.get(), written, candidate);
                    proven &= committed;
                }
            }
            if (committed) {
                skipUnwritten(batch);
                status(batch, BatchStatus.DONE);
            } else {
                status(batch, proven ? BatchStatus.STOPPED : BatchStatus.UNCLEAR);
            }
            return proven;
        }

        private boolean inspectRule(ApprovedBatch batch, ApprovedRule approved, List<ChangeLedger.Row> rows,
                RuleCopies.Stored stored, Map<PanRulebase.Position, List<PanRule>> candidate) {
            Optional<RuleCopies.RuleCopy> copy = stored == null ? Optional.empty()
                    : stored.copies().stream().filter(c -> c.ruleUid().equals(approved.uid())).findFirst();
            if (copy.isEmpty()) {
                rule(batch, approved.uid(), RuleStatus.UNCLEAR, "NO_STORED_COPY");
                return false;
            }
            boolean takeBack = rows.stream().anyMatch(r -> r.key().takeBack());
            List<ChangeLedger.Row> last = rows.stream().filter(r -> r.key().takeBack() == takeBack).toList();
            boolean unanswered = last.stream().anyMatch(PanRunDriver::unanswered);
            boolean accepted = last.stream()
                    .anyMatch(r -> r.outcome().equals(Optional.of(ChangeLedger.Outcome.ACCEPTED)));
            Optional<PanRule> now = PanRuleState.find(candidate.get(position(copy.get().rulebase())),
                    copy.get().ruleName());
            boolean wanted = PanRuleState.done(action, takeBack, now, copy.get(), wantedText(copy.get(), takeBack));
            // P8 is a set and a move: a rule set back but left elsewhere is not taken back.
            if (wanted && takeBack && PanRuleState.adds(action, true)) {
                wanted = PanRuleState.between(candidate.get(position(copy.get().rulebase())), copy.get());
            }
            RuleStatus status;
            if (wanted) {
                status = takeBack ? RuleStatus.TAKEN_BACK : RuleStatus.WRITTEN;
            } else if (unanswered) {
                status = RuleStatus.UNCLEAR;
            } else if (takeBack) {
                status = RuleStatus.WRITTEN;
            } else {
                status = accepted ? RuleStatus.WRITTEN
                        : last.stream().allMatch(r -> r.outcome().equals(Optional.of(ChangeLedger.Outcome.NOT_SENT)))
                                ? RuleStatus.PLANNED : RuleStatus.REFUSED;
            }
            rule(batch, approved.uid(), status, "RESTART");
            frame.tell("after the restart", approved.name(), status.name());
            return status != RuleStatus.UNCLEAR;
        }

        // ---- steps ----------------------------------------------------------------------------------------------

        void signIn() {
            if (session != null) {
                return;
            }
            PanConnector.Connection connection = connector.connect(job, frame::switchedOn);
            client = connection.client();
            client.journal(frame::journal);
            try {
                session = need(frame.read("sign in to Panorama", connection.account(),
                        () -> reply(client.signIn(connection.account(), connection.password()))));
            } finally {
                Arrays.fill(connection.password(), '\0');
            }
        }

        /**
         * Step 1. Pending changes are read and said and stop nothing: somebody always has uncommitted work on a manager
         * ({@code PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP}). A lock on the device group or on shared
         * is waited for.
         */
        void checkBeforeLock(String group) {
            Reply<Boolean> pending = frame.read("ask for pending changes", "",
                    () -> reply(client.pendingChanges(session)));
            if (pending instanceof Reply.NotSent<Boolean> notSent) {
                throw RunStop.stopped(notSent.reason());
            }
            frame.note("the manager says pending changes: " + (pending instanceof Reply.Accepted<Boolean> answer
                    ? answer.value() ? "yes" : "no" : "unknown"));
            if (pending instanceof Reply.Accepted<Boolean> answer && answer.value()) {
                frame.warning("the manager holds changes that are not committed. This job commits only the changes of its "
                        + "own account in the device group: the changes of other administrators do not go with it");
                frame.jobReason("PENDING_CHANGES_STAY");
            }
            waitWhileBlocked(() -> {
                List<Standing> commit = standing(locks(group, true), true, lock -> covers(lock, group));
                return commit.isEmpty() ? standing(locks(group, false), false, lock -> covers(lock, group)) : commit;
            });
        }

        private static List<Standing> standing(List<PanLock> listed, boolean commit, Predicate<PanLock> blocks) {
            return listed.stream().filter(blocks).map(lock -> new Standing(commit, lock.holder())).toList();
        }

        /**
         * Asks again at a calm interval while a lock stands in the way, at most the job's longest wait for a commit, and
         * then stops with what blocked it. The job stays {@code RUNNING}; its code says what it waits for and the job's
         * last change says since when. Nobody's lock is touched here.
         *
         * @param look one look at the manager; empty when nothing stands in the way
         */
        void waitWhileBlocked(Supplier<List<Standing>> look) {
            List<Standing> standing = look.get();
            if (standing.isEmpty()) {
                return;
            }
            String before = frame.jobReason();
            long deadline = System.nanoTime() + job.settings().commitWait().toNanos();
            long interval = frame.pace().line().multipliedBy(3).toNanos();
            Set<String> named = new HashSet<>();
            String code = "";
            RunFrame.Beat beat = null;
            try {
                while (!standing.isEmpty()) {
                    boolean commit = standing.get(0).commit();
                    String lock = commit ? "commit lock" : "configuration lock";
                    String waiting = commit ? "WAITING_FOR_COMMIT_LOCK" : "WAITING_FOR_CONFIG_LOCK";
                    sayHolders(standing, lock, named);
                    if (!waiting.equals(code)) {
                        code = waiting;
                        frame.jobReason(code);
                        if (beat != null) {
                            beat.close();
                        }
                        beat = frame.beat("waiting until the " + lock + " of another holder is gone, at most "
                                + job.settings().commitWait().toMinutes() + " minutes");
                    }
                    long left = deadline - System.nanoTime();
                    if (left <= 0) {
                        throw RunStop.stopped(commit ? "COMMIT_LOCK_STAYED" : "CONFIG_LOCK_STAYED");
                    }
                    sleep(Duration.ofNanos(Math.min(interval, left)), "WAIT_INTERRUPTED");
                    standing = look.get();
                }
            } finally {
                if (beat != null) {
                    beat.close();
                }
            }
            frame.note("no lock stands in the way any more: the job goes on");
            frame.jobReason(before == null ? "" : before);
        }

        /** Each holder once, the name only in the line's typed field, so the masked view masks it. */
        private void sayHolders(List<Standing> standing, String lock, Set<String> named) {
            List<String> holders = standing.stream().map(Standing::holder).distinct().toList();
            for (String holder : holders.stream().limit(HOLDERS_NAMED).toList()) {
                if (named.add(lock + "\n" + holder)) {
                    frame.warning(holder.equals(session.account())
                            ? "a " + lock + " of this job's account that is not this job's stands here: the job waits and "
                                    + "does not remove it"
                            : "another administrator holds a " + lock + " here: the job waits and never removes it",
                            RuleChangeLiveLines.LOCK_HOLDER, holder);
                }
            }
            if (holders.size() > HOLDERS_NAMED && named.add(lock + "\nmore")) {
                frame.warning("+" + (holders.size() - HOLDERS_NAMED) + " more holders of a " + lock + " here");
            }
        }

        private static void sleep(Duration time, String interruptedReason) {
            try {
                Thread.sleep(Math.max(1, time.toMillis()));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw RunStop.stopped(interruptedReason);
            }
        }

        /** Step 3: what of the group is not committed, in counts only. It stops nothing. */
        private void sayPending(Map<PanRulebase.Position, List<PanRule>> candidate,
                Map<PanRulebase.Position, List<PanRule>> running) {
            PanRuleState.Differences open = Arrays.stream(PanRulebase.Position.values())
                    .map(p -> PanRuleState.differences(PanRuleState.seen(running.get(p)),
                            PanRuleState.seen(candidate.get(p))))
                    .reduce(new PanRuleState.Differences(0, 0, 0, 0), PanRuleState.Differences::plus);
            if (open.total() > 0) {
                frame.note("not committed in this device group before the job: " + open.changed() + " rules changed, "
                        + open.added() + " added, " + open.removed() + " removed, " + open.moved()
                        + " moved; uncommitted work of this job's account in this group goes along with the commit");
            }
        }

        /** Step 2. */
        void lock(ApprovedBatch batch) {
            String group = batch.targetName();
            Reply<Void> reply = frame.change(key(batch, "", Step.LOCK_ADD, false), "add the configuration lock", group,
                    () -> reply(client.addConfigLock(session, group, lockText)), ignored -> "");
            switch (reply) {
                case Reply.Accepted<Void> accepted -> {
                    lockSet = true;
                    frame.lockHeld(true);
                }
                case Reply.Refused<Void> refused -> throw RunStop.stopped("LOCK_REFUSED");
                case Reply.NotSent<Void> notSent -> throw RunStop.stopped(notSent.reason());
                case Reply.Unclear<Void> unclear -> frame.lockHeld(true);
            }
            // One read of the configuration locks answers both questions of step 2: ours is listed, no foreign one
            // covers the group (speed note 2026-12-29; the commit locks are read right after, as before).
            List<PanLock> configLocks = locks(group, false);
            Optional<PanLock> ours = configLocks.stream().filter(lock -> own(lock, group)).findFirst();
            if (ours.isEmpty()) {
                sayListed(configLocks, group);
                throw RunStop.unclear("OUR_LOCK_NOT_LISTED");
            }
            lockSet = true;
            lockRecognised = true;
            frame.settled();
            if (!ours.get().location().map(at -> at.strip().equals(group)).orElse(false)) {
                frame.note((ours.get().location().isPresent()
                        ? "our lock is listed with its place in another form than the device group name"
                        : "our lock is listed without a place") + ": it is taken as ours by account and job text");
            }
            // The list read above answers the first look; a look after a wait reads it again and sees that ours stays.
            AtomicReference<List<PanLock>> read = new AtomicReference<>(configLocks);
            waitWhileBlocked(() -> {
                List<PanLock> now = read.getAndSet(null);
                if (now == null) {
                    now = locks(group, false);
                    if (now.stream().noneMatch(lock -> own(lock, group))) {
                        sayListed(now, group);
                        throw RunStop.unclear("OUR_LOCK_NOT_LISTED");
                    }
                }
                List<Standing> config = standing(now, false, lock -> covers(lock, group) && !own(lock, group));
                return config.isEmpty() ? otherCommitLocks(group) : config;
            });
        }

        List<Standing> otherCommitLocks(String group) {
            return standing(locks(group, true), true,
                    lock -> covers(lock, group) && !lock.holder().equals(session.account()));
        }

        /**
         * One line of what the list held when our lock was not found in it: counts, fixed words and element names, never a
         * value and never another person's name.
         */
        private void sayListed(List<PanLock> listed, String group) {
            List<PanLock> ofAccount = listed.stream().filter(lock -> lock.holder().equals(session.account())).toList();
            StringBuilder line = new StringBuilder("our lock is not in the list of configuration locks after the add: ")
                    .append(listed.size()).append(" listed, ").append(ofAccount.size()).append(" of our account");
            (ofAccount.isEmpty() ? listed : ofAccount).stream().findFirst().ifPresent(lock -> line
                    .append(ofAccount.isEmpty() ? "; first entry: " : "; first entry of our account: ")
                    .append(lock.location().map(at -> at.strip().equals(group) ? "place given, this device group"
                            : "shared".equalsIgnoreCase(at.strip()) ? "place given, shared"
                            : "place given, not this device group's name").orElse("no place given"))
                    .append(lock.comment().map(text -> text.strip().equals(lockText)
                            ? ", comment given, the job's text" : ", comment given, another text")
                            .orElse(", no comment given"))
                    .append(", ").append(lock.elements()));
            frame.note(line.toString());
        }

        /** Step 3, the comparison with the approval, and what step 4 stores of each rule that is left. */
        private List<RuleCopies.RuleCopy> select(ApprovedBatch batch,
                Map<PanRulebase.Position, List<PanRule>> candidate) {
            Set<String> listed = new HashSet<>();
            job.batches().stream().filter(b -> b.targetName().equals(batch.targetName()))
                    .forEach(b -> b.rules().forEach(r -> listed.add(r.rulebase() + "\n" + r.name())));
            List<RuleCopies.RuleCopy> selected = new ArrayList<>();
            for (ApprovedRule approved : batch.rules()) {
                if (!"pre".equals(approved.rulebase()) && !"post".equals(approved.rulebase())) {
                    skip(batch, approved, "UNKNOWN_RULEBASE");
                    continue;
                }
                List<PanRule> rules = candidate.get(position(approved.rulebase()));
                Optional<PanRule> now = PanRuleState.find(rules, approved.name());
                Optional<RuleCopies.RuleCopy> source = job.sourceJobId()
                        .flatMap(id -> frame.copies().copyOf(id, approved.uid()));
                if ((action == ApprovedJobs.Action.ENABLE || action == ApprovedJobs.Action.CREATE) && source.isEmpty()) {
                    skip(batch, approved, "NO_STORED_COPY");
                } else if (action == ApprovedJobs.Action.CREATE) {
                    if (now.isPresent()) {
                        skip(batch, approved, "NAME_IN_USE");
                    } else if (!PanRule.fromStoredCopy(source.get().content(), 0).comparisonDigest()
                            .equals(Optional.of(approved.contentDigest()))) {
                        skip(batch, approved, "STORED_COPY_DIFFERS");
                    } else {
                        selected.add(source.get());
                    }
                } else if (now.isEmpty()) {
                    skip(batch, approved, "NOT_FOUND");
                } else if (!now.get().uuid().equals(approved.uid())) {
                    skip(batch, approved, "NAME_HAS_ANOTHER_UUID");
                } else if (!now.get().comparisonDigest().equals(Optional.of(approved.contentDigest()))) {
                    skip(batch, approved, "CHANGED_SINCE_APPROVAL");
                } else {
                    selected.add(copy(approved, now.get(), rules, listed));
                }
            }
            return selected;
        }

        private RuleCopies.RuleCopy copy(ApprovedRule approved, PanRule now, List<PanRule> rules, Set<String> listed) {
            String above = null;
            String below = null;
            for (PanRule other : rules) {
                if (listed.contains(approved.rulebase() + "\n" + other.name())) {
                    continue;
                }
                if (other.order() < now.order()) {
                    above = other.name();
                } else if (below == null) {
                    below = other.name();
                }
            }
            return new RuleCopies.RuleCopy(approved.uid(), approved.name(), approved.rulebase(), now.order(), now.xml(),
                    PanRuleState.text(now, "description").orElse(null), above, below);
        }

        /** Step 4: no copy, no change. */
        private void store(ApprovedBatch batch, List<RuleCopies.RuleCopy> selected,
                Map<PanRulebase.Position, List<PanRule>> candidate, Map<PanRulebase.Position, List<PanRule>> running) {
            List<RuleCopies.Baseline> baselines = Arrays.stream(PanRulebase.Position.values())
                    .map(p -> new RuleCopies.Baseline(word(p), PanRuleState.seen(candidate.get(p)),
                            PanRuleState.seen(running.get(p))))
                    .toList();
            try {
                frame.copies().store(jobId, batch.number(), new RuleCopies.Stored(selected, baselines));
            } catch (RuntimeException unstored) {
                throw RunStop.stopped("RULE_COPY_NOT_STORED");
            }
            frame.note("copies of " + selected.size() + " rules stored");
        }

        /** Step 5, the writes. */
        private void write(ApprovedBatch batch, List<RuleCopies.RuleCopy> selected, Set<String> present) {
            Map<String, String> lastInGap = new HashMap<>();
            int refusedInARow = 0;
            for (RuleCopies.RuleCopy copy : ordered(selected)) {
                if (writeRule(batch, copy, false, present, lastInGap)) {
                    rule(batch, copy.ruleUid(), RuleStatus.WRITTEN, "");
                    refusedInARow = 0;
                } else {
                    rule(batch, copy.ruleUid(), RuleStatus.REFUSED, "REFUSED_BY_MANAGER");
                    if (++refusedInARow >= job.settings().failedInRowLimit()) {
                        throw RunStop.stopped("TOO_MANY_REFUSED_IN_A_ROW");
                    }
                }
            }
        }

        /** The requests for one rule; false when the manager refused the first one, so nothing of it was changed. */
        private boolean writeRule(ApprovedBatch batch, RuleCopies.RuleCopy copy, boolean takeBack, Set<String> present,
                Map<String, String> lastInGap) {
            PanRulebase rulebase = new PanRulebase(batch.targetName(), position(copy.rulebase()));
            PanRuleRef ref = new PanRuleRef(rulebase, copy.ruleName());
            if (PanRuleState.removes(action, takeBack)) {
                return send(batch, copy, takeBack, Step.RULE_DELETE, "delete the rule",
                        () -> client.deleteRule(session, ref), Optional::isEmpty);
            }
            if (PanRuleState.adds(action, takeBack)) {
                PanRule stored = PanRule.fromStoredCopy(copy.content(), copy.order());
                if (!send(batch, copy, takeBack, Step.RULE_CREATE, "create the rule from its copy",
                        () -> client.createRule(session, rulebase, stored),
                        now -> now.map(r -> r.contentDigest().equals(stored.contentDigest())).orElse(false))) {
                    return false;
                }
                move(batch, copy, takeBack, ref, present, lastInGap);
                return true;
            }
            boolean disable = (action == ApprovedJobs.Action.DISABLE) != takeBack;
            String wanted = wantedText(copy, takeBack);
            // What the rule has now, before this request.
            String current = takeBack ? wantedText(copy, false) : copy.oldText();
            // A description that does not fit is not sent; the rule keeps the one it has.
            Optional<String> description = Objects.equals(wanted, current) && disable
                    ? Optional.empty() : Optional.ofNullable(wanted);
            boolean sent = disable
                    ? send(batch, copy, takeBack, Step.RULE_DISABLE, "disable the rule",
                            () -> client.disableRule(session, ref, description),
                            now -> proves(now, copy, true, description))
                    : send(batch, copy, takeBack, Step.RULE_ENABLE, "enable the rule",
                            () -> client.enableRule(session, ref, description),
                            now -> proves(now, copy, false, description));
            if (sent && wanted == null && current != null
                    && !send(batch, copy, takeBack, Step.RULE_REMOVE_DESCRIPTION, "remove the description of the rule",
                            () -> client.removeDescription(session, ref),
                            now -> now.map(r -> PanRuleState.text(r, "description").isEmpty()).orElse(false))) {
                throw RunStop.stopped("DESCRIPTION_NOT_REMOVED");
            }
            return sent;
        }

        /** Whether one set of the state, and of the description when it was sent, is on the rule. */
        private static boolean proves(Optional<PanRule> now, RuleCopies.RuleCopy copy, boolean disabled,
                Optional<String> description) {
            return now.map(r -> r.uuid().equals(copy.ruleUid()) && PanRuleState.disabled(r) == disabled
                    && description.map(text -> PanRuleState.text(r, "description").equals(Optional.of(text)))
                            .orElse(true)).orElse(false);
        }

        /** The description an enable or a disable of this job leaves on the rule, or with {@code takeBack} the old one. */
        private String wantedText(RuleCopies.RuleCopy copy, boolean takeBack) {
            if (takeBack || action == ApprovedJobs.Action.DELETE || action == ApprovedJobs.Action.CREATE) {
                return copy.oldText();
            }
            if (action == ApprovedJobs.Action.DISABLE) {
                return PanRuleState.newDescription(job.settings().text(), copy.oldText()).orElse(copy.oldText());
            }
            return job.sourceJobId().flatMap(id -> frame.copies().copyOf(id, copy.ruleUid()))
                    .map(RuleCopies.RuleCopy::oldText).orElse(null);
        }

        /** One ledgered request about one rule; an unclear answer is settled by reading the rule. */
        private boolean send(ApprovedBatch batch, RuleCopies.RuleCopy copy, boolean takeBack, Step step,
                String operation, Supplier<PanResult<Void>> request, Function<Optional<PanRule>, Boolean> proof) {
            Reply<Void> reply = frame.change(key(batch, copy.ruleUid(), step, takeBack), operation, copy.ruleName(),
                    () -> reply(request.get()), ignored -> "");
            if (reply instanceof Reply.Accepted<Void>) {
                changed(batch, copy, takeBack);
                return true;
            }
            if (reply instanceof Reply.Refused<Void>) {
                return false;
            }
            if (reply instanceof Reply.NotSent<Void> notSent) {
                if (frame.states().rule(jobId, batch.number(), copy.ruleUid()) == RuleStatus.INTENT) {
                    rule(batch, copy.ruleUid(), RuleStatus.PLANNED, "NOT_SENT");
                }
                throw RunStop.stopped(notSent.reason());
            }
            PanRuleRef ref = new PanRuleRef(new PanRulebase(batch.targetName(), position(copy.rulebase())),
                    copy.ruleName());
            Reply<Optional<PanRule>> read = frame.read("read the rule to settle the answer", copy.ruleName(),
                    () -> reply(client.readRule(session, ref, PanRuleChangeClient.View.CANDIDATE)));
            if (read instanceof Reply.Accepted<Optional<PanRule>> now && proof.apply(now.value())) {
                frame.tell("the read proves the change", copy.ruleName(), "written");
                frame.settled();
                changed(batch, copy, takeBack);
                return true;
            }
            rule(batch, copy.ruleUid(), RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER");
            throw RunStop.unclear("RULE_WRITE_UNCLEAR");
        }

        /** From its first accepted request on the rule counts as written, whatever stops the run after that. */
        private void changed(ApprovedBatch batch, RuleCopies.RuleCopy copy, boolean takeBack) {
            if (!takeBack) {
                rule(batch, copy.ruleUid(), RuleStatus.WRITTEN, "");
            }
        }

        /**
         * P8's second request. Rules are created from top to bottom: each goes before the rule that stays below it, or else
         * after the one created before it, or after the rule that stays above; with neither it stays at the end.
         */
        private void move(ApprovedBatch batch, RuleCopies.RuleCopy copy, boolean takeBack, PanRuleRef ref,
                Set<String> present, Map<String, String> lastInGap) {
            String gap = copy.rulebase() + "\n" + copy.staysAbove() + "\n" + copy.staysBelow();
            PanRuleChangeClient.Where where = PanRuleChangeClient.Where.AFTER;
            String neighbour = lastInGap.getOrDefault(gap, copy.staysAbove());
            if (copy.staysBelow() != null && present.contains(copy.rulebase() + "\n" + copy.staysBelow())) {
                where = PanRuleChangeClient.Where.BEFORE;
                neighbour = copy.staysBelow();
            } else if (!lastInGap.containsKey(gap) && !present.contains(copy.rulebase() + "\n" + neighbour)) {
                neighbour = null;
            }
            lastInGap.put(gap, copy.ruleName());
            if (neighbour == null) {
                return;
            }
            PanRuleChangeClient.Where to = where;
            String other = neighbour;
            Reply<Void> reply = frame.change(key(batch, copy.ruleUid(), Step.RULE_MOVE, takeBack),
                    "move the rule to its place", copy.ruleName(),
                    () -> reply(client.moveRule(session, ref, to, other)), ignored -> "");
            if (reply instanceof Reply.Accepted<Void>) {
                return;
            }
            if (reply instanceof Reply.Unclear<Void>) {
                List<String> order = readAll(batch.targetName(), PanRuleChangeClient.View.CANDIDATE)
                        .get(position(copy.rulebase())).stream().map(PanRule::name).toList();
                int at = order.indexOf(copy.ruleName());
                int of = order.indexOf(other);
                if (at >= 0 && of >= 0 && at == (to == PanRuleChangeClient.Where.BEFORE ? of - 1 : of + 1)) {
                    frame.tell("the read proves the move", copy.ruleName(), "at its place");
                    frame.settled();
                    return;
                }
                rule(batch, copy.ruleUid(), RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER");
                throw RunStop.unclear("RULE_MOVE_UNCLEAR");
            }
            // The rule exists now; only its place is open. It stays WRITTEN, also in a take back: that is not done.
            rule(batch, copy.ruleUid(), RuleStatus.WRITTEN, "NOT_AT_ITS_PLACE");
            throw RunStop.stopped(reply instanceof Reply.NotSent<Void> notSent ? notSent.reason() : "MOVE_REFUSED");
        }

        /**
         * Steps 5 (the proof), 6 and 7. A commit lock of another holder is waited for first. The commit of everything is
         * sent only on a person's decision and goes to Panorama only.
         */
        private void commitAndProve(ApprovedBatch batch, RuleCopies.Stored stored, List<RuleCopies.RuleCopy> written,
                boolean everything) {
            String group = batch.targetName();
            waitWhileBlocked(() -> otherCommitLocks(group));
            status(batch, BatchStatus.PROVING_CANDIDATE);
            Map<PanRulebase.Position, List<PanRule>> candidate = readAll(group, PanRuleChangeClient.View.CANDIDATE);
            if (!proves(stored, candidate, written, false)) {
                throw RunStop.stopped("CANDIDATE_DIFFERS");
            }
            frame.note("candidate proven: " + written.size() + " rules as wanted, nothing else differs");
            status(batch, BatchStatus.COMMITTING);
            if (everything) {
                frame.warning("committing everything to the manager, as decided: changes of other administrators go "
                        + "with it; nothing is pushed to a firewall");
            }
            Reply<PanJobId> reply = frame.change(key(batch, "", Step.COMMIT, false),
                    everything ? "commit everything to the manager" : "commit our changes of one device group", group,
                    () -> reply(everything ? client.commitEverything(session) : client.commitPartial(session, group)),
                    PanJobId::value);
            PanJobId commit = switch (reply) {
                case Reply.Accepted<PanJobId> accepted -> accepted.value();
                case Reply.Refused<PanJobId> refused -> throw refusedCommit(batch, stored, everything);
                case Reply.NotSent<PanJobId> notSent -> throw RunStop.stopped(notSent.reason());
                case Reply.Unclear<PanJobId> unclear -> {
                    unclear(batch, written);
                    throw RunStop.unclear("COMMIT_UNCLEAR");
                }
            };
            switch (follow(group, commit)) {
                case FAILED -> throw RunStop.stopped("COMMIT_FAILED");
                case QUEUED -> {
                    unclear(batch, written);
                    throw RunStop.unclear("COMMIT_STILL_QUEUED");
                }
                case UNKNOWN -> {
                    unclear(batch, written);
                    throw RunStop.unclear("COMMIT_END_NOT_SEEN");
                }
                case SUCCEEDED -> {
                    if (!proveRunning(batch, stored, written, candidate)) {
                        throw RunStop.unclear("RUNNING_DIFFERS");
                    }
                }
            }
            skipUnwritten(batch);
            status(batch, BatchStatus.DONE);
            releaseOwnLock(batch);
        }

        /**
         * A refused commit of our changes only asks for a person: the commit of everything may solve it, unless another
         * holder's commit lock stands now. The count is of this device group's security rules only, from the reads taken
         * before the job's first write.
         */
        private RunStop refusedCommit(ApprovedBatch batch, RuleCopies.Stored stored, boolean everything) {
            if (everything) {
                return RunStop.stopped("FULL_COMMIT_REFUSED");
            }
            if (!otherCommitLocks(batch.targetName()).isEmpty()) {
                return RunStop.stopped("COMMIT_REFUSED");
            }
            int open = stored.baselines().stream()
                    .mapToInt(baseline -> PanRuleState.differences(baseline.running(), baseline.candidate()).total())
                    .sum();
            frame.states().pendingRules(jobId, batch.number(), open);
            frame.warning("a full commit to the manager is needed, or the changes are taken back. Rules of this device "
                    + "group not committed before the job, which a full commit takes along: " + open + ". Changes "
                    + "elsewhere on the manager (other device groups, objects, templates) are not counted and go along too");
            return RunStop.stopped("FULL_COMMIT_NEEDED");
        }

        /** A commit that was sent is followed to its end, whatever the switches say meanwhile. */
        Commit follow(String group, PanJobId commit) {
            long deadline = System.nanoTime() + job.settings().commitWait().toNanos();
            String before = frame.jobReason();
            boolean queued = false;
            try (RunFrame.Beat beat = frame.beat("commit job " + commit.value() + " is running")) {
                while (true) {
                    Reply<PanJob> reply = frame.followUp("ask for the commit job", group,
                            () -> reply(client.jobStatus(session, commit)));
                    if (reply instanceof Reply.Accepted<PanJob> answer) {
                        PanJob end = answer.value();
                        if (queued != end.queued()) {
                            queued = end.queued();
                            if (queued) {
                                frame.warning("another commit is running on the manager: ours is queued behind it");
                                frame.jobReason("WAITING_FOR_ANOTHER_COMMIT");
                            } else {
                                frame.note("our commit is no longer queued");
                                frame.jobReason(before == null ? "" : before);
                            }
                        }
                        if (end.finished()) {
                            frame.note("commit job " + commit.value() + " ended "
                                    + (end.succeeded() ? "OK" : "without OK") + " with " + end.details().size()
                                    + " detail and " + end.warnings().size() + " warning lines");
                            return end.succeeded() ? Commit.SUCCEEDED : Commit.FAILED;
                        }
                    }
                    if (reply instanceof Reply.NotSent<PanJob> || System.nanoTime() - deadline >= 0) {
                        return queued ? Commit.QUEUED : Commit.UNKNOWN;
                    }
                    try {
                        Thread.sleep(frame.pace().poll().toMillis());
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return Commit.UNKNOWN;
                    }
                }
            }
        }

        /**
         * Step 7: each rule the running configuration proves is PROVEN, every other one UNCLEAR.
         *
         * @param candidate the candidate that holds the job's writes
         */
        private boolean proveRunning(ApprovedBatch batch, RuleCopies.Stored stored,
                List<RuleCopies.RuleCopy> written, Map<PanRulebase.Position, List<PanRule>> candidate) {
            status(batch, BatchStatus.PROVING_RUNNING);
            Map<PanRulebase.Position, List<PanRule>> running = new LinkedHashMap<>();
            for (PanRulebase.Position position : PanRulebase.Position.values()) {
                PanRulebase rulebase = new PanRulebase(batch.targetName(), position);
                Reply<List<PanRule>> reply = frame.followUp("read the running " + word(position) + " rulebase",
                        batch.targetName(), () -> reply(client.readRunningAfterCommit(session, rulebase)));
                if (!(reply instanceof Reply.Accepted<List<PanRule>> answer)) {
                    unclear(batch, written);
                    return false;
                }
                running.put(position, answer.value());
            }
            boolean all = true;
            for (RuleCopies.RuleCopy copy : written) {
                var found = PanRuleState.find(running.get(position(copy.rulebase())), copy.ruleName());
                boolean done = PanRuleState.done(action, false, found, copy, wantedText(copy, false));
                rule(batch, copy.ruleUid(), done ? RuleStatus.PROVEN : RuleStatus.UNCLEAR,
                        done ? "" : "NOT_IN_RUNNING");
                if (done) {
                    provenContent(batch, copy, found);
                }
                all &= done;
            }
            boolean rest = true;
            boolean openBefore = false;
            int wentAlong = 0;
            for (RuleCopies.Baseline baseline : stored.baselines()) {
                PanRulebase.Position position = position(baseline.rulebase());
                Optional<Integer> others = PanRuleState.runningRest(action, running.get(position), baseline,
                        candidate.get(position), written.stream()
                                .filter(c -> c.rulebase().equals(baseline.rulebase())).toList());
                rest &= others.isPresent();
                wentAlong += others.orElse(0);
                openBefore |= !baseline.candidate().equals(baseline.running());
            }
            frame.note(all && rest ? "running configuration proven for " + written.size() + " rules"
                    : "the running configuration is not as expected");
            if (all && rest && (openBefore || wentAlong > 0)) {
                frame.note("other rules that went along with the commit: " + wentAlong);
            }
            return all && rest;
        }

        /** What a follow-up job starts from: the running rule, or for a delete the rule that was stored. */
        private void provenContent(ApprovedBatch batch, RuleCopies.RuleCopy copy, Optional<PanRule> running) {
            // The same digest the follow-up's approval is compared with.
            (action == ApprovedJobs.Action.DELETE
                    ? Optional.of(PanRule.fromStoredCopy(copy.content(), copy.order())) : running)
                    .flatMap(PanRule::comparisonDigest)
                    .ifPresent(digest -> frame.states().provenContent(jobId, batch.number(), copy.ruleUid(), digest));
        }

        /**
         * The candidate proof: the wanted state of the changed rules and, in both rulebases, everything else as it was in
         * the candidate before the first write.
         */
        private boolean proves(RuleCopies.Stored stored, Map<PanRulebase.Position, List<PanRule>> now,
                List<RuleCopies.RuleCopy> changed, boolean takeBack) {
            for (RuleCopies.Baseline baseline : stored.baselines()) {
                List<PanRule> rules = now.get(position(baseline.rulebase()));
                List<RuleCopies.RuleCopy> here = changed.stream()
                        .filter(c -> c.rulebase().equals(baseline.rulebase())).toList();
                if (!here.stream().allMatch(copy -> PanRuleState.done(action, takeBack,
                        PanRuleState.find(rules, copy.ruleName()), copy, wantedText(copy, takeBack)))
                        || !PanRuleState.restUnchanged(action, takeBack, rules, baseline.candidate(), here)) {
                    return false;
                }
            }
            return true;
        }

        // ---- the lock -------------------------------------------------------------------------------------------

        List<PanLock> locks(String group, boolean commit) {
            return need(commit
                    ? frame.read("ask for commit locks", "",
                            () -> shaped("commit lock list", client.commitLocks(session)))
                    : frame.read("ask for configuration locks", "",
                            () -> shaped("configuration lock list", client.configLocks(session))));
        }

        /** Whether a lock of this job is listed anywhere; empty when the list could not be read. */
        private Optional<Boolean> jobLockListed() {
            Reply<List<PanLock>> read = frame.followUp("ask for configuration locks", "",
                    () -> shaped("configuration lock list", client.configLocks(session)));
            return read instanceof Reply.Accepted<List<PanLock>> now
                    ? Optional.of(now.value().stream().anyMatch(this::ofThisJob)) : Optional.empty();
        }

        static boolean covers(PanLock lock, String group) {
            return lock.location().map(String::strip).map(at -> at.equals(group) || "shared".equalsIgnoreCase(at)
                    || groupOfPath(at).equals(Optional.of(group))).orElse(true);
        }

        /** Ours by holder and text, wherever it is held. A lock of another holder or with another text never is. */
        private boolean ofThisJob(PanLock lock) {
            return lock.holder().equals(session.account())
                    && lock.comment().map(String::strip).equals(Optional.of(lockText));
        }

        boolean own(PanLock lock, String group) {
            return ofThisJob(lock) && !lock.location().map(at -> elsewhere(at.strip(), group)).orElse(false);
        }

        /**
         * Whether a place can be read and is not the group: {@code shared}, a path naming another group, or the name of
         * another group of this job. Any other form says nothing against the holder and the text.
         */
        private boolean elsewhere(String place, String group) {
            if (place.equals(group)) {
                return false;
            }
            return "shared".equalsIgnoreCase(place) || groupOfPath(place).map(named -> !named.equals(group))
                    .orElseGet(() -> job.batches().stream().anyMatch(b -> b.targetName().equals(place)));
        }

        private boolean ownLockListed(String group) {
            return locks(group, false).stream().anyMatch(lock -> own(lock, group));
        }

        /**
         * Without our lock nothing more is sent. A person could not end a wait any other way, so the rulebases are compared
         * with what was stored, read only, and the job becomes {@code UNCLEAR} for a {@code security_admin} to settle.
         */
        private void requireOwnLock(ApprovedBatch batch, RuleCopies.Stored stored) {
            String group = batch.targetName();
            if (ownLockListed(group)) {
                return;
            }
            frame.lockHeld(false);
            for (PanRuleChangeClient.View view : PanRuleChangeClient.View.values()) {
                Map<PanRulebase.Position, List<PanRule>> now = readAll(group, view);
                boolean same = stored.baselines().stream().allMatch(baseline -> PanRuleState
                        .seen(now.get(position(baseline.rulebase())))
                        .equals(view == PanRuleChangeClient.View.CANDIDATE ? baseline.candidate() : baseline.running()));
                frame.tell("compare the " + (view == PanRuleChangeClient.View.CANDIDATE ? "candidate" : "running")
                        + " rulebases with those before the batch", group, same ? "the same" : "different");
            }
            throw RunStop.unclear("OUR_LOCK_NOT_LISTED");
        }

        /** Removes our lock and nobody else's; a removal without a clear answer is never sent again. */
        void releaseOwnLock(ApprovedBatch batch) {
            String group = batch.targetName();
            if (!ownLockListed(group)) {
                frame.lockHeld(false);
                return;
            }
            if (unanswered(frame.rows(batch.number()), Step.LOCK_REMOVE)) {
                frame.lockHeld(true);
                throw RunStop.unclear("UNLOCK_UNCLEAR");
            }
            Reply<Void> reply = frame.change(key(batch, "", Step.LOCK_REMOVE, false), "remove our configuration lock",
                    group, () -> reply(client.removeConfigLock(session, group)), ignored -> "");
            switch (reply) {
                case Reply.Accepted<Void> accepted -> frame.lockHeld(false);
                case Reply.Refused<Void> refused -> throw RunStop.stopped("UNLOCK_REFUSED");
                case Reply.NotSent<Void> notSent -> throw RunStop.stopped(notSent.reason());
                case Reply.Unclear<Void> unclear -> {
                    if (ownLockListed(group)) {
                        throw RunStop.unclear("UNLOCK_UNCLEAR");
                    }
                    frame.lockHeld(false);
                    frame.settled();
                }
            }
        }

        /**
         * A stop before the first write: nothing to keep, so the removal of our lock is sent once, whether or not the list
         * shows the lock, and the run stops. Accepted, nothing on the manager is in doubt and the job ends stopped; not
         * accepted, it is unclear and a lock may stand. What could not be sent leaves the stop as it was.
         */
        RunStop abandonLock(ApprovedBatch batch, RunStop stop) {
            Optional<Boolean> gone = removeLockOnce(batch);
            if (gone.isEmpty()) {
                return stop;
            }
            if (!gone.get()) {
                return RunStop.unclear("UNLOCK_UNCLEAR");
            }
            frame.note("our lock is removed and no rule of this batch was changed");
            return RunStop.stopped("OUR_LOCK_NOT_LISTED".equals(stop.reason()) ? "LOCK_NOT_LISTED_REMOVED"
                    : stop.reason());
        }

        /** Sends the removal of our lock once, also in a cancelled run. Empty: nothing was sent, a lock may stand. */
        Optional<Boolean> removeLockOnce(ApprovedBatch batch) {
            String group = batch.targetName();
            ChangeLedger.Key key = key(batch, "", Step.LOCK_REMOVE, false);
            if (frame.rows(batch.number()).stream()
                    .anyMatch(r -> r.key().step() == Step.LOCK_REMOVE && r.key().round() == key.round())) {
                return Optional.empty();
            }
            Reply<Void> reply;
            try {
                reply = frame.cleanup(key, "remove our configuration lock", group,
                        () -> reply(client.removeConfigLock(session, group)), ignored -> "");
            } catch (RunStop unsent) {
                frame.note("the removal of our lock was not sent (" + unsent.reason() + "): a lock may stand");
                return Optional.empty();
            }
            if (reply instanceof Reply.NotSent<Void> notSent) {
                frame.note("the removal of our lock was not sent (" + notSent.reason() + "): a lock may stand");
                return Optional.empty();
            }
            // A read may only speak against an accepted removal, or prove an unanswered one for a lock it showed before.
            // A cancelled run sends the removal and no read after it.
            Optional<Boolean> listed = frame.switchedOn() ? jobLockListed() : Optional.empty();
            boolean gone = reply instanceof Reply.Accepted<Void> && !listed.orElse(false)
                    || reply instanceof Reply.Unclear<Void> && lockRecognised && listed.equals(Optional.of(false));
            if (!gone) {
                frame.lockHeld(true);
                frame.note("the removal of our lock is not proven: a lock may stand on the device group");
                return Optional.of(false);
            }
            lockSet = false;
            lockRemovalRead = listed.equals(Optional.of(false));
            frame.lockHeld(false);
            frame.settled();
            return Optional.of(true);
        }

        // ---- small things ---------------------------------------------------------------------------------------

        Map<PanRulebase.Position, List<PanRule>> readAll(String group, PanRuleChangeClient.View view) {
            Map<PanRulebase.Position, List<PanRule>> all = new LinkedHashMap<>();
            for (PanRulebase.Position position : PanRulebase.Position.values()) {
                PanRulebase rulebase = new PanRulebase(group, position);
                all.put(position, need(frame.read("read the " + (view == PanRuleChangeClient.View.CANDIDATE
                        ? "candidate " : "running ") + word(position) + " rulebase", group,
                        () -> reply(client.readRulebase(session, rulebase, view)))));
            }
            return all;
        }

        private RuleCopies.Stored stored(ApprovedBatch batch) {
            return frame.copies().read(jobId, batch.number())
                    .orElseThrow(() -> new IllegalStateException("the stored copies are gone"));
        }

        private ChangeLedger.Key key(ApprovedBatch batch, String ruleUid, Step step, boolean takeBack) {
            return frame.key(batch.number(), ruleUid, step, takeBack);
        }

        private void status(ApprovedBatch batch, BatchStatus status) {
            frame.states().setBatch(jobId, batch.number(), status);
        }

        private void rule(ApprovedBatch batch, String uid, RuleStatus status, String note) {
            frame.states().setRule(jobId, batch.number(), uid, status, note);
        }

        private void skip(ApprovedBatch batch, ApprovedRule approved, String reason) {
            rule(batch, approved.uid(), RuleStatus.SKIPPED, reason);
            frame.tell("check the rule against the approval", approved.name(), "skipped: " + reason);
        }

        private void skipUnwritten(ApprovedBatch batch) {
            for (ApprovedRule approved : batch.rules()) {
                if (frame.states().rule(jobId, batch.number(), approved.uid()) == RuleStatus.PLANNED) {
                    rule(batch, approved.uid(), RuleStatus.SKIPPED, "NOT_WRITTEN");
                }
            }
        }

        private void unclear(ApprovedBatch batch, List<RuleCopies.RuleCopy> written) {
            written.forEach(copy -> rule(batch, copy.ruleUid(), RuleStatus.UNCLEAR, "COMMIT_NOT_PROVEN"));
        }

        private List<RuleCopies.RuleCopy> inState(ApprovedBatch batch, List<RuleCopies.RuleCopy> copies,
                RuleStatus status) {
            return copies.stream()
                    .filter(c -> frame.states().rule(jobId, batch.number(), c.ruleUid()) == status).toList();
        }
    }

    // ---- shared ---------------------------------------------------------------------------------------------------

    private static List<RuleCopies.RuleCopy> ordered(List<RuleCopies.RuleCopy> copies) {
        return copies.stream().sorted(Comparator.comparing(RuleCopies.RuleCopy::rulebase)
                .thenComparingInt(RuleCopies.RuleCopy::order)).toList();
    }

    private static Set<String> names(Map<PanRulebase.Position, List<PanRule>> rulebases) {
        Set<String> names = new HashSet<>();
        rulebases.forEach((position, rules) -> rules.forEach(r -> names.add(word(position) + "\n" + r.name())));
        return names;
    }

    private static Optional<String> groupOfPath(String place) {
        Matcher path = GROUP_PATH.matcher(place);
        return path.find() ? Optional.of(path.group(1) != null ? path.group(1) : path.group(2)) : Optional.empty();
    }

    static String word(PanRulebase.Position position) {
        return position == PanRulebase.Position.PRE ? "pre" : "post";
    }

    static PanRulebase.Position position(String rulebase) {
        return "post".equals(rulebase) ? PanRulebase.Position.POST : PanRulebase.Position.PRE;
    }

    private static boolean unanswered(ChangeLedger.Row row) {
        return row.outcome().map(outcome -> outcome == ChangeLedger.Outcome.UNCLEAR).orElse(true);
    }

    private static boolean unanswered(List<ChangeLedger.Row> rows, Step step) {
        return rows.stream().anyMatch(r -> r.key().step() == step && unanswered(r));
    }

    static <T> T need(Reply<T> reply) {
        return switch (reply) {
            case Reply.Accepted<T> accepted -> accepted.value();
            case Reply.Refused<T> refused -> throw RunStop.stopped("REQUEST_REFUSED_" + refused.code());
            case Reply.Unclear<T> unclear -> throw RunStop.stopped("NO_CLEAR_ANSWER_TO_A_READ");
            case Reply.NotSent<T> notSent -> throw RunStop.stopped(notSent.reason());
        };
    }

    /**
     * For the reads whose answer is not all recorded: an unreadable one says its shape in the window line and the server log,
     * never its content.
     */
    static <T> Reply<T> shaped(String what, PanResult<T> result) {
        if (result instanceof PanResult.Unclear<T> unclear
                && unclear.reason() == PanResult.UnclearReason.UNREADABLE_ANSWER) {
            String shape = unclear.shape().isEmpty() ? "not a readable XML answer of the manager" : unclear.shape();
            LOG.warning("Panorama " + what + " not readable, shape: " + shape);
            return new Reply.Unclear<>(unclear.reason().name() + ", shape: " + shape);
        }
        return reply(result);
    }

    static <T> Reply<T> reply(PanResult<T> result) {
        return switch (result) {
            case PanResult.Accepted<T> accepted -> new Reply.Accepted<>(accepted.value());
            case PanResult.Refused<T> refused -> new Reply.Refused<>(refused.code());
            case PanResult.Unclear<T> unclear -> new Reply.Unclear<>(unclear.reason().name());
            case PanResult.NotSent<T> notSent -> new Reply.NotSent<>(notSent.reason().name());
        };
    }
}
