package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver.need;
import static com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver.reply;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.Reply;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStop;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver.Compared;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * The take back of a committed Panorama write job (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md section 5.3):
 * one device group, one partial commit, never a push. It puts the old description back (P6), deletes the rules that job
 * created (P7), commits (P9) and proves the running configuration in a new session. A rule is found by the UUID recorded
 * when it was proven and deleted only when it is still what was sent; the description goes back only when it is exactly what
 * the job wrote. What differs is left and named. Created objects stay.
 *
 * <p>The lock is taken and left as the other Panorama jobs take and leave it, and uncommitted work of others stops nothing.
 * A stop before the first change removes the lock again. A deleted rule cannot be put back with the approved lines, so a
 * stop between the first change and the commit ends {@code UNCLEAR} with the lock standing, and a person looks.</p>
 */
final class PanTakeBackRun implements VendorDriver.VendorRun {

    private static final Logger LOG = Logger.getLogger(PanTakeBackRun.class.getName());
    private static final int BATCH = 1;
    private static final String NOTHING = "NOTHING_TO_TAKE_BACK";
    private static final String NOT_COMMITTED = "TAKE_BACK_NOT_COMMITTED";

    private final PanRunDriver.Run shared;
    private final RunFrame frame;
    private final WriteRecords records;
    private final ApprovedJobs.TakeBackOrder takeBack;
    private final RuleChangeDigest.TakeBack order;
    private final String jobId;
    /** A request changed the candidate, or may have. */
    private boolean changed;
    /** The running configuration was proven: only the lock is left to remove. */
    private boolean proven;
    private String doneReason = "";
    private JobStatus afterRestart;

    PanTakeBackRun(PanRunDriver.Run shared, RunFrame frame, WriteRecords records) {
        this.shared = Objects.requireNonNull(shared, "shared");
        this.frame = Objects.requireNonNull(frame, "frame");
        this.records = Objects.requireNonNull(records, "records");
        this.takeBack = frame.job().takeBack().orElseThrow();
        this.order = takeBack.order();
        this.jobId = frame.job().jobId();
    }

    /**
     * What the write job kept.
     *
     * @param oldText the description before the write, {@code null} when the rule had none
     * @param sent    the element sent for each rule, by item number
     */
    private record Source(PanRulebase.Position position, String oldText, Map<Integer, String> sent) {
    }

    /**
     * What stands on the manager before the first change.
     *
     * @param old    the narrowed rule in the candidate, empty when it is gone
     * @param remove the rules to delete, by item number
     * @param label  the old description goes back
     */
    private record Before(PanRulebase rulebase, Map<PanRulebase.Position, List<PanRule>> candidate,
            Map<PanRulebase.Position, List<PanRule>> running, Optional<PanRule> old, Map<Integer, PanRule> remove,
            boolean label, String oldText) {
    }

    // ---- the run ------------------------------------------------------------------------------------------------

    @Override
    public void run(ApprovedBatch batch) {
        changed = false;
        proven = false;
        doneReason = "";
        if (!batch.targetName().equals(order.target())) {
            throw RunStop.stopped("ORDER_HAS_ANOTHER_TARGET");
        }
        Source source = source();
        shared.signIn();
        shared.checkBeforeLock(batch.targetName());
        status(BatchStatus.WRITING);
        shared.newBatch();
        try {
            shared.lock(batch);
            Before before = look(batch.targetName(), source);
            if (before.remove().isEmpty() && !before.label()) {
                frame.note("nothing of the write job is left to take back; nothing is written");
                if (!shared.removeLockOnce(batch).orElse(false)) {
                    throw RunStop.unclear("UNLOCK_UNCLEAR");
                }
                doneReason = NOTHING;
                return;
            }
            store(before);
            writeAll(before);
            commit(batch, before);
        } catch (RunStop stop) {
            throw ended(batch, stop);
        } catch (RuntimeException unexpected) {
            frame.leaseCheck();
            // No text of the cause: it may quote what a manager answered.
            LOG.warning("rule_change_run_failed: " + unexpected.getClass().getSimpleName());
            throw ended(batch, RunStop.unclear("RUN_FAILED"));
        }
    }

    /** A job with an order has no decision for a waiting person: a stop that leaves a lock or a change ends it unclear. */
    private RunStop ended(ApprovedBatch batch, RunStop stop) {
        if (proven) {
            return RunStop.unclear(stop.reason());
        }
        if (changed) {
            written(RuleStatus.UNCLEAR, "PUBLISH_NOT_PROVEN");
            frame.note("the take back stopped after its first change: what it changed is not put back and our lock stays "
                    + "until a person has looked at the device group");
            return RunStop.unclear(stop.reason());
        }
        RunStop end = shared.lockSet() ? shared.abandonLock(batch, stop) : stop;
        return !end.unclear() && shared.lockSet() ? RunStop.unclear(end.reason()) : end;
    }

    @Override
    public String doneReason() {
        return doneReason;
    }

    /** The stored copies of the write job; without them nothing can be compared, so nothing is deleted. */
    private Source source() {
        RuleCopies.RuleCopy old = frame.copies().copyOf(order.sourceJobId(), order.anchorUid()).orElseThrow(this::noCopy);
        Map<Integer, String> sent = new LinkedHashMap<>();
        for (ApprovedJobs.WriteItem item : items("RULE")) {
            sent.put(item.seq(), frame.copies().copyOf(order.sourceJobId(), "item-" + item.seq())
                    .map(RuleCopies.RuleCopy::content).orElseThrow(this::noCopy));
        }
        return new Source(PanRunDriver.position(old.rulebase()), old.oldText(), sent);
    }

    private RunStop noCopy() {
        frame.note("the stored copies of the write job could not be read; a person takes the rules back on the manager");
        return RunStop.stopped("SOURCE_COPY_NOT_FOUND");
    }

    /** Reads only. What is not taken back is marked here, with the reason; the old rule only warns. */
    private Before look(String group, Source source) {
        PanRulebase rulebase = new PanRulebase(group, source.position());
        Map<PanRulebase.Position, List<PanRule>> candidate = shared.readAll(group, PanRuleChangeClient.View.CANDIDATE);
        Map<PanRulebase.Position, List<PanRule>> running = shared.readAll(group, PanRuleChangeClient.View.RUNNING);
        List<PanRule> here = candidate.get(source.position());
        Optional<PanRule> old = byUuid(here, order.anchorUid());
        if (old.isEmpty()) {
            warn("The old rule is gone.");
        } else if (PanRuleState.disabled(old.get())) {
            warn("The old rule is disabled.");
        }
        Map<Integer, PanRule> remove = new LinkedHashMap<>();
        for (ApprovedJobs.WriteItem item : items("RULE")) {
            Optional<PanRule> now = byUuid(here, uuid(item));
            String left = now.isEmpty()
                    ? byUuid(running.get(source.position()), uuid(item)).isPresent() ? "REMOVED_NOT_COMMITTED" : "ALREADY_GONE"
                    : !now.get().name().equals(item.name()) ? "NAME_CHANGED"
                            : !PanWriteRun.sameEntry(now.get(), source.sent().get(item.seq())) ? "CONTENT_CHANGED" : null;
            if (left == null) {
                remove.put(item.seq(), now.get());
            } else {
                skip(item, left);
            }
        }
        boolean label = false;
        for (ApprovedJobs.WriteItem item : items("LABEL")) {
            String left = old.isEmpty() ? "OLD_RULE_GONE"
                    : !old.get().name().equals(takeBack.anchorName()) ? "NAME_CHANGED"
                            : !description(old.get()).equals(text(order.writtenComment())) ? "COMMENT_CHANGED" : null;
            label = left == null;
            if (left != null) {
                skip(item, left);
            }
        }
        return new Before(rulebase, candidate, running, old, remove, label, source.oldText());
    }

    private void warn(String words) {
        frame.tell("look at the old rule", takeBack.anchorName(), words
                + " Removing the new rules may stop their traffic at the next push.");
    }

    private void skip(ApprovedJobs.WriteItem item, String reason) {
        mark(item.seq(), RuleStatus.SKIPPED, reason);
        frame.tell("left as it is", "LABEL".equals(item.kind()) ? takeBack.anchorName() : item.name(), reason);
    }

    /** No copy, no change. */
    private void store(Before before) {
        String rulebase = PanRunDriver.word(before.rulebase().position());
        List<PanRule> rules = new ArrayList<>(before.old().stream().toList());
        rules.addAll(before.remove().values());
        List<RuleCopies.RuleCopy> copies = rules.stream().map(rule -> new RuleCopies.RuleCopy(rule.uuid(), rule.name(),
                rulebase, rule.order(), rule.xml(), PanRuleState.text(rule, "description").orElse(null), null, null)).toList();
        List<RuleCopies.Baseline> baselines = new ArrayList<>();
        before.candidate().forEach((position, seen) -> baselines.add(new RuleCopies.Baseline(PanRunDriver.word(position),
                PanRuleState.seen(seen), PanRuleState.seen(before.running().get(position)))));
        try {
            frame.copies().store(jobId, BATCH, new RuleCopies.Stored(copies, baselines));
        } catch (RuntimeException unstored) {
            throw RunStop.stopped("RULE_COPY_NOT_STORED");
        }
        frame.note("copy of " + copies.size() + " rules stored");
    }

    // ---- the writes ---------------------------------------------------------------------------------------------

    /** The old description first, then the rules. */
    private void writeAll(Before before) {
        if (before.label()) {
            PanRule old = before.old().orElseThrow();
            PanRuleRef ref = new PanRuleRef(before.rulebase(), old.name());
            Optional<String> text = text(before.oldText());
            change(items("LABEL").get(0).seq(), text.isPresent() ? Step.RULE_COMMENT : Step.RULE_REMOVE_DESCRIPTION,
                    text.isPresent() ? "put the old description back" : "remove the description the write job wrote", old.name(),
                    () -> text.isPresent() ? shared.client().restoreDescription(shared.session(), ref, text.get())
                            : shared.client().removeDescription(shared.session(), ref),
                    () -> byUuid(now(before), old.uuid()).map(now -> restored(now, old, before.oldText())).orElse(false));
        }
        before.remove().forEach((seq, rule) -> change(seq, Step.RULE_DELETE, "delete the rule the write job created",
                rule.name(),
                () -> shared.client().deleteRule(shared.session(), new PanRuleRef(before.rulebase(), rule.name())),
                () -> byUuid(now(before), rule.uuid()).isEmpty()));
    }

    private List<PanRule> now(Before before) {
        return need(frame.read("read the candidate rulebase to settle the answer", before.rulebase().deviceGroup(),
                () -> reply(shared.client().readRulebase(shared.session(), before.rulebase(),
                        PanRuleChangeClient.View.CANDIDATE))));
    }

    /** One changing request with its ledger row and item, sent once; a lost answer is settled by one read. */
    private void change(int seq, Step step, String operation, String target, Supplier<PanResult<Void>> request,
            Supplier<Boolean> settle) {
        Reply<Void> answer = frame.change(frame.key(BATCH, "item-" + seq, step, true), operation, target,
                () -> reply(request.get()), ignored -> "", () -> mark(seq, RuleStatus.INTENT, ""));
        switch (answer) {
            case Reply.Accepted<Void> accepted -> {
                changed = true;
                mark(seq, RuleStatus.WRITTEN, "");
            }
            case Reply.Refused<Void> refused -> {
                mark(seq, RuleStatus.REFUSED, "REFUSED_" + refused.code());
                throw RunStop.stopped("REFUSED_" + refused.code());
            }
            case Reply.NotSent<Void> notSent -> {
                if (records.item(jobId, seq).state() == RuleStatus.INTENT) {
                    mark(seq, RuleStatus.PLANNED, "NOT_SENT");
                }
                throw RunStop.stopped(notSent.reason());
            }
            case Reply.Unclear<Void> lost -> {
                changed = true;
                mark(seq, RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER");
                if (!settle.get()) {
                    throw RunStop.unclear("WRITE_UNCLEAR");
                }
                frame.settled();
                frame.tell("the read proves the change", target, "written");
                mark(seq, RuleStatus.WRITTEN, "");
            }
        }
    }

    // ---- the commit and the proofs --------------------------------------------------------------------------------

    private void commit(ApprovedBatch batch, Before before) {
        String group = batch.targetName();
        shared.waitWhileBlocked(() -> shared.otherCommitLocks(group));
        status(BatchStatus.PROVING_CANDIDATE);
        proveCandidate(before, shared.readAll(group, PanRuleChangeClient.View.CANDIDATE));
        status(BatchStatus.COMMITTING);
        Reply<PanJobId> answer = frame.change(frame.key(BATCH, "", Step.COMMIT, true),
                "commit our changes of one device group", group,
                () -> reply(shared.client().commitPartial(shared.session(), group)), PanJobId::value);
        PanJobId started = switch (answer) {
            case Reply.Accepted<PanJobId> accepted -> accepted.value();
            case Reply.Refused<PanJobId> refused -> throw RunStop.stopped(NOT_COMMITTED);
            case Reply.NotSent<PanJobId> notSent -> throw RunStop.stopped(notSent.reason());
            case Reply.Unclear<PanJobId> lost -> throw RunStop.unclear("COMMIT_UNCLEAR");
        };
        switch (shared.follow(group, started)) {
            case FAILED -> throw RunStop.stopped(NOT_COMMITTED);
            case QUEUED -> throw RunStop.unclear("COMMIT_STILL_QUEUED");
            case UNKNOWN -> throw RunStop.unclear("COMMIT_END_NOT_SEEN");
            case SUCCEEDED -> { }
        }
        status(BatchStatus.PROVING_RUNNING);
        shared.signInAgain();
        if (!runs(before, runningAfterCommit(group))) {
            throw RunStop.unclear("RUNNING_DIFFERS");
        }
        proven(before);
        shared.releaseOwnLock(batch);
        doneReason = ApprovedJobs.PUBLISHED;
        frame.note("committed and proven in a new session; not pushed");
    }

    /** The deleted rules are gone, the old rule changed in its description only, everything else is as it was read. */
    private void proveCandidate(Before before, Map<PanRulebase.Position, List<PanRule>> now) {
        Set<String> gone = before.remove().values().stream().map(PanRule::uuid).collect(Collectors.toSet());
        String failed = null;
        for (PanRulebase.Position position : PanRulebase.Position.values()) {
            List<PanRule> was = before.candidate().get(position).stream().filter(rule -> !gone.contains(rule.uuid())).toList();
            List<PanRule> is = now.get(position);
            if (is.stream().anyMatch(rule -> gone.contains(rule.uuid()))) {
                failed = "REMOVED_RULE_IS_THERE";
            } else if (!was.stream().map(PanRule::uuid).toList().equals(is.stream().map(PanRule::uuid).toList())) {
                failed = "RULE_ORDER_DIFFERS";
            } else {
                for (int at = 0; at < was.size(); at++) {
                    boolean old = before.label() && was.get(at).uuid().equals(order.anchorUid());
                    if (old ? !restored(is.get(at), was.get(at), before.oldText())
                            : !PanRuleState.seen(is.get(at)).equals(PanRuleState.seen(was.get(at)))) {
                        failed = old ? "OLD_RULE_DIFFERS" : "OTHER_RULE_DIFFERS";
                    }
                }
            }
        }
        if (failed != null) {
            frame.note("the proof failed: " + failed);
            throw RunStop.stopped("PROOF_" + failed);
        }
        frame.note(before.remove().size() + " rules read back as deleted, nothing else differs");
    }

    private Map<PanRulebase.Position, List<PanRule>> runningAfterCommit(String group) {
        Map<PanRulebase.Position, List<PanRule>> running = new LinkedHashMap<>();
        for (PanRulebase.Position position : PanRulebase.Position.values()) {
            running.put(position, need(frame.followUp("read the running " + PanRunDriver.word(position) + " rulebase", group,
                    () -> reply(shared.client().readRunningAfterCommit(shared.session(), new PanRulebase(group, position))))));
        }
        return running;
    }

    /**
     * The running configuration after the commit: the deleted rules are gone, the old rule has its old description, and every
     * other rule is explained by the running or the candidate configuration read before the first write, as others may hold
     * work that is not committed ({@link PanRuleState#runningRest}).
     */
    private boolean runs(Before before, Map<PanRulebase.Position, List<PanRule>> running) {
        boolean asWanted = true;
        int wentAlong = 0;
        for (PanRulebase.Position position : PanRulebase.Position.values()) {
            List<PanRule> is = running.get(position);
            List<RuleCopies.Seen> was = PanRuleState.seen(before.running().get(position));
            List<RuleCopies.Seen> pending = PanRuleState.seen(before.candidate().get(position));
            List<RuleCopies.RuleCopy> deleted = new ArrayList<>();
            if (position == before.rulebase().position()) {
                for (PanRule rule : before.remove().values()) {
                    asWanted &= byUuid(is, rule.uuid()).isEmpty();
                    deleted.add(new RuleCopies.RuleCopy(rule.uuid(), rule.name(), PanRunDriver.word(position), 0, "", null,
                            null, null));
                }
                if (before.label()) {
                    Optional<PanRule> old = byUuid(is, order.anchorUid());
                    asWanted &= old.isPresent() && List.of(before.candidate(), before.running()).stream()
                            .flatMap(view -> byUuid(view.get(position), order.anchorUid()).stream())
                            .anyMatch(earlier -> restored(old.get(), earlier, before.oldText()));
                    // The rule itself is proven above; for the rest it stands in both earlier views as it runs now.
                    was = PanWriteRun.labelled(was, PanRuleState.seen(is), takeBack.anchorName());
                    pending = PanWriteRun.labelled(pending, PanRuleState.seen(is), takeBack.anchorName());
                }
            }
            Optional<Integer> others = PanRuleState.runningRest(ApprovedJobs.Action.DELETE, is,
                    new RuleCopies.Baseline(PanRunDriver.word(position), pending, was), List.of(), deleted);
            asWanted &= others.isPresent();
            wentAlong += others.orElse(0);
        }
        if (asWanted && wentAlong > 0) {
            frame.note("other rules that went along with the commit: " + wentAlong);
        }
        return asWanted;
    }

    /** The items of this job are proven and those of the write job are taken back. */
    private void proven(Before before) {
        before.remove().keySet().forEach(seq -> {
            mark(seq, RuleStatus.PROVEN, "REMOVED");
            records.takenBack(order.sourceJobId(), seq, "REMOVED_BY_TAKE_BACK");
        });
        if (before.label()) {
            int seq = items("LABEL").get(0).seq();
            mark(seq, RuleStatus.PROVEN, "OLD_COMMENT_BACK");
            records.takenBack(order.sourceJobId(), seq, "OLD_COMMENT_BACK");
        }
        proven = true;
    }

    // ---- restart, comparison and decisions ----------------------------------------------------------------------

    @Override
    public void commitAgain(ApprovedBatch batch) {
        throw RunStop.unclear("NOT_OFFERED_FOR_THIS_JOB");
    }

    @Override
    public void commitEverything(ApprovedBatch batch) {
        throw RunStop.unclear("NOT_OFFERED_FOR_THIS_JOB");
    }

    @Override
    public void takeBack(ApprovedBatch batch) {
        throw RunStop.unclear("NOT_OFFERED_FOR_THIS_JOB");
    }

    @Override
    public void releaseLock(ApprovedBatch batch) {
        // The run releases its own lock before the batch is done.
    }

    @Override
    public boolean releaseLeftLock(ApprovedBatch batch) {
        return shared.releaseLeftLock(batch);
    }

    /** After the process died: reads only. A job that changed nothing and left no lock stopped; any other is unclear. */
    @Override
    public boolean inspect(ApprovedBatch batch) {
        String group = batch.targetName();
        List<ChangeLedger.Row> rows = frame.rows(BATCH).stream()
                .filter(row -> !row.outcome().equals(Optional.of(ChangeLedger.Outcome.NOT_SENT))).toList();
        shared.signIn();
        boolean listed = shared.locks(group, false).stream().anyMatch(lock -> shared.own(lock, group));
        frame.lockHeld(listed);
        frame.note(listed ? "our configuration lock is on the manager" : "our configuration lock is not on the manager");
        boolean untouched = rows.stream().allMatch(row -> row.key().step() == Step.LOCK_ADD
                || row.key().step() == Step.LOCK_REMOVE || row.outcome().equals(Optional.of(ChangeLedger.Outcome.REFUSED)));
        if (!untouched) {
            written(RuleStatus.UNCLEAR, "PUBLISH_NOT_PROVEN");
            frame.note("the job had begun to take back; compare, and look at the device group on the manager");
        }
        afterRestart = untouched && !listed ? JobStatus.STOPPED : JobStatus.UNCLEAR;
        status(afterRestart == JobStatus.STOPPED ? BatchStatus.STOPPED : BatchStatus.UNCLEAR);
        return afterRestart == JobStatus.STOPPED;
    }

    @Override
    public Optional<JobStatus> endAfterRestart(boolean proven) {
        return Optional.of(proven && afterRestart != JobStatus.UNCLEAR ? JobStatus.STOPPED : JobStatus.UNCLEAR);
    }

    /**
     * For an unclear job: whether the candidate and the running configuration both show what was wanted, or both what was
     * before. Reads only; no state changes.
     */
    @Override
    public void compare(ApprovedBatch batch) {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty()) {
            return;
        }
        Source source = source();
        shared.signIn();
        List<List<PanRule>> views = new ArrayList<>();
        for (PanRuleChangeClient.View view : PanRuleChangeClient.View.values()) {
            views.add(shared.readAll(batch.targetName(), view).get(source.position()));
        }
        Set<String> copied = stored.get().copies().stream().map(RuleCopies.RuleCopy::ruleUid).collect(Collectors.toSet());
        for (ApprovedJobs.WriteItem item : items("RULE")) {
            if (copied.contains(uuid(item))) {
                long there = views.stream().filter(rules -> byUuid(rules, uuid(item)).isPresent()).count();
                compared(item, item.name(), there == 0 ? Compared.WANTED_STATE
                        : there == views.size() ? Compared.EARLIER_STATE : Compared.NEITHER);
            }
        }
        for (ApprovedJobs.WriteItem item : items("LABEL")) {
            List<Optional<String>> now = views.stream()
                    .map(rules -> byUuid(rules, order.anchorUid()).flatMap(PanTakeBackRun::description)).toList();
            if (views.stream().allMatch(rules -> byUuid(rules, order.anchorUid()).isPresent())) {
                compared(item, takeBack.anchorName(), now.stream().allMatch(text(source.oldText())::equals)
                        ? Compared.WANTED_STATE : now.stream().allMatch(text(order.writtenComment())::equals)
                                ? Compared.EARLIER_STATE : Compared.NEITHER);
            }
        }
    }

    private void compared(ApprovedJobs.WriteItem item, String name, Compared result) {
        mark(item.seq(), records.item(jobId, item.seq()).state(), "COMPARE_" + result.name());
        frame.tell("compare with what the job wanted and what it was", name, result.name());
    }

    // ---- small things -------------------------------------------------------------------------------------------

    /** The same rule in everything but its description, which is the old one. */
    private static boolean restored(PanRule now, PanRule was, String oldText) {
        return now.uuid().equals(was.uuid()) && now.name().equals(was.name())
                && PanWriteRun.withoutDescription(now).equals(PanWriteRun.withoutDescription(was))
                && description(now).equals(text(oldText));
    }

    private static Optional<String> description(PanRule rule) {
        return PanRuleState.text(rule, "description").filter(text -> !text.isEmpty());
    }

    /** No description and an empty one are the same. */
    private static Optional<String> text(String description) {
        return Optional.ofNullable(description).filter(text -> !text.isEmpty());
    }

    private static Optional<PanRule> byUuid(List<PanRule> rules, String uuid) {
        return rules.stream().filter(rule -> rule.uuid().equals(uuid)).findFirst();
    }

    private List<ApprovedJobs.WriteItem> items(String kind) {
        return takeBack.items().stream().filter(item -> item.kind().equals(kind)).toList();
    }

    /** The UUID the write job recorded for the rule of this item. */
    private String uuid(ApprovedJobs.WriteItem item) {
        return order.rules().stream().filter(rule -> rule.name().equals(item.name()))
                .map(RuleChangeDigest.CreatedRule::uid).findFirst()
                .orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    private void status(BatchStatus status) {
        frame.states().setBatch(jobId, BATCH, status);
    }

    private void mark(int seq, RuleStatus status, String note) {
        records.setItem(jobId, seq, status, note, null);
    }

    /** Every item this job changed, or meant to, gets the state. */
    private void written(RuleStatus status, String note) {
        for (ApprovedJobs.WriteItem item : takeBack.items()) {
            RuleStatus was = records.item(jobId, item.seq()).state();
            if (was == RuleStatus.INTENT || was == RuleStatus.WRITTEN) {
                mark(item.seq(), status, note);
            }
        }
    }
}
