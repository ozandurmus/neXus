package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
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
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * The one session of a merge or of its take back (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md sections 3 to 5): one
 * domain, at most one publish, all or nothing. Whatever stops the run after a change was sent and before its publish discards
 * the job's own session, and a new read-only session shows that nothing was left. A changing request is sent once. A lost
 * answer is settled by one read and is never a success, because it may have held a warning: the session is discarded.
 *
 * <p>Names of rules go only into the typed target of a live line, and no answer of the manager is kept; of a refused change
 * only its bounded text goes into the live lines.</p>
 */
abstract class CpMergeSession implements VendorDriver.VendorRun {

    static final int BATCH = 1;

    final WriteRecords records;
    final RunFrame frame;
    final ApprovedJobs.ApprovedJob job;
    final String jobId;
    private final CpConnector connector;
    private final List<ApprovedJobs.WriteItem> items;
    private final RuleChangeDigest.Merge merge;
    private final boolean takeBack;
    /** The word the session has on the manager. */
    private final String purpose;
    private final Set<String> signedOut = new HashSet<>();
    /** A change was sent in our session: whatever stops the run now discards it. */
    private boolean sessionHolds;
    /** The publish was sent and may have happened, or the discard was already tried. */
    private boolean noDiscard;
    private String doneReason = "";
    private JobStatus afterRestart;

    CpMergeSession(CpConnector connector, WriteRecords records, RunFrame frame, List<ApprovedJobs.WriteItem> items,
            RuleChangeDigest.Merge merge, boolean takeBack, String purpose) {
        this.connector = Objects.requireNonNull(connector, "connector");
        this.records = Objects.requireNonNull(records, "records");
        this.frame = Objects.requireNonNull(frame, "frame");
        this.job = frame.job();
        this.jobId = job.jobId();
        this.items = items;
        this.merge = Objects.requireNonNull(merge, "merge");
        this.takeBack = takeBack;
        this.purpose = purpose;
    }

    /** A signed-in session of the domain, the client that holds it and the account it signed in with. */
    record Signed(CpRuleChangeClient client, CpSession session, String account) {
    }

    // ---- what the two orders do differently ---------------------------------------------------------------------

    /** Before the sign-in: what refuses the run without any request. */
    abstract void prepare();

    /** Reads only: compares the manager with the approval, proves, and stores the copy. */
    abstract void look(Signed signed);

    abstract void writeAll(Signed signed);

    /** Reads everything back; {@code published}: in the new session after the publish. */
    abstract void prove(Signed signed, boolean published);

    /** Whether the manager stands as it did before the first change, with no lock left. */
    abstract boolean asBefore(Signed read);

    /** After a restart: takes up what stood there before the writes from the stored copy; false when it is not there. */
    abstract boolean remember();

    /** Marks what is proven after the publish. */
    abstract void proven();

    /** For an unclear job: whether this item stands as wanted, as before, or as neither. */
    abstract VendorDriver.Compared compared(Signed read, ApprovedJobs.WriteItem item);

    /** The manager refused this change. */
    void refused(Step step, String code) {
    }

    /** True: everything up to the publish, then the discard. */
    boolean rehearsal() {
        return false;
    }

    /** In a rehearsal, while our session still holds the changes: from a second session, {@code null} when none opened. */
    void lookFromOutside(Signed other) {
    }

    // ---- the run ------------------------------------------------------------------------------------------------

    @Override
    public final void run(ApprovedBatch batch) {
        sessionHolds = false;
        noDiscard = false;
        prepare();
        Signed signed = signIn(batch, false, false);
        try {
            status(BatchStatus.WRITING);
            look(signed);
            writeAll(signed);
            status(BatchStatus.PROVING_CANDIDATE);
            prove(signed, false);
            if (rehearsal()) {
                rehearse(batch, signed);
                return;
            }
            status(BatchStatus.COMMITTING);
            publish(batch, signed);
            signOut(signed);
            status(BatchStatus.PROVING_RUNNING);
            provePublished(batch);
        } catch (RunStop stop) {
            if (noDiscard) {
                throw stop;
            }
            if (!sessionHolds) {
                signOut(signed);
                throw stop;
            }
            if (!discard(batch, signed, null)) {
                throw RunStop.unclear(stop.reason());
            }
            throw stop;
        }
    }

    @Override
    public final String doneReason() {
        return doneReason;
    }

    /**
     * One changing request with its ledger row and item. {@code settle} is the one read after a lost answer; it answers
     * only when it shows the change. Shown or not, a change without an answer is never published.
     */
    final <T> T change(int seq, Step step, String operation, String target, Supplier<Reply<T>> call,
            Function<T, String> uid, Supplier<Optional<T>> settle) {
        Reply<T> reply = frame.change(frame.key(BATCH, "item-" + seq, step, takeBack), operation, target, call, uid,
                () -> mark(seq, RuleStatus.INTENT, "", null));
        switch (reply) {
            case Reply.Accepted<T> accepted -> {
                sessionHolds = true;
                mark(seq, RuleStatus.WRITTEN, "", madeUid(uid, accepted.value()));
                return accepted.value();
            }
            case Reply.Refused<T> refused -> {
                sessionHolds = true;
                mark(seq, RuleStatus.REFUSED, "REFUSED_" + refused.code(), null);
                refused(step, refused.code());
                throw RunStop.stopped("REFUSED_" + refused.code());
            }
            case Reply.NotSent<T> notSent -> {
                if (records.item(jobId, seq).state() == RuleStatus.INTENT) {
                    mark(seq, RuleStatus.PLANNED, "NOT_SENT", null);
                }
                throw RunStop.stopped(notSent.reason());
            }
            case Reply.Unclear<T> lost -> {
                sessionHolds = true;
                mark(seq, RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER", null);
                Optional<T> settled = settle.get();
                if (settled.isEmpty()) {
                    throw RunStop.unclear("WRITE_UNCLEAR");
                }
                frame.settled();
                frame.tell("the read shows the change", target, "written, to be discarded");
                mark(seq, RuleStatus.WRITTEN, "", madeUid(uid, settled.get()));
                frame.note("the answer to a change was lost, so a warning cannot be ruled out; nothing is published");
                throw RunStop.stopped(switch (step) {
                    case RULE_CREATE -> "CREATION_ANSWER_LOST";
                    case RULE_DISABLE -> "DISABLE_ANSWER_LOST";
                    case RULE_ENABLE -> "ENABLE_ANSWER_LOST";
                    default -> "DELETE_ANSWER_LOST";
                });
            }
        }
    }

    private static <T> String madeUid(Function<T, String> uid, T value) {
        String made = uid.apply(value);
        return made.isEmpty() ? null : made;
    }

    /** A warning is never passed over; {@code warnings} are the manager's own words. */
    final void notWarned(List<String> warnings) {
        if (!warnings.isEmpty()) {
            frame.note(RuleChangeLiveLines.MANAGER_WARNING + String.join("; ", warnings));
            throw warned();
        }
    }

    final RunStop warned() {
        frame.note("the manager answered with a warning; a warning is never passed over; nothing is published");
        return RunStop.stopped("MANAGER_WARNED");
    }

    final RunStop failed(List<String> failed) {
        frame.note("the proof failed: " + String.join(", ", failed.stream().distinct().toList()));
        return RunStop.stopped("PROOF_" + failed.get(0));
    }

    private void publish(ApprovedBatch batch, Signed signed) {
        Reply<String> reply = frame.change(frame.key(BATCH, "", Step.COMMIT, takeBack),
                "publish the changes of our session", batch.targetName(),
                () -> CpWriteRun.reply(signed.client().publish(signed.session())), Function.identity());
        String task = switch (reply) {
            case Reply.Accepted<String> accepted -> accepted.value();
            case Reply.Refused<String> refused -> throw RunStop.stopped("PUBLISH_REFUSED_" + refused.code());
            case Reply.NotSent<String> notSent -> throw RunStop.stopped(notSent.reason());
            case Reply.Unclear<String> lost -> {
                noDiscard = true;
                throw notProven("PUBLISH_UNCLEAR");
            }
        };
        CpTask.State end = follow(signed, task);
        if (end == CpTask.State.FAILED) {
            throw RunStop.stopped("PUBLISH_FAILED");
        }
        noDiscard = true;
        if (end != CpTask.State.SUCCEEDED) {
            throw notProven(end == CpTask.State.PARTIALLY_SUCCEEDED ? "PUBLISH_PARTIAL" : "PUBLISH_END_NOT_SEEN");
        }
    }

    /** Never published again and never discarded. */
    private RunStop notProven(String reason) {
        written(RuleStatus.UNCLEAR, "PUBLISH_NOT_PROVEN");
        frame.note("Publish not proven.");
        return RunStop.unclear(reason);
    }

    private void provePublished(ApprovedBatch batch) {
        try {
            Signed read = signIn(batch, true, true);
            prove(read, true);
            proven();
            signOut(read);
        } catch (RunStop unproven) {
            written(RuleStatus.UNCLEAR, "PUBLISHED_STATE_NOT_PROVEN");
            throw RunStop.unclear("PUBLISHED_STATE_NOT_PROVEN");
        }
        doneReason = ApprovedJobs.PUBLISHED;
        frame.note("published and proven in a new session; not installed");
    }

    private void rehearse(ApprovedBatch batch, Signed signed) {
        // Opened before the discard: only now can it be seen whether another session finds the old rules locked.
        Signed other = null;
        try {
            other = signIn(batch, true, false);
        } catch (RunStop unread) {
            frame.note("a second session could not be opened: " + unread.reason());
        }
        lookFromOutside(other);
        noDiscard = true;
        if (!discard(batch, signed, other)) {
            if (other != null) {
                signOut(other);
            }
            throw RunStop.unclear("DISCARD_NOT_PROVEN");
        }
        doneReason = ApprovedJobs.REHEARSAL_DONE;
        frame.note("rehearsal: nothing was published");
    }

    /**
     * Discards our own session only, signs out and looks in a read-only one that nothing was left. False when either is
     * not certain. {@code read} is a read-only session that is already open, or {@code null}.
     */
    private boolean discard(ApprovedBatch batch, Signed signed, Signed read) {
        try {
            Reply<Integer> reply = frame.cleanup(frame.key(BATCH, "", Step.LOCK_REMOVE, takeBack),
                    "discard the changes of our own session", batch.targetName(),
                    () -> CpWriteRun.reply(signed.client().discard(signed.session())), String::valueOf);
            if (!(reply instanceof Reply.Accepted<Integer> counted)) {
                frame.note("the discard was not confirmed");
                return false;
            }
            fact("T9", "DISCARDED_CHANGES", Integer.toString(counted.value()));
            signOut(signed);
            Signed look = read != null ? read : signIn(batch, true, true);
            boolean clean = asBefore(look);
            for (ApprovedJobs.WriteItem item : items) {
                RuleStatus was = records.item(jobId, item.seq()).state();
                if (was == RuleStatus.WRITTEN || was == RuleStatus.INTENT || was == RuleStatus.UNCLEAR && clean) {
                    mark(item.seq(), clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR,
                            clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED", null);
                }
            }
            signOut(look);
            frame.note(clean ? "a new session shows that nothing was changed" : "something may be left");
            return clean;
        } catch (RunStop stop) {
            frame.note("the discard could not be done or proven: " + stop.reason());
            return false;
        }
    }

    // ---- restart, comparison and decisions ----------------------------------------------------------------------

    @Override
    public final void commitAgain(ApprovedBatch batch) {
        throw RunStop.unclear("BATCH_SESSION_IS_GONE");
    }

    @Override
    public final void takeBack(ApprovedBatch batch) {
        throw RunStop.unclear("BATCH_SESSION_IS_GONE");
    }

    @Override
    public final void releaseLock(ApprovedBatch batch) {
        // The publish or the discard of a session released what it held.
    }

    /** After the process died: reads only. The dead session cannot be taken up again. */
    @Override
    public final boolean inspect(ApprovedBatch batch) {
        List<ChangeLedger.Row> rows = frame.rows(BATCH).stream()
                .filter(row -> !row.outcome().equals(Optional.of(ChangeLedger.Outcome.NOT_SENT))).toList();
        Optional<ChangeLedger.Row> publish = rows.stream().filter(row -> row.key().step() == Step.COMMIT
                && !row.outcome().equals(Optional.of(ChangeLedger.Outcome.REFUSED))).reduce((first, last) -> last);
        boolean discarded = rows.stream()
                .anyMatch(row -> row.key().step() == Step.LOCK_REMOVE && CpWriteRun.accepted(row));
        boolean changed = rows.stream().anyMatch(row -> row.key().step() != Step.COMMIT
                && row.key().step() != Step.LOCK_REMOVE);
        if (publish.isPresent()) {
            afterRestart = publishedAfterRestart(batch, publish.get()) ? JobStatus.DONE : JobStatus.UNCLEAR;
        } else if (discarded) {
            afterRestart = discardedAfterRestart(batch) ? JobStatus.STOPPED : JobStatus.UNCLEAR;
        } else if (changed) {
            written(RuleStatus.UNCLEAR, "SESSION_LEFT");
            frame.note("a session of this account may hold changes and locks; discard it on the manager");
            afterRestart = JobStatus.UNCLEAR;
        } else {
            afterRestart = JobStatus.STOPPED;
        }
        if (afterRestart == JobStatus.DONE) {
            doneReason = ApprovedJobs.PUBLISHED;
        }
        status(afterRestart == JobStatus.DONE ? BatchStatus.DONE
                : afterRestart == JobStatus.STOPPED ? BatchStatus.STOPPED : BatchStatus.UNCLEAR);
        return afterRestart != JobStatus.UNCLEAR;
    }

    /** A job without a request sent nothing; it stops. */
    @Override
    public final Optional<JobStatus> endAfterRestart(boolean proven) {
        if (!proven) {
            return Optional.of(JobStatus.UNCLEAR);
        }
        return Optional.of(afterRestart == null ? JobStatus.STOPPED : afterRestart);
    }

    private boolean publishedAfterRestart(ApprovedBatch batch, ChangeLedger.Row publish) {
        boolean proven = false;
        try {
            boolean remembered = remember();
            Signed read = signIn(batch, true, true);
            CpTask.State end = CpWriteRun.accepted(publish) ? follow(read, publish.detail()) : CpTask.State.UNKNOWN;
            if (end == CpTask.State.SUCCEEDED && remembered) {
                prove(read, true);
                proven();
                proven = true;
            }
            signOut(read);
        } catch (RunStop unread) {
            frame.note("the published state could not be proven: " + unread.reason());
        }
        if (!proven) {
            written(RuleStatus.UNCLEAR, "PUBLISH_NOT_PROVEN");
        }
        return proven;
    }

    private boolean discardedAfterRestart(ApprovedBatch batch) {
        boolean clean = false;
        try {
            if (remember()) {
                Signed read = signIn(batch, true, true);
                clean = asBefore(read);
                signOut(read);
            }
        } catch (RunStop unread) {
            frame.note("the discard could not be proven: " + unread.reason());
        }
        written(clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR, clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED");
        return clean;
    }

    /** For an unclear job: what of the order is published now. Reads only; no state changes. */
    @Override
    public final void compare(ApprovedBatch batch) {
        if (!remember()) {
            return;
        }
        Signed read = signIn(batch, true, false);
        for (ApprovedJobs.WriteItem item : items) {
            VendorDriver.Compared result = compared(read, item);
            mark(item.seq(), records.item(jobId, item.seq()).state(), "COMPARE_" + result.name(), null);
            frame.tell("compare with what the job wanted and what it was", item.name(), result.name());
        }
        signOut(read);
    }

    // ---- requests -----------------------------------------------------------------------------------------------

    private Signed signIn(ApprovedBatch batch, boolean readOnly, boolean followUp) {
        CpConnector.Connection connection = connector.connect(job, batch.targetName());
        CpRuleChangeClient client = connection.client();
        client.journal(frame::journal);
        if (followUp) {
            client.followPublishSentEarlier();
        }
        try {
            Supplier<Reply<CpSession>> login = () -> CpWriteRun.reply(client.login(connection.account(),
                    connection.password(), "Overwatch rule change job " + jobId, purpose, readOnly));
            String operation = "sign in to the domain" + (readOnly ? ", read only" : "");
            Reply<CpSession> answer = followUp ? frame.followUp(operation, batch.targetName(), login)
                    : frame.read(operation, batch.targetName(), login);
            return new Signed(client, CpWriteRun.need(answer), connection.account());
        } finally {
            Arrays.fill(connection.password(), '\0');
        }
    }

    private void signOut(Signed signed) {
        if (!signedOut.add(signed.session().sid())) {
            return;
        }
        Reply<CpRuleChangeClient.Done> answer = frame.followUp("sign out", "",
                () -> CpWriteRun.reply(signed.client().logout(signed.session())));
        if (!(answer instanceof Reply.Accepted<CpRuleChangeClient.Done>)) {
            frame.note("the sign-out was not answered; the session ends by itself");
        }
    }

    final Reply<CpRule> readRule(Signed signed, String layerUid, String ruleUid, String name, boolean followUp) {
        Supplier<Reply<CpRule>> call = () -> CpWriteRun.reply(
                signed.client().showAccessRule(signed.session(), layerUid, ruleUid));
        return followUp ? frame.followUp("read the rule", name, call) : frame.read("read the rule", name, call);
    }

    final List<CpRulebasePage.Row> rulebase(Signed signed, String layerUid, boolean followUp) {
        return CpWriteRun.rulebase(frame, signed.client(), signed.session(), layerUid, followUp).rules();
    }

    static List<String> uids(List<CpRulebasePage.Row> rows) {
        return rows.stream().map(CpRulebasePage.Row::uid).toList();
    }

    private CpTask.State follow(Signed signed, String task) {
        return CpWriteRun.follow(frame, signed.client(), signed.session(), task, job.settings().commitWait());
    }

    // ---- the old rules ------------------------------------------------------------------------------------------

    /** The other enabled rules between {@code from} and the last old rule, in the order of the layer. */
    final List<String> between(List<CpRulebasePage.Row> rows, String from) {
        List<String> old = merge.oldRules().stream().map(RuleChangeDigest.OldRule::uid).toList();
        List<String> uids = uids(rows);
        int first = uids.indexOf(from);
        int last = uids.indexOf(old.get(old.size() - 1));
        List<String> between = new ArrayList<>();
        for (int at = first + 1; first >= 0 && at < last; at++) {
            if (rows.get(at).enabled() && !old.contains(uids.get(at))) {
                between.add(uids.get(at));
            }
        }
        return between;
    }

    /** All of them stand in the layer, in the order of the approval. */
    final boolean inOrder(List<String> uids) {
        int before = -1;
        for (RuleChangeDigest.OldRule old : merge.oldRules()) {
            int at = uids.indexOf(old.uid());
            if (at <= before) {
                return false;
            }
            before = at;
        }
        return true;
    }

    /** One old rule as the order wants it read; a rule that is gone stops the job and is named. */
    final CpRule readOld(RuleChangeDigest.OldRule old, Reply<CpRule> read, String goneCode) {
        if (CpWriteRun.notThere(read)) {
            throw named(old, "The old rule is gone.", goneCode);
        }
        CpRule rule = CpWriteRun.need(read);
        if (rule.lock() != CpLockState.UNLOCKED) {
            throw named(old, "Locked by another session", "LOCKED_BY_ANOTHER_SESSION");
        }
        return rule;
    }

    final RunStop named(RuleChangeDigest.OldRule old, String words, String code) {
        frame.tell("compare the old rule with the approval", old.name(), words);
        return RunStop.stopped(code);
    }

    /** What stands for this old rule: its content as before, and enabled with the one or disabled with the other comment. */
    static boolean stands(CpRule now, CpRule before, boolean enabled, String comment) {
        return now.contentDigest().equals(before.contentDigest()) && now.enabled() == enabled
                && now.comments().equals(comment);
    }

    static RuleCopies.RuleCopy copy(CpRule rule, String name, List<String> uids) {
        return new RuleCopies.RuleCopy(rule.uid(), name, rule.layerUid(), uids.indexOf(rule.uid()) + 1,
                rule.stored().json(), rule.comments(), null, null);
    }

    /** Copy first: rules in full, request bodies and the order of the layer, all or nothing. */
    final void store(List<RuleCopies.RuleCopy> copies, String layer, List<String> uids) {
        try {
            frame.copies().store(jobId, BATCH, new RuleCopies.Stored(copies, List.of(new RuleCopies.Baseline(layer,
                    uids.stream().map(uid -> new RuleCopies.Seen(uid, "", "")).toList(), List.of()))));
        } catch (RuntimeException unstored) {
            throw RunStop.stopped("RULE_COPY_NOT_STORED");
        }
        frame.note("copy of the rules and of the requests stored");
    }

    // ---- records ------------------------------------------------------------------------------------------------

    private void status(BatchStatus status) {
        frame.states().setBatch(jobId, BATCH, status);
    }

    final int mergedItem() {
        return items.stream().filter(item -> "RULE".equals(item.kind())).findFirst().map(ApprovedJobs.WriteItem::seq)
                .orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    /** The item of the old rule at this place of the order. */
    final int oldItem(int place) {
        List<ApprovedJobs.WriteItem> old = items.stream().filter(item -> "OLD_RULE".equals(item.kind())).toList();
        if (old.size() != merge.oldRules().size()) {
            throw RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM");
        }
        return old.get(place).seq();
    }

    final RuleChangeDigest.OldRule oldRule(ApprovedJobs.WriteItem item) {
        for (int i = 0; i < merge.oldRules().size(); i++) {
            if (oldItem(i) == item.seq()) {
                return merge.oldRules().get(i);
            }
        }
        throw RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM");
    }

    final void mark(int seq, RuleStatus status, String note, String managerUid) {
        records.setItem(jobId, seq, status, note, managerUid);
    }

    /** Every item this job wrote, or meant to, gets the state. */
    final void written(RuleStatus status, String note) {
        for (ApprovedJobs.WriteItem item : items) {
            RuleStatus was = records.item(jobId, item.seq()).state();
            if (was == RuleStatus.INTENT || was == RuleStatus.WRITTEN
                    || was == RuleStatus.UNCLEAR && status != RuleStatus.UNCLEAR) {
                mark(item.seq(), status, note, null);
            }
        }
    }

    /** A code word or a number, only of a rehearsal. */
    final void fact(String test, String fact, String value) {
        if (rehearsal()) {
            records.fact(jobId, test, fact.length() > 60 ? fact.substring(0, 60) : fact, value);
        }
    }
}
