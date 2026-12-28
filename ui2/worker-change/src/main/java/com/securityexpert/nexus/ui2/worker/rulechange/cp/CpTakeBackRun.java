package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
 * The take back of a finished Check Point write job ({@code RULE_CHANGE_JOBS_CONTRACT_V2} section 5): one session, at most
 * one publish. It removes only the rules that job created, by the UID recorded when they were proven, and leaves one that
 * is not as it was written. The old comment goes back only when the current one is exactly what that job wrote. Created
 * objects stay. A changing request is sent once. A lost answer is never a success: a read says whether the change is
 * there, and either way the session is discarded and nothing is published. A rule the manager does not show in full
 * stops the job before anything is changed. The result is proven in a new read-only session.
 */
final class CpTakeBackRun implements VendorDriver.VendorRun {

    private static final int BATCH = 1;
    static final String NOTHING = "NOTHING_TO_TAKE_BACK";
    private static final Set<String> NOT_OF_THE_RULE = Set.of("layer", "position");

    private final CpConnector connector;
    private final WriteRecords records;
    private final RunFrame frame;
    private final ApprovedJobs.ApprovedJob job;
    private final ApprovedJobs.TakeBackOrder takeBack;
    private final RuleChangeDigest.TakeBack order;
    private final String jobId;
    private final Set<String> signedOut = new HashSet<>();
    /** A change was sent in our session: whatever stops the run now discards it. */
    private boolean sessionHolds;
    /** The publish was sent and may have happened, or the discard was already tried. */
    private boolean noDiscard;
    private String doneReason = "";
    private JobStatus afterRestart;

    CpTakeBackRun(CpConnector connector, WriteRecords records, RunFrame frame) {
        this.connector = Objects.requireNonNull(connector, "connector");
        this.records = Objects.requireNonNull(records, "records");
        this.frame = Objects.requireNonNull(frame, "frame");
        this.job = frame.job();
        this.takeBack = job.takeBack().orElseThrow();
        this.order = takeBack.order();
        this.jobId = job.jobId();
    }

    private record Signed(CpRuleChangeClient client, CpSession session) {
    }

    /**
     * What the write job kept: the old rule as it was before it, and each rule as it was sent.
     *
     * @param sent by item number, with the UIDs of the objects that job created
     */
    private record Source(String layer, CpRule old, String oldComment, Map<Integer, ObjectNode> sent) {
    }

    /**
     * What stands on the manager before the first change.
     *
     * @param old     the old rule, empty when it is gone
     * @param uids    the rules of its layer, in order
     * @param remove  the rules to remove, by item number
     * @param comment the comment to put back, {@code null} when it stays
     */
    private record Before(String layer, Optional<CpRule> old, List<String> uids, Map<Integer, CpRule> remove,
            String comment) {
    }

    // ---- the run ------------------------------------------------------------------------------------------------

    @Override
    public void run(ApprovedBatch batch) {
        sessionHolds = false;
        noDiscard = false;
        Source source = source();
        Signed signed = signIn(batch, false, false);
        Before before = null;
        try {
            status(BatchStatus.WRITING);
            before = look(signed, source);
            if (before.remove().isEmpty() && before.comment() == null) {
                doneReason = NOTHING;
                frame.note("nothing of the write job is left to take back; nothing is written");
                signOut(signed);
                return;
            }
            store(before);
            writeAll(signed, before);
            status(BatchStatus.PROVING_CANDIDATE);
            prove(signed, before, false);
            status(BatchStatus.COMMITTING);
            publish(batch, signed);
            signOut(signed);
            status(BatchStatus.PROVING_RUNNING);
            provePublished(batch, before);
        } catch (RunStop stop) {
            if (noDiscard) {
                throw stop;
            }
            if (!sessionHolds) {
                signOut(signed);
                throw stop;
            }
            if (!discard(batch, signed, before)) {
                throw RunStop.unclear(stop.reason());
            }
            throw stop;
        }
    }

    @Override
    public String doneReason() {
        return doneReason;
    }

    /** The stored copies of the write job; without them nothing can be compared, so nothing is removed. */
    private Source source() {
        String sourceJob = order.sourceJobId();
        RuleCopies.RuleCopy kept = frame.copies().copyOf(sourceJob, order.anchorUid()).orElseThrow(this::noCopy);
        CpRule old = CpWriteRun.parsed(kept.content()).orElseThrow(this::noCopy);
        Map<String, String> objects = new LinkedHashMap<>();
        for (ApprovedJobs.WriteItem item : items("OBJECT")) {
            String uid = records.item(sourceJob, item.seq()).managerUid();
            if (uid != null) {
                objects.put("new:" + item.name(), uid);
            }
        }
        Map<Integer, ObjectNode> sent = new LinkedHashMap<>();
        for (ApprovedJobs.WriteItem item : items("RULE")) {
            ObjectNode body = frame.copies().copyOf(sourceJob, "item-" + item.seq())
                    .flatMap(copy -> object(copy.content())).orElseThrow(this::noCopy);
            for (String column : List.of("source", "destination", "service")) {
                List<String> cell = new ArrayList<>();
                body.path(column).forEach(one -> cell.add(objects.getOrDefault(one.asText(), one.asText())));
                cell.forEach(body.putArray(column)::add);
            }
            sent.put(item.seq(), body);
        }
        return new Source(kept.rulebase(), old, Objects.requireNonNullElse(kept.oldText(), ""), sent);
    }

    private RunStop noCopy() {
        frame.note("the stored copies of the write job could not be read; a person takes the rules back on the manager");
        return RunStop.stopped("SOURCE_COPY_NOT_FOUND");
    }

    private static Optional<ObjectNode> object(String json) {
        try {
            return CpParsers.JSON.readTree(json) instanceof ObjectNode node ? Optional.of(node) : Optional.empty();
        } catch (JsonProcessingException unreadable) {
            return Optional.empty();
        }
    }

    /** Reads only. What is not taken back is marked here, with the reason; the old rule only warns. */
    private Before look(Signed signed, Source source) {
        Reply<CpRule> read = frame.read("read the old rule", takeBack.anchorName(),
                () -> CpWriteRun.reply(signed.client().showAccessRule(signed.session(), source.layer(),
                        order.anchorUid())));
        Optional<CpRule> old = CpWriteRun.notThere(read) ? Optional.empty() : Optional.of(CpWriteRun.need(read));
        if (old.isEmpty()) {
            warn("The old rule is gone.");
        } else {
            if (!old.get().enabled()) {
                warn("The old rule is disabled.");
            }
            if (!old.get().contentDigest().equals(source.old().contentDigest())) {
                warn("The old rule changed since the write.");
            }
        }
        List<String> uids = rulebase(signed, source.layer(), false);
        Map<Integer, CpRule> remove = new LinkedHashMap<>();
        for (ApprovedJobs.WriteItem item : items("RULE")) {
            String uid = uid(item);
            Optional<CpRule> now = Optional.empty();
            if (uids.contains(uid)) {
                Reply<CpRule> rule = readRule(signed, source.layer(), uid, item.name(), false);
                if (!CpWriteRun.notThere(rule)) {
                    now = Optional.of(CpWriteRun.need(rule));
                }
            }
            // A condition the answer does not show is not "unrestricted", so such a rule is not taken for ours.
            if (now.isPresent() && !CpWriteRun.showsConditions(CpWriteRun.json(now.get()))) {
                frame.tell("check that the rule can be read in full", item.name(), "RULE_CONDITION_NOT_SHOWN");
                throw RunStop.stopped("RULE_CONDITION_NOT_SHOWN");
            }
            String left = now.isEmpty() ? "ALREADY_GONE"
                    : now.get().lock() != CpLockState.UNLOCKED ? "LOCKED_BY_ANOTHER_SESSION"
                            : differs(now.get(), source.sent().get(item.seq()), source.old()).orElse(null);
            if (left == null) {
                remove.put(item.seq(), now.get());
            } else {
                skip(item, left);
            }
        }
        String comment = null;
        for (ApprovedJobs.WriteItem item : items("LABEL")) {
            String left = old.isEmpty() ? "OLD_RULE_GONE"
                    : !old.get().comments().equals(order.writtenComment()) ? "COMMENT_CHANGED"
                            : old.get().lock() != CpLockState.UNLOCKED ? "LOCKED_BY_ANOTHER_SESSION" : null;
            if (left == null) {
                comment = source.oldComment();
            } else {
                skip(item, left);
            }
        }
        return new Before(source.layer(), old, uids, remove, comment);
    }

    private void warn(String words) {
        frame.tell("look at the old rule", takeBack.anchorName(), words
                + " Removing the new rules may stop their traffic at the next installation.");
    }

    private void skip(ApprovedJobs.WriteItem item, String reason) {
        mark(item.seq(), RuleStatus.SKIPPED, reason);
        frame.tell("left as it is", "LABEL".equals(item.kind()) ? takeBack.anchorName() : item.name(), reason);
    }

    /**
     * What of a rule is not what was written: its name, comment or enabled state, or anything it matches or does. A field
     * the job did not send is accepted only when the manager puts it in by itself or the old rule held the same.
     */
    static Optional<String> differs(CpRule now, ObjectNode sent, CpRule old) {
        if (!now.name().equals(sent.path("name").asText())) {
            return Optional.of("NAME_CHANGED");
        }
        if (!now.comments().equals(sent.path("comments").asText())) {
            return Optional.of("COMMENT_CHANGED");
        }
        if (!now.enabled()) {
            return Optional.of("DISABLED");
        }
        CpStoredRule stored = now.stored();
        Optional<ObjectNode> fields = now.inlineLayer().isEmpty() && stored.unknownFields().isEmpty()
                && stored.missingFields().isEmpty() ? stored.addFields() : Optional.empty();
        if (fields.isEmpty()) {
            return Optional.of("CONTENT_CHANGED");
        }
        ObjectNode before = old.stored().addFields().orElseGet(CpParsers.JSON::createObjectNode);
        Set<String> names = new HashSet<>();
        fields.get().fieldNames().forEachRemaining(names::add);
        sent.fieldNames().forEachRemaining(names::add);
        names.removeAll(NOT_OF_THE_RULE);
        boolean same = names.stream().allMatch(name -> sent.has(name)
                ? fields.get().has(name) && same(sent.get(name), fields.get().get(name))
                : before.has(name) && same(before.get(name), fields.get().get(name)));
        return same ? Optional.empty() : Optional.of("CONTENT_CHANGED");
    }

    /** A list of references is a set. */
    private static boolean same(JsonNode one, JsonNode other) {
        if (!one.isArray() || !other.isArray()) {
            return one.equals(other);
        }
        Set<JsonNode> left = new HashSet<>();
        Set<JsonNode> right = new HashSet<>();
        one.forEach(left::add);
        other.forEach(right::add);
        return left.equals(right);
    }

    // ---- copy first ---------------------------------------------------------------------------------------------

    private void store(Before before) {
        List<RuleCopies.RuleCopy> copies = new ArrayList<>();
        before.old().ifPresent(old -> copies.add(new RuleCopies.RuleCopy(order.anchorUid(),
                Objects.requireNonNullElse(takeBack.anchorName(), ""), before.layer(),
                before.uids().indexOf(order.anchorUid()) + 1, old.stored().json(), old.comments(), null, null)));
        before.remove().values().forEach(rule -> copies.add(new RuleCopies.RuleCopy(rule.uid(), rule.name(),
                before.layer(), before.uids().indexOf(rule.uid()) + 1, rule.stored().json(), rule.comments(), null,
                null)));
        try {
            frame.copies().store(jobId, BATCH, new RuleCopies.Stored(copies, List.of(new RuleCopies.Baseline(
                    before.layer(), before.uids().stream().map(uid -> new RuleCopies.Seen(uid, "", "")).toList(),
                    List.of()))));
        } catch (RuntimeException unstored) {
            throw RunStop.stopped("RULE_COPY_NOT_STORED");
        }
        frame.note("copy of " + copies.size() + " rules stored");
    }

    // ---- the writes ---------------------------------------------------------------------------------------------

    /** The old comment first, then the rules. */
    private void writeAll(Signed signed, Before before) {
        CpRuleChangeClient client = signed.client();
        CpSession session = signed.session();
        if (before.comment() != null) {
            int seq = items("LABEL").get(0).seq();
            CpRuleChangeClient.AddedRule put = change(seq, Step.RULE_COMMENT, "put the old comment back",
                    takeBack.anchorName(),
                    () -> CpWriteRun.reply(client.setComment(session, before.layer(), order.anchorUid(),
                            before.comment())),
                    () -> {
                        CpRule now = CpWriteRun.need(readRule(signed, before.layer(), order.anchorUid(),
                                takeBack.anchorName(), false));
                        return now.comments().equals(before.comment())
                                ? Optional.of(new CpRuleChangeClient.AddedRule(now, false)) : Optional.empty();
                    });
            if (put.warned()) {
                frame.note("the manager answered with a warning; a warning is never passed over");
                throw RunStop.stopped("MANAGER_WARNED");
            }
            if (!put.rule().comments().equals(before.comment())) {
                throw RunStop.stopped("COMMENT_NOT_KEPT");
            }
        }
        before.remove().forEach((seq, rule) -> {
            CpRuleChangeClient.Done removed = change(seq, Step.RULE_DELETE, "remove the rule the write job created",
                    rule.name(),
                    () -> CpWriteRun.reply(client.deleteRule(session, before.layer(), rule.uid())),
                    () -> CpWriteRun.notThere(readRule(signed, before.layer(), rule.uid(), rule.name(), false))
                            ? Optional.of(new CpRuleChangeClient.Done()) : Optional.empty());
            if (!removed.warnings().isEmpty()) {
                frame.note(RuleChangeLiveLines.MANAGER_WARNING + String.join("; ", removed.warnings()));
                frame.note("the manager answered with a warning; a warning is never passed over; nothing is published");
                throw RunStop.stopped("MANAGER_WARNED");
            }
        });
    }

    /**
     * One changing request with its ledger row and item. A lost answer may have held a warning: {@code settle}, a read
     * that answers only when it shows the change, decides between a discard and {@code UNCLEAR}, never success.
     */
    private <T> T change(int seq, Step step, String operation, String target, Supplier<Reply<T>> call,
            Supplier<Optional<T>> settle) {
        Reply<T> reply = frame.change(frame.key(BATCH, "item-" + seq, step, true), operation, target, call,
                value -> "", () -> mark(seq, RuleStatus.INTENT, ""));
        switch (reply) {
            case Reply.Accepted<T> accepted -> {
                sessionHolds = true;
                mark(seq, RuleStatus.WRITTEN, "");
                return accepted.value();
            }
            case Reply.Refused<T> refused -> {
                sessionHolds = true;
                mark(seq, RuleStatus.REFUSED, "REFUSED_" + refused.code());
                throw RunStop.stopped("REFUSED_" + refused.code());
            }
            case Reply.NotSent<T> notSent -> {
                if (records.item(jobId, seq).state() == RuleStatus.INTENT) {
                    mark(seq, RuleStatus.PLANNED, "NOT_SENT");
                }
                throw RunStop.stopped(notSent.reason());
            }
            case Reply.Unclear<T> lost -> {
                sessionHolds = true;
                mark(seq, RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER");
                Optional<T> settled = settle.get();
                if (settled.isEmpty()) {
                    throw RunStop.unclear("WRITE_UNCLEAR");
                }
                frame.settled();
                frame.tell("the read shows the change", target, "written, to be discarded");
                mark(seq, RuleStatus.WRITTEN, "");
                frame.note("the answer to a change was lost, so a warning cannot be ruled out; nothing is published");
                throw RunStop.stopped(step == Step.RULE_COMMENT ? "COMMENT_ANSWER_LOST" : "DELETE_ANSWER_LOST");
            }
        }
    }

    // ---- the proof ----------------------------------------------------------------------------------------------

    /** Every removed UID is not found, the old rule reads as expected, and the other rules keep their order. */
    private void prove(Signed signed, Before before, boolean published) {
        List<String> failed = new ArrayList<>();
        for (CpRule rule : before.remove().values()) {
            if (!CpWriteRun.notThere(readRule(signed, before.layer(), rule.uid(), rule.name(), published))) {
                failed.add("REMOVED_RULE_IS_THERE");
            }
        }
        Reply<CpRule> read = readRule(signed, before.layer(), order.anchorUid(), takeBack.anchorName(), published);
        if (before.old().isPresent()) {
            CpRule was = before.old().get();
            CpRule now = CpWriteRun.need(read);
            if (!now.contentDigest().equals(was.contentDigest()) || now.enabled() != was.enabled()
                    || !now.comments().equals(Objects.requireNonNullElse(before.comment(), was.comments()))) {
                failed.add("OLD_RULE_DIFFERS");
            }
        }
        List<String> expected = new ArrayList<>(before.uids());
        before.remove().values().forEach(rule -> expected.remove(rule.uid()));
        if (!rulebase(signed, before.layer(), published).equals(expected)) {
            failed.add("RULE_ORDER_DIFFERS");
        }
        if (!failed.isEmpty()) {
            frame.note("the proof failed: " + String.join(", ", failed.stream().distinct().toList()));
            throw RunStop.stopped("PROOF_" + failed.get(0));
        }
        frame.note(before.remove().size() + " rules read back as removed");
    }

    private void publish(ApprovedBatch batch, Signed signed) {
        Reply<String> reply = frame.change(frame.key(BATCH, "", Step.COMMIT, true), "publish the changes of our session",
                batch.targetName(), () -> CpWriteRun.reply(signed.client().publish(signed.session())),
                Function.identity());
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

    private void provePublished(ApprovedBatch batch, Before before) {
        try {
            Signed read = signIn(batch, true, true);
            prove(read, before, true);
            proven(before);
            signOut(read);
        } catch (RunStop unproven) {
            written(RuleStatus.UNCLEAR, "PUBLISHED_STATE_NOT_PROVEN");
            throw RunStop.unclear("PUBLISHED_STATE_NOT_PROVEN");
        }
        doneReason = ApprovedJobs.PUBLISHED;
        frame.note("published and proven in a new session; not installed");
    }

    /** The items of this job are proven and those of the write job are taken back. */
    private void proven(Before before) {
        before.remove().keySet().forEach(seq -> {
            mark(seq, RuleStatus.PROVEN, "REMOVED");
            records.takenBack(order.sourceJobId(), seq, "REMOVED_BY_TAKE_BACK");
        });
        if (before.comment() != null) {
            int seq = items("LABEL").get(0).seq();
            mark(seq, RuleStatus.PROVEN, "OLD_COMMENT_BACK");
            records.takenBack(order.sourceJobId(), seq, "OLD_COMMENT_BACK");
        }
    }

    // ---- the discard --------------------------------------------------------------------------------------------

    /** Discards our own session only and looks in a read-only one that nothing was changed. */
    private boolean discard(ApprovedBatch batch, Signed signed, Before before) {
        try {
            Reply<Integer> reply = frame.cleanup(frame.key(BATCH, "", Step.LOCK_REMOVE, true),
                    "discard the changes of our own session", batch.targetName(),
                    () -> CpWriteRun.reply(signed.client().discard(signed.session())), String::valueOf);
            if (!(reply instanceof Reply.Accepted<Integer>)) {
                frame.note("the discard was not confirmed");
                return false;
            }
            signOut(signed);
            Signed look = signIn(batch, true, true);
            boolean clean = nothingChanged(look, before);
            for (ApprovedJobs.WriteItem item : takeBack.items()) {
                RuleStatus was = records.item(jobId, item.seq()).state();
                if (was == RuleStatus.WRITTEN || was == RuleStatus.INTENT || was == RuleStatus.UNCLEAR && clean) {
                    mark(item.seq(), clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR,
                            clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED");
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

    private boolean nothingChanged(Signed read, Before before) {
        if (!rulebase(read, before.layer(), true).equals(before.uids())) {
            return false;
        }
        for (CpRule rule : before.remove().values()) {
            if (CpWriteRun.need(readRule(read, before.layer(), rule.uid(), rule.name(), true))
                    .lock() != CpLockState.UNLOCKED) {
                return false;
            }
        }
        if (before.old().isEmpty()) {
            return true;
        }
        CpRule now = CpWriteRun.need(readRule(read, before.layer(), order.anchorUid(), takeBack.anchorName(), true));
        return now.lock() == CpLockState.UNLOCKED && now.comments().equals(before.old().get().comments())
                && now.contentDigest().equals(before.old().get().contentDigest());
    }

    // ---- restart, comparison and decisions ----------------------------------------------------------------------

    @Override
    public void commitAgain(ApprovedBatch batch) {
        throw RunStop.unclear("BATCH_SESSION_IS_GONE");
    }

    @Override
    public void takeBack(ApprovedBatch batch) {
        throw RunStop.unclear("BATCH_SESSION_IS_GONE");
    }

    @Override
    public void releaseLock(ApprovedBatch batch) {
        // The publish or the discard of a session released what it held.
    }

    /** After the process died: reads only. The dead session cannot be taken up again. */
    @Override
    public boolean inspect(ApprovedBatch batch) {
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

    @Override
    public Optional<JobStatus> endAfterRestart(boolean proven) {
        if (!proven) {
            return Optional.of(JobStatus.UNCLEAR);
        }
        return Optional.of(afterRestart == null ? JobStatus.STOPPED : afterRestart);
    }

    /** What stood there before the writes, from this job's own stored copy. */
    private Optional<Before> remembered() {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty() || stored.get().baselines().isEmpty()) {
            return Optional.empty();
        }
        Map<String, RuleCopies.RuleCopy> copies = new LinkedHashMap<>();
        stored.get().copies().forEach(copy -> copies.put(copy.ruleUid(), copy));
        Optional<CpRule> old = Optional.ofNullable(copies.get(order.anchorUid()))
                .flatMap(copy -> CpWriteRun.parsed(copy.content()));
        Map<Integer, CpRule> remove = new LinkedHashMap<>();
        for (ApprovedJobs.WriteItem item : items("RULE")) {
            Optional.ofNullable(copies.get(uid(item))).flatMap(copy -> CpWriteRun.parsed(copy.content()))
                    .ifPresent(rule -> remove.put(item.seq(), rule));
        }
        boolean restores = !items("LABEL").isEmpty() && old.isPresent()
                && old.get().comments().equals(order.writtenComment())
                && old.get().lock() == CpLockState.UNLOCKED;
        String comment = restores ? frame.copies().copyOf(order.sourceJobId(), order.anchorUid())
                .map(copy -> Objects.requireNonNullElse(copy.oldText(), "")).orElse(null) : null;
        if (restores && comment == null) {
            return Optional.empty();
        }
        return Optional.of(new Before(stored.get().baselines().get(0).rulebase(), old,
                stored.get().baselines().get(0).candidate().stream().map(RuleCopies.Seen::uid).toList(), remove,
                comment));
    }

    private boolean publishedAfterRestart(ApprovedBatch batch, ChangeLedger.Row publish) {
        boolean proven = false;
        try {
            Optional<Before> before = remembered();
            Signed read = signIn(batch, true, true);
            CpTask.State end = CpWriteRun.accepted(publish) ? follow(read, publish.detail()) : CpTask.State.UNKNOWN;
            if (end == CpTask.State.SUCCEEDED && before.isPresent()) {
                prove(read, before.get(), true);
                proven(before.get());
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
            Optional<Before> before = remembered();
            if (before.isPresent()) {
                Signed read = signIn(batch, true, true);
                clean = nothingChanged(read, before.get());
                signOut(read);
            }
        } catch (RunStop unread) {
            frame.note("the discard could not be proven: " + unread.reason());
        }
        written(clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR, clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED");
        return clean;
    }

    /** For an unclear job: what of the take back is published now. Reads only; no state changes. */
    @Override
    public void compare(ApprovedBatch batch) {
        Optional<Before> before = remembered();
        if (before.isEmpty()) {
            return;
        }
        Signed read = signIn(batch, true, false);
        for (Map.Entry<Integer, CpRule> rule : before.get().remove().entrySet()) {
            boolean gone = CpWriteRun.notThere(readRule(read, before.get().layer(), rule.getValue().uid(),
                    rule.getValue().name(), false));
            compared(rule.getKey(), rule.getValue().name(),
                    gone ? VendorDriver.Compared.WANTED_STATE : VendorDriver.Compared.EARLIER_STATE);
        }
        if (before.get().comment() != null) {
            CpRule now = CpWriteRun.need(readRule(read, before.get().layer(), order.anchorUid(),
                    takeBack.anchorName(), false));
            compared(items("LABEL").get(0).seq(), takeBack.anchorName(),
                    now.comments().equals(before.get().comment()) ? VendorDriver.Compared.WANTED_STATE
                            : now.comments().equals(order.writtenComment()) ? VendorDriver.Compared.EARLIER_STATE
                                    : VendorDriver.Compared.NEITHER);
        }
        signOut(read);
    }

    private void compared(int seq, String name, VendorDriver.Compared result) {
        mark(seq, records.item(jobId, seq).state(), "COMPARE_" + result.name());
        frame.tell("compare with what the job wanted and what it was", name, result.name());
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
                    connection.password(), "Overwatch rule change job " + jobId, "take back", readOnly));
            String operation = "sign in to the domain" + (readOnly ? ", read only" : "");
            Reply<CpSession> answer = followUp ? frame.followUp(operation, batch.targetName(), login)
                    : frame.read(operation, batch.targetName(), login);
            return new Signed(client, CpWriteRun.need(answer));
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

    private Reply<CpRule> readRule(Signed signed, String layerUid, String ruleUid, String name, boolean followUp) {
        Supplier<Reply<CpRule>> call = () -> CpWriteRun.reply(
                signed.client().showAccessRule(signed.session(), layerUid, ruleUid));
        return followUp ? frame.followUp("read the rule", name, call) : frame.read("read the rule", name, call);
    }

    private List<String> rulebase(Signed signed, String layerUid, boolean followUp) {
        return CpWriteRun.rulebase(frame, signed.client(), signed.session(), layerUid, followUp).rules().stream()
                .map(CpRulebasePage.Row::uid).toList();
    }

    private CpTask.State follow(Signed signed, String task) {
        return CpWriteRun.follow(frame, signed.client(), signed.session(), task, job.settings().commitWait());
    }

    // ---- records ------------------------------------------------------------------------------------------------

    private void status(BatchStatus status) {
        frame.states().setBatch(jobId, BATCH, status);
    }

    private List<ApprovedJobs.WriteItem> items(String kind) {
        return takeBack.items().stream().filter(item -> item.kind().equals(kind)).toList();
    }

    /** The UID the write job recorded for the rule of this item. */
    private String uid(ApprovedJobs.WriteItem item) {
        return order.rules().stream().filter(rule -> rule.name().equals(item.name()))
                .map(RuleChangeDigest.CreatedRule::uid).findFirst()
                .orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    private void mark(int seq, RuleStatus status, String note) {
        records.setItem(jobId, seq, status, note, null);
    }

    /** Every item this job changed, or meant to, gets the state. */
    private void written(RuleStatus status, String note) {
        for (ApprovedJobs.WriteItem item : takeBack.items()) {
            RuleStatus was = records.item(jobId, item.seq()).state();
            if (was == RuleStatus.INTENT || was == RuleStatus.WRITTEN
                    || was == RuleStatus.UNCLEAR && status != RuleStatus.UNCLEAR) {
                mark(item.seq(), status, note);
            }
        }
    }
}
