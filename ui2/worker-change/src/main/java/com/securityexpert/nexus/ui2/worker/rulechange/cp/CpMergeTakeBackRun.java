package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.Reply;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStop;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * The take back of a finished Check Point merge (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md section 5): the old rules
 * are enabled again with their old comments and read, and only then the merged rule is deleted. Refused, not skipped, when the
 * merged rule or an old rule is not what the merge left: the merged rule without its old rules would leave traffic without a
 * rule. Everything else is as for the merge.
 */
final class CpMergeTakeBackRun extends CpMergeSession {

    private final ApprovedJobs.TakeBackOrder takeBack;
    private final RuleChangeDigest.TakeBack order;
    private final RuleChangeDigest.Merge merge;
    private final RuleChangeDigest.CreatedRule created;
    private Source source;
    private Before before;

    CpMergeTakeBackRun(CpConnector connector, WriteRecords records, RunFrame frame) {
        super(connector, records, frame, frame.job().takeBack().orElseThrow().items(),
                frame.job().takeBack().orElseThrow().order().merge(), true, "take back");
        this.takeBack = frame.job().takeBack().orElseThrow();
        this.order = takeBack.order();
        this.merge = order.merge();
        this.created = order.rules().get(0);
    }

    /** What the merge kept: the old rules as they were before it, in policy order, and the merged rule as it was sent. */
    private record Source(String layer, List<CpRule> old, List<String> comments, ObjectNode sent) {
    }

    /** What stands on the manager before the first change. */
    private record Before(CpRule merged, List<String> ruleUids) {
    }

    /** The stored copies of the merge; without them nothing can be compared, so nothing is changed. */
    @Override
    void prepare() {
        before = null;
        String job = order.sourceJobId();
        List<CpRule> old = new ArrayList<>();
        List<String> comments = new ArrayList<>();
        String layer = null;
        for (RuleChangeDigest.OldRule wanted : merge.oldRules()) {
            RuleCopies.RuleCopy kept = frame.copies().copyOf(job, wanted.uid()).orElseThrow(this::noCopy);
            old.add(CpWriteRun.parsed(kept.content()).orElseThrow(this::noCopy));
            comments.add(Objects.requireNonNullElse(kept.oldText(), ""));
            layer = kept.rulebase();
        }
        ObjectNode sent = frame.copies().copyOf(job, "item-" + mergedItem())
                .flatMap(copy -> CpTakeBackRun.object(copy.content())).orElseThrow(this::noCopy);
        source = new Source(layer, old, comments, sent);
    }

    private RunStop noCopy() {
        frame.note("the stored copies of the merge could not be read; a person takes it back on the manager");
        return RunStop.stopped("SOURCE_COPY_NOT_FOUND");
    }

    // ---- reads only ---------------------------------------------------------------------------------------------

    @Override
    void look(Signed signed) {
        List<CpRulebasePage.Row> rows = rulebase(signed, source.layer(), false);
        List<String> uids = uids(rows);
        CpRule merged = mergedRule(signed);
        List<RuleCopies.RuleCopy> copies = new ArrayList<>();
        copies.add(copy(merged, created.name(), uids));
        for (int i = 0; i < merge.oldRules().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            CpRule now = readOld(old, readRule(signed, source.layer(), old.uid(), old.name(), false), "OLD_RULE_GONE");
            if (!stands(now, source.old().get(i), false, old.comment())) {
                throw named(old, "The old rule is not what the merge left.", "OLD_RULE_CHANGED");
            }
            copies.add(copy(now, old.name(), uids));
        }
        int place = uids.indexOf(created.uid());
        if (place < 0 || !inOrder(uids) || place > uids.indexOf(order.anchorUid())) {
            frame.note("the old rules do not stand below the merged rule in their order");
            throw RunStop.stopped("OLD_RULE_MOVED");
        }
        if (!between(rows, created.uid()).equals(merge.between())) {
            frame.warning("other enabled rules stand between these rules than at the merge; the old rules may decide other "
                    + "traffic than before. This is a warning, the run goes on");
        }
        store(copies, source.layer(), uids);
        before = new Before(merged, uids);
    }

    /** The merged rule as the merge wrote it, or the job stops. */
    private CpRule mergedRule(Signed signed) {
        Reply<CpRule> read = readRule(signed, source.layer(), created.uid(), created.name(), false);
        if (CpWriteRun.notThere(read)) {
            throw changed("The merged rule is gone.", "MERGED_RULE_GONE");
        }
        CpRule merged = CpWriteRun.need(read);
        // A condition the answer does not show is not "unrestricted", so such a rule is not taken for ours.
        if (!CpWriteRun.showsConditions(CpWriteRun.json(merged))) {
            throw changed("RULE_CONDITION_NOT_SHOWN", "RULE_CONDITION_NOT_SHOWN");
        }
        if (merged.lock() != CpLockState.UNLOCKED) {
            throw changed("Locked by another session", "LOCKED_BY_ANOTHER_SESSION");
        }
        Optional<String> differs = CpTakeBackRun.differs(merged, source.sent(), source.old().get(0));
        if (differs.isPresent()) {
            throw changed(differs.get(), "MERGED_RULE_CHANGED");
        }
        return merged;
    }

    private RunStop changed(String words, String code) {
        frame.tell("compare the merged rule with what the merge wrote", created.name(), words);
        return RunStop.stopped(code);
    }

    // ---- the writes ---------------------------------------------------------------------------------------------

    /** The old rules first; the merged rule only after all of them were read as enabled. */
    @Override
    void writeAll(Signed signed) {
        for (int i = 0; i < merge.oldRules().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            String comment = source.comments().get(i);
            CpRuleChangeClient.Changed enabled = change(oldItem(i), Step.RULE_ENABLE, "enable the old rule again", old.name(),
                    () -> CpWriteRun.reply(signed.client().enableRule(signed.session(), source.layer(), old.uid(), comment)),
                    done -> "", () -> {
                        CpRule now = CpWriteRun.need(readRule(signed, source.layer(), old.uid(), old.name(), false));
                        return now.enabled() && now.comments().equals(comment)
                                ? Optional.of(new CpRuleChangeClient.Changed(now, List.of())) : Optional.empty();
                    });
            notWarned(enabled.warnings());
            if (!enabled.rule().comments().equals(comment)) {
                throw RunStop.stopped("COMMENT_NOT_KEPT");
            }
        }
        if (!oldRulesBack(signed, false)) {
            throw failed(List.of("OLD_RULE_DIFFERS"));
        }
        CpRuleChangeClient.Done removed = change(mergedItem(), Step.RULE_DELETE, "delete the merged rule", created.name(),
                () -> CpWriteRun.reply(signed.client().deleteRule(signed.session(), source.layer(), created.uid())),
                done -> "", () -> CpWriteRun.notThere(readRule(signed, source.layer(), created.uid(), created.name(), false))
                        ? Optional.of(new CpRuleChangeClient.Done()) : Optional.empty());
        notWarned(removed.warnings());
    }

    // ---- the proof ----------------------------------------------------------------------------------------------

    /** Every old rule is what it was before the merge. */
    private boolean oldRulesBack(Signed signed, boolean published) {
        boolean back = true;
        for (int i = 0; i < merge.oldRules().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            CpRule now = CpWriteRun.need(readRule(signed, source.layer(), old.uid(), old.name(), published));
            back &= stands(now, source.old().get(i), true, source.comments().get(i))
                    && now.lock() != CpLockState.LOCKED_BY_OTHER_SESSION;
        }
        return back;
    }

    @Override
    void prove(Signed signed, boolean published) {
        List<String> failed = new ArrayList<>();
        if (!CpWriteRun.notThere(readRule(signed, source.layer(), created.uid(), created.name(), published))) {
            failed.add("REMOVED_RULE_IS_THERE");
        }
        if (!oldRulesBack(signed, published)) {
            failed.add("OLD_RULE_DIFFERS");
        }
        List<String> expected = new ArrayList<>(before.ruleUids());
        expected.remove(created.uid());
        if (!uids(rulebase(signed, source.layer(), published)).equals(expected)) {
            failed.add("RULE_ORDER_DIFFERS");
        }
        if (!failed.isEmpty()) {
            throw failed(failed);
        }
        frame.note(merge.oldRules().size() + " old rules read back as enabled and the merged rule as removed");
    }

    /** The items of this job are proven and those of the merge are taken back. */
    @Override
    void proven() {
        for (ApprovedJobs.WriteItem item : takeBack.items()) {
            boolean merged = item.seq() == mergedItem();
            mark(item.seq(), RuleStatus.PROVEN, merged ? "REMOVED" : "ENABLED_AGAIN", null);
            records.takenBack(order.sourceJobId(), item.seq(), merged ? "REMOVED_BY_TAKE_BACK" : "ENABLED_BY_TAKE_BACK");
        }
    }

    @Override
    boolean asBefore(Signed read) {
        CpRule merged = CpWriteRun.need(readRule(read, source.layer(), created.uid(), created.name(), true));
        boolean same = merged.lock() == CpLockState.UNLOCKED
                && stands(merged, before.merged(), true, before.merged().comments());
        for (int i = 0; i < merge.oldRules().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            CpRule now = CpWriteRun.need(readRule(read, source.layer(), old.uid(), old.name(), true));
            same &= now.lock() == CpLockState.UNLOCKED && stands(now, source.old().get(i), false, old.comment());
        }
        return same;
    }

    // ---- restart and comparison ---------------------------------------------------------------------------------

    @Override
    boolean remember() {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty() || stored.get().baselines().isEmpty()) {
            return false;
        }
        try {
            prepare();
        } catch (RunStop unread) {
            return false;
        }
        Optional<CpRule> merged = stored.get().copies().stream().filter(copy -> copy.ruleUid().equals(created.uid()))
                .findFirst().flatMap(copy -> CpWriteRun.parsed(copy.content()));
        if (merged.isEmpty()) {
            return false;
        }
        before = new Before(merged.get(),
                stored.get().baselines().get(0).candidate().stream().map(RuleCopies.Seen::uid).toList());
        return true;
    }

    @Override
    VendorDriver.Compared compared(Signed read, ApprovedJobs.WriteItem item) {
        if (item.seq() == mergedItem()) {
            return CpWriteRun.notThere(readRule(read, source.layer(), created.uid(), created.name(), false))
                    ? VendorDriver.Compared.WANTED_STATE : VendorDriver.Compared.EARLIER_STATE;
        }
        RuleChangeDigest.OldRule old = oldRule(item);
        int place = merge.oldRules().indexOf(old);
        Reply<CpRule> now = readRule(read, source.layer(), old.uid(), old.name(), false);
        return CpWriteRun.notThere(now) ? VendorDriver.Compared.NEITHER
                : stands(CpWriteRun.need(now), source.old().get(place), true, source.comments().get(place))
                        ? VendorDriver.Compared.WANTED_STATE
                        : stands(CpWriteRun.need(now), source.old().get(place), false, old.comment())
                                ? VendorDriver.Compared.EARLIER_STATE : VendorDriver.Compared.NEITHER;
    }
}
