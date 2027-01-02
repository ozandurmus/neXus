package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.FormatRenderer;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeProof;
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
 * The Check Point job that merges rules (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md sections 3 and 4): one new rule
 * above the first old rule, read back and proven, and only then the old rules disabled, one by one, in the same session. The
 * manager is compared with the approval, and both proofs and the place are made again from the manager's own answers, before
 * the first change, on the new rule and on the end result. No object is created or changed.
 */
final class CpMergeRun extends CpMergeSession {

    private static final Containment.Conditions NOT_LOOKED_AT =
            new Containment.Conditions(List.of(), List.of(), List.of(), List.of(), "Accept", List.of());

    private final ApprovedJobs.WriteOrder write;
    private final RuleChangeDigest.Write order;
    private final RuleChangeDigest.Merge merge;
    private final RuleChangeDigest.NewRule planned;
    private Before before;
    /** The UID of the merged rule once the manager gave it. */
    private String mergedUid;
    private boolean logWarned;

    CpMergeRun(CpConnector connector, WriteRecords records, RunFrame frame) {
        super(connector, records, frame, frame.job().write().orElseThrow().items(),
                frame.job().write().orElseThrow().order().merge(), false,
                frame.job().write().orElseThrow().rehearsal() ? "rehearsal" : "write");
        this.write = frame.job().write().orElseThrow();
        this.order = write.order();
        this.merge = order.merge();
        this.planned = order.rules().get(0);
    }

    /** The old rules in policy order and their layer before the first change. */
    private record Before(List<CpRule> old, List<ObjectNode> json, List<String> ruleUids) {
        String layer() {
            return old.get(0).layerUid();
        }
    }

    @Override
    boolean rehearsal() {
        return write.rehearsal();
    }

    @Override
    void prepare() {
        before = null;
        mergedUid = null;
        CpWriteRun.admitted(frame, records);
    }

    // ---- steps 1 to 4 -------------------------------------------------------------------------------------------

    @Override
    void look(Signed signed) {
        CpWriteRun.earlierSessions(frame, signed.client(), signed.session(), signed.account(), write.rehearsal(),
                this::fact);
        List<CpRule> old = oldRules(signed);
        List<ObjectNode> json = old.stream().map(CpWriteRun::json).toList();
        for (int i = 0; i < old.size(); i++) {
            fit(merge.oldRules().get(i), old.get(i), json.get(0), json.get(i));
        }
        String layer = old.get(0).layerUid();
        List<CpRulebasePage.Row> rows = rulebase(signed, layer, false);
        List<String> uids = uids(rows);
        if (!inOrder(uids)) {
            frame.note("the old rules do not stand in the order of the approval");
            throw RunStop.stopped("OLD_RULE_MOVED");
        }
        sameBetween(rows);
        before = new Before(old, json, uids);
        asApproved();
        prove(signed, false, true);
        store();
    }

    private List<CpRule> oldRules(Signed signed) {
        List<CpRule> old = new ArrayList<>();
        for (RuleChangeDigest.OldRule wanted : merge.oldRules()) {
            if (!old.isEmpty()) {
                old.add(readOld(wanted, readRule(signed, old.get(0).layerUid(), wanted.uid(), wanted.name(), false),
                        "OLD_RULE_NOT_FOUND"));
                continue;
            }
            CpRule first = readOld(wanted, frame.read("read the rule", wanted.name(), () -> CpWriteRun.reply(
                    signed.client().showAnchorRule(signed.session(), write.layer(), wanted.uid()))),
                    "OLD_RULE_NOT_FOUND");
            Reply<CpPackage> policy = frame.read("read the policy package", write.policyPackage(),
                    () -> CpWriteRun.reply(signed.client().showPackage(signed.session(), write.policyPackage())));
            if (policy instanceof Reply.Refused<CpPackage> refused && CpWriteRun.NOT_FOUND.equals(refused.code())) {
                throw RunStop.stopped("PACKAGE_NOT_ON_MANAGER");
            }
            if (!CpWriteRun.need(policy).holdsLayer(first.layerUid())) {
                throw RunStop.stopped("LAYER_NOT_IN_PACKAGE");
            }
            old.add(first);
        }
        return old;
    }

    /** One old rule: as approved, of a kind that can be merged, and with the settings of the first one. */
    private void fit(RuleChangeDigest.OldRule wanted, CpRule rule, ObjectNode first, ObjectNode json) {
        if (!rule.comparisonDigest().equals(Optional.of(wanted.contentDigest()))) {
            throw named(wanted, "The old rule changed since the approval.", "OLD_RULE_CHANGED");
        }
        // The stored policy does not hold these settings, so the approval could not compare them.
        if (!json.path("action-settings").isObject()) {
            throw named(wanted, "The manager does not show the action settings.", "ACTION_SETTINGS_NOT_SHOWN");
        }
        Optional<String> refusal = CpWriteRun.refusal(rule, json, CpWriteRun.negated(json));
        if (refusal.isPresent()) {
            throw named(wanted, refusal.get(), refusal.get());
        }
        List<String> differing = CpParsers.differing(first, json, CpRuleChangeClient.TAKEN_FROM_OLD);
        if (differing.contains("action-settings")) {
            throw named(wanted, "Its action settings differ from those of the first old rule.", "ACTION_SETTINGS_DIFFER");
        }
        if (!differing.isEmpty()) {
            throw named(wanted, "Differs from the first old rule: " + String.join(", ", differing), "OLD_RULES_DIFFER");
        }
    }

    private void sameBetween(List<CpRulebasePage.Row> rows) {
        if (!between(rows, order.anchorUid()).equals(merge.between())) {
            frame.note("the enabled rules between the old rules are not those of the approval");
            throw RunStop.stopped("RULES_BETWEEN_CHANGED");
        }
    }

    /** The cells the merged rule would get hold exactly the names the approval showed. */
    private void asApproved() {
        for (String column : CpWriteRun.COLUMNS) {
            Set<String> live = new HashSet<>();
            merged(column).forEach(element -> live.add("same:" + element.path("name").asText()));
            List<String> shown = switch (column) {
                case "source" -> planned.source();
                case "destination" -> planned.destination();
                default -> planned.service();
            };
            if (!live.equals(new HashSet<>(shown))) {
                frame.note("the merged rule would not hold what the approval showed: " + column);
                throw RunStop.stopped("PLAN_CHANGED");
            }
        }
    }

    // ---- the merged rule ----------------------------------------------------------------------------------------

    /** What a cell of the merged rule holds: the objects of all old rules, or those of the first one. */
    private List<JsonNode> merged(String column) {
        return column.equals(merge.unionCell()) ? together(before.json(), column)
                : together(before.json().subList(0, 1), column);
    }

    /** The objects one cell of these rules holds, each once; Any stands alone. */
    private static List<JsonNode> together(List<ObjectNode> rules, String column) {
        Map<String, JsonNode> held = new LinkedHashMap<>();
        for (ObjectNode rule : rules) {
            for (JsonNode element : CpWriteRun.elements(rule.path(column))) {
                if (any(element)) {
                    return List.of(element);
                }
                held.putIfAbsent(uid(element), element);
            }
        }
        return List.copyOf(held.values());
    }

    private static boolean any(JsonNode element) {
        return CpWriteRun.ANY_TYPE.equals(element.path("type").asText());
    }

    private static String uid(JsonNode element) {
        String uid = CpParsers.reference(element);
        if (uid == null || uid.isEmpty()) {
            throw RunStop.stopped("RULE_UNREADABLE");
        }
        return uid;
    }

    private CpRuleChangeClient.NewAccessRule request() {
        return new CpRuleChangeClient.NewAccessRule(before.layer(), order.anchorUid(), planned.name(),
                merged("source").stream().map(CpMergeRun::uid).toList(),
                merged("destination").stream().map(CpMergeRun::uid).toList(),
                merged("service").stream().map(CpMergeRun::uid).toList(),
                before.old().get(0).stored().addFields().orElseThrow(), planned.comment());
    }

    // ---- both proofs and the place, on what the manager shows now -----------------------------------------------

    /** Not wider, nothing lost, place safe; the objects are read again for every call. */
    private void prove(Signed signed, boolean followUp, boolean first) {
        CpObjectReader reader = new CpObjectReader(frame, signed.client(), signed.session(), followUp, this::fact);
        MergeProof.Answer wider = MergeProof.notWider(before.json(), (part, named) -> inside(reader, part,
                merged(column(part)), together(named, column(part))));
        if (wider.state() != Containment.State.INSIDE) {
            String part = wider.cells().get(0).name();
            if (wider.state() == Containment.State.WIDER) {
                frame.note("the merged rule would allow what no old rule allows, by its "
                        + String.join(" and ", wider.cells().stream().map(CpMergeRun::column).toList()));
                throw RunStop.stopped("WOULD_BE_WIDER_" + part);
            }
            frame.tell("prove that the merged rule is not wider", reader.unreadable(),
                    "Cannot be proven: " + part.toLowerCase(Locale.ROOT));
            throw RunStop.stopped("CANNOT_BE_PROVEN_" + part);
        }
        String open = null;
        for (int i = 0; i < before.json().size(); i++) {
            for (Containment.Part part : List.of(Containment.Part.SOURCE, Containment.Part.DESTINATION,
                    Containment.Part.SERVICE)) {
                Containment.State state = inside(reader, part,
                        together(before.json().subList(i, i + 1), column(part)), merged(column(part)));
                if (state == Containment.State.WIDER) {
                    frame.tell("prove that nothing is lost", merge.oldRules().get(i).name(),
                            "The old rule allows more: " + part.name().toLowerCase(Locale.ROOT));
                    throw RunStop.stopped("WOULD_LOSE_TRAFFIC_" + part);
                }
                if (state == Containment.State.CANNOT_TELL && open == null) {
                    open = part.name();
                }
            }
        }
        if (open != null) {
            frame.tell("prove that nothing is lost", reader.unreadable(),
                    "Cannot be proven: " + open.toLowerCase(Locale.ROOT));
            throw RunStop.stopped("LOSS_CANNOT_BE_PROVEN_" + open);
        }
        place(signed, reader, followUp);
        if (first) {
            frame.note("proven on the manager's answers: not wider, nothing lost, the place is safe");
        }
    }

    private static String column(Containment.Part part) {
        return part.name().toLowerCase(Locale.ROOT);
    }

    /** An object that stands on both sides is inside without a look at what it is. */
    private static Containment.State inside(CpObjectReader reader, Containment.Part part, List<JsonNode> now,
            List<JsonNode> wide) {
        if (wide.stream().anyMatch(CpMergeRun::any)) {
            return Containment.State.INSIDE;
        }
        Set<String> held = new HashSet<>(wide.stream().map(CpMergeRun::uid).toList());
        List<JsonNode> open = now.stream().filter(element -> any(element) || !held.contains(uid(element))).toList();
        if (open.isEmpty()) {
            return Containment.State.INSIDE;
        }
        return MergeProof.inside(part, Containment.Cell.of(open.stream().map(reader::resolve).toList()),
                Containment.Cell.of(wide.stream().map(reader::resolve).toList()));
    }

    /**
     * The merged rule comes to stand above the enabled rules between the old ones. An accept rule there changes nothing but
     * perhaps the log; any other one must have nothing in common with the old rules below it.
     */
    private void place(Signed signed, CpObjectReader reader, boolean followUp) {
        for (String uid : merge.between()) {
            CpRule rule = CpWriteRun.need(readRule(signed, before.layer(), uid, "", followUp));
            ObjectNode json = CpWriteRun.json(rule);
            boolean accepts = "Accept".equals(json.path("action").path("name").asText(null))
                    && rule.inlineLayer().isEmpty();
            if (accepts) {
                if (!logWarned && !CpParsers.differing(before.json().get(0), json, List.of("track")).isEmpty()) {
                    logWarned = true;
                    frame.warning("an accept rule between the old rules logs in another way; traffic it shares with an old "
                            + "rule would be logged by the merged rule. This is a warning, the run goes on");
                }
                continue;
            }
            Containment.Rule between = cells(reader, json);
            Containment.Overlap worst = Containment.Overlap.NONE;
            for (int i = 0; i < before.old().size() && worst != Containment.Overlap.SOME; i++) {
                if (before.ruleUids().indexOf(before.old().get(i).uid()) < before.ruleUids().indexOf(uid)) {
                    continue;
                }
                Containment.Overlap overlap = Containment.overlap(between, cells(reader, before.json().get(i)));
                worst = overlap == Containment.Overlap.NONE ? worst : overlap;
            }
            if (worst != Containment.Overlap.NONE) {
                boolean sure = worst == Containment.Overlap.SOME;
                frame.tell("prove that the place is safe", rule.name() == null ? "" : rule.name(),
                        "This rule between the old rules " + (sure ? "overlaps" : "may overlap") + " with an old rule below it.");
                throw RunStop.stopped(sure ? "PLACE_NOT_SAFE" : "PLACE_CANNOT_TELL");
            }
        }
    }

    private static Containment.Rule cells(CpObjectReader reader, ObjectNode rule) {
        List<Containment.Cell> cells = CpWriteRun.COLUMNS.stream()
                .map(column -> new Containment.Cell(false, CpWriteRun.negate(rule, column),
                        CpWriteRun.elements(rule.path(column)).stream().map(reader::resolve).toList()))
                .toList();
        return new Containment.Rule(cells.get(0), cells.get(1), cells.get(2), NOT_LOOKED_AT);
    }

    // ---- step 4: copy first -------------------------------------------------------------------------------------

    private void store() {
        List<RuleCopies.RuleCopy> copies = new ArrayList<>();
        for (int i = 0; i < before.old().size(); i++) {
            copies.add(copy(before.old().get(i), merge.oldRules().get(i).name(), before.ruleUids()));
        }
        copies.add(request(mergedItem(), planned.name(), CpRuleChangeClient.ruleBody(request())));
        for (int i = 0; i < merge.oldRules().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            copies.add(request(oldItem(i), old.name(),
                    CpRuleChangeClient.enabledBody(before.layer(), old.uid(), false, old.comment())));
        }
        store(copies, before.layer(), before.ruleUids());
    }

    private RuleCopies.RuleCopy request(int seq, String name, ObjectNode body) {
        return new RuleCopies.RuleCopy("item-" + seq, name, before.layer(), seq, body.toString(), null, null, null);
    }

    // ---- steps 5 to 7: the writes -------------------------------------------------------------------------------

    /** The merged rule first; the old rules only after it was read back and proven. */
    @Override
    void writeAll(Signed signed) {
        CpRuleChangeClient.NewAccessRule request = request();
        CpRuleChangeClient.AddedRule added = change(mergedItem(), Step.RULE_CREATE,
                "add the merged rule above the first old rule", planned.name(),
                () -> CpWriteRun.reply(signed.client().addRuleAbove(signed.session(), request)),
                done -> done.rule().uid(), () -> addedAnyway(signed));
        mergedUid = added.rule().uid();
        if (added.warned()) {
            fact("T3", "CREATE_WARNED", "YES");
            throw warned();
        }
        List<String> failed = mergedRule(signed, false);
        if (!failed.isEmpty()) {
            throw failed(failed);
        }
        prove(signed, false, false);
        for (int i = 0; i < merge.oldRules().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            CpRuleChangeClient.Changed disabled = change(oldItem(i), Step.RULE_DISABLE, "disable the old rule", old.name(),
                    () -> CpWriteRun.reply(signed.client().disableRule(signed.session(), before.layer(), old.uid(),
                            old.comment())),
                    done -> old.uid(), () -> {
                        CpRule now = CpWriteRun.need(readRule(signed, before.layer(), old.uid(), old.name(), false));
                        return !now.enabled() && now.comments().equals(old.comment())
                                ? Optional.of(new CpRuleChangeClient.Changed(now, List.of())) : Optional.empty();
                    });
            notWarned(disabled.warnings());
            if (!disabled.rule().comments().equals(old.comment())) {
                fact("T6", "OLD_RULES_ONLY_DISABLED", "NO");
                throw RunStop.stopped("COMMENT_NOT_KEPT");
            }
        }
        fact("T6", "DISABLED_BESIDE_NEW_RULE", "YES");
    }

    @Override
    void refused(Step step, String code) {
        if (step == Step.RULE_DISABLE) {
            fact("T6", "DISABLED_BESIDE_NEW_RULE", "NO");
            fact("T3", "DISABLE_REFUSED", CpWriteRun.cut(code));
        } else {
            fact("T3", "CREATE_REFUSED", CpWriteRun.cut(code));
        }
    }

    /** The rule just sent stands directly above the first old rule, or nothing is taken as added. */
    private Optional<CpRuleChangeClient.AddedRule> addedAnyway(Signed signed) {
        List<String> uids = uids(rulebase(signed, before.layer(), false));
        int anchor = uids.indexOf(order.anchorUid());
        if (anchor < 1 || before.ruleUids().contains(uids.get(anchor - 1))) {
            return Optional.empty();
        }
        CpRule rule = CpWriteRun.need(readRule(signed, before.layer(), uids.get(anchor - 1), planned.name(), false));
        return planned.name().equals(rule.name()) ? Optional.of(new CpRuleChangeClient.AddedRule(rule, false))
                : Optional.empty();
    }

    // ---- steps 6, 8 and 10: the proof ---------------------------------------------------------------------------

    /** What of the merged rule or of the order of its layer is not as planned. */
    private List<String> mergedRule(Signed signed, boolean published) {
        if (mergedUid == null) {
            throw RunStop.stopped("MERGED_RULE_NOT_KNOWN");
        }
        List<String> failed = new ArrayList<>();
        List<CpRulebasePage.Row> rows = rulebase(signed, before.layer(), published);
        List<String> expected = new ArrayList<>(before.ruleUids());
        expected.add(expected.indexOf(order.anchorUid()), mergedUid);
        boolean placed = uids(rows).equals(expected);
        fact("T6", "PLACED_ABOVE", yes(placed));
        if (!placed) {
            failed.add("RULE_ORDER_DIFFERS");
        } else if (!between(rows, order.anchorUid()).equals(merge.between())) {
            failed.add("RULES_BETWEEN_DIFFER");
        }
        CpRule rule = CpWriteRun.need(readRule(signed, before.layer(), mergedUid, planned.name(), published));
        ObjectNode json = CpWriteRun.json(rule);
        boolean name = planned.name().equals(rule.name());
        boolean comment = planned.comment().equals(rule.comments());
        boolean time = CpWriteRun.onlyAny(json.path("time"));
        boolean vpn = CpWriteRun.onlyAny(json.path("vpn"));
        boolean content = CpWriteRun.onlyAny(json.path("content"));
        fact("T6", "NAME_KEPT", yes(name));
        fact("T6", "COMMENT_KEPT", yes(comment));
        fact("T6", "UNSENT_TIME_IS_ANY", yes(time));
        fact("T6", "UNSENT_VPN_IS_ANY", yes(vpn));
        fact("T6", "UNSENT_CONTENT_IS_ANY", yes(content));
        CpRuleChangeClient.NewAccessRule sent = request();
        boolean cells = CpWriteRun.sameSet(sent.source(), CpWriteRun.uids(json.path("source")))
                && CpWriteRun.sameSet(sent.destination(), CpWriteRun.uids(json.path("destination")))
                && CpWriteRun.sameSet(sent.service(), CpWriteRun.uids(json.path("service")));
        if (!name || !comment || !time || !vpn || !content || !cells || !rule.enabled()
                || rule.inlineLayer().isPresent() || !CpWriteRun.showsConditions(json) || CpWriteRun.negated(json)
                || !CpParsers.differing(before.json().get(0), json, CpRuleChangeClient.TAKEN_FROM_OLD).isEmpty()) {
            failed.add("NEW_RULE_DIFFERS");
        }
        return failed;
    }

    /** The merged rule again, the old rules changed in enabled state and comment only, and both proofs and the place again. */
    @Override
    void prove(Signed signed, boolean published) {
        List<String> failed = mergedRule(signed, published);
        boolean onlyDisabled = true;
        for (int i = 0; i < before.old().size(); i++) {
            RuleChangeDigest.OldRule old = merge.oldRules().get(i);
            CpRule now = CpWriteRun.need(readRule(signed, before.layer(), old.uid(), old.name(), published));
            onlyDisabled &= stands(now, before.old().get(i), false, old.comment())
                    && now.lock() != CpLockState.LOCKED_BY_OTHER_SESSION;
        }
        fact("T6", "OLD_RULES_ONLY_DISABLED", yes(onlyDisabled));
        if (!onlyDisabled) {
            failed.add("OLD_RULE_DIFFERS");
        }
        if (!failed.isEmpty()) {
            throw failed(failed);
        }
        prove(signed, published, false);
        frame.note("the merged rule reads back as planned and " + before.old().size() + " old rules as disabled");
    }

    @Override
    void proven() {
        written(RuleStatus.PROVEN, "");
    }

    // ---- the rehearsal and the discard --------------------------------------------------------------------------

    /** T7: a second session sees every old rule locked while ours holds the changes. */
    @Override
    void lookFromOutside(Signed other) {
        String seen = "NOT_SEEN";
        if (other != null) {
            try {
                for (RuleChangeDigest.OldRule old : merge.oldRules()) {
                    seen = CpWriteRun.need(readRule(other, before.layer(), old.uid(), old.name(), false)).lock().name();
                    if (!CpLockState.LOCKED_BY_OTHER_SESSION.name().equals(seen)) {
                        break;
                    }
                }
            } catch (RunStop unread) {
                seen = "NOT_SEEN";
            }
        }
        fact("T7", "LOCK_SEEN_BY_OTHERS", seen);
    }

    @Override
    boolean asBefore(Signed read) {
        boolean released = true;
        boolean same = true;
        for (int i = 0; i < before.old().size(); i++) {
            CpRule was = before.old().get(i);
            CpRule now = CpWriteRun.need(readRule(read, before.layer(), was.uid(), merge.oldRules().get(i).name(), true));
            released &= now.lock() == CpLockState.UNLOCKED;
            same &= stands(now, was, true, was.comments());
        }
        // Another person may have published a rule meanwhile; only what looks like ours counts as left.
        boolean gone = uids(rulebase(read, before.layer(), true)).stream()
                .filter(uid -> !before.ruleUids().contains(uid))
                .noneMatch(uid -> uid.equals(mergedUid) || planned.name().equals(CpWriteRun.need(
                        readRule(read, before.layer(), uid, "", true)).name()));
        fact("T9", "LOCK_RELEASED", yes(released));
        fact("T9", "RULES_GONE", yes(gone));
        return released && same && gone;
    }

    // ---- restart and comparison ---------------------------------------------------------------------------------

    @Override
    boolean remember() {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty() || stored.get().baselines().isEmpty()) {
            return false;
        }
        List<CpRule> old = new ArrayList<>();
        for (RuleChangeDigest.OldRule wanted : merge.oldRules()) {
            stored.get().copies().stream().filter(copy -> copy.ruleUid().equals(wanted.uid())).findFirst()
                    .flatMap(copy -> CpWriteRun.parsed(copy.content())).ifPresent(old::add);
        }
        if (old.size() != merge.oldRules().size()) {
            return false;
        }
        before = new Before(old, old.stream().map(CpWriteRun::json).toList(),
                stored.get().baselines().get(0).candidate().stream().map(RuleCopies.Seen::uid).toList());
        // The ledger holds the UID of an accepted creation, the item also that of one a read showed.
        mergedUid = frame.rows(BATCH).stream()
                .filter(row -> row.key().step() == Step.RULE_CREATE && CpWriteRun.accepted(row))
                .map(row -> row.detail()).findFirst().orElse(records.item(jobId, mergedItem()).managerUid());
        return true;
    }

    @Override
    VendorDriver.Compared compared(Signed read, ApprovedJobs.WriteItem item) {
        if (item.seq() == mergedItem()) {
            return uids(rulebase(read, before.layer(), false)).stream().filter(uid -> !before.ruleUids().contains(uid))
                    .map(uid -> CpWriteRun.need(readRule(read, before.layer(), uid, "", false)))
                    .anyMatch(rule -> planned.name().equals(rule.name())
                            && FormatRenderer.holds(rule.comments(), order.requestNumber()))
                                    ? VendorDriver.Compared.WANTED_STATE : VendorDriver.Compared.EARLIER_STATE;
        }
        RuleChangeDigest.OldRule old = oldRule(item);
        CpRule was = before.old().get(merge.oldRules().indexOf(old));
        Reply<CpRule> now = readRule(read, before.layer(), old.uid(), old.name(), false);
        return CpWriteRun.notThere(now) ? VendorDriver.Compared.NEITHER
                : stands(CpWriteRun.need(now), was, false, old.comment()) ? VendorDriver.Compared.WANTED_STATE
                        : stands(CpWriteRun.need(now), was, true, was.comments()) ? VendorDriver.Compared.EARLIER_STATE
                                : VendorDriver.Compared.NEITHER;
    }

    private static String yes(boolean value) {
        return value ? "YES" : "NO";
    }
}
