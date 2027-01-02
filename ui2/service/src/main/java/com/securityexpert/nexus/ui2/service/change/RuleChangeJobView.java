package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Builds the answers of the rule change jobs from the stored records. For the replay viewer every manager, domain, device
 * group, policy, layer, rule and job name is the pseudonym the policy screens show, object names and free text are withheld,
 * and a pasted name comes back only as the pseudonym of the rule it matched.
 */
final class RuleChangeJobView {

    static final String WITHHELD = "Withheld in AIView";
    private static final Set<String> ACTIONS = Set.of("", "Accept", "Drop", "Reject", "accept", "drop", "reject", "allow",
            "deny", "reset-client", "reset-server", "reset-both", "Apply Layer", "Inner Layer", "Ask", "Inform");

    private final TopologyNamePseudonymizer names;

    private final Map<String, String> hostnames;

    /** {@code names}: null for an unmasked answer. {@code hostnames}: see {@link ManagerName#of}. */
    RuleChangeJobView(TopologyNamePseudonymizer names, Map<String, String> hostnames) {
        this.names = names;
        this.hostnames = hostnames;
    }

    /** @param action the job's action as it is shown: a take back is not shown as a delete */
    RuleChangeJobApi.JobSummary summary(RuleChangeJobRepository.Job job, String action, boolean merge) {
        return new RuleChangeJobApi.JobSummary(job.jobId(), jobName(job.name()), action, job.state(), job.lineCount(),
                job.selectedRules(), job.partCount(), job.digest(), job.createdAt(), job.updatedAt(), job.checkedAt(),
                merge ? Boolean.TRUE : null);
    }

    RuleChangeJobApi.PartView part(RuleChangeJobRepository.Part part, int rules, int selected) {
        return new RuleChangeJobApi.PartView(part.partNo(), part.policyId(), part.vendor(), part.managerId(),
                manager(part.managerName(), part.managerId()), container(part.target()), policy(part.policyName()),
                part.collectedAt(), part.complete(), part.delivery(), rules, selected);
    }

    RuleChangeJobApi.ItemView item(RuleChangeJobRepository.Item item, RuleChangeCheck.Detail detail, String vendor) {
        String layer = item.layer() == null || names == null ? item.layer()
                : "PAN".equals(vendor) ? container(item.layer()) : names.maskPolicyName("section", item.layer());
        String action = names == null || detail.action() == null || ACTIONS.contains(detail.action()) ? detail.action() : WITHHELD;
        return new RuleChangeJobApi.ItemView(item.lineNo(), text(item), item.kind(), item.result(), item.reason(),
                item.duplicateOf(), item.partNo(), item.uid(), item.name() == null ? null : ruleName(item.name()), layer,
                item.rulebase(), item.position(), detail.enabled(), action, cell(detail.source()), cell(detail.destination()),
                cell(detail.service()), detail.hits(), detail.lastHit(), detail.hitsCollectedAt(),
                detail.alsoInPolicies() == null ? List.of() : detail.alsoInPolicies().stream().map(this::policy).toList(),
                item.contentDigest(), item.warningClasses(), item.ticked(),
                names != null || detail.protectedSites() == null ? List.of() : detail.protectedSites().stream()
                        .map(m -> new RuleChangeJobApi.ProtectedSiteView(m.cell(), m.object(), m.network(), m.location()))
                        .toList());
    }

    /**
     * The order of a write job. The items were stored in run order: the label, the new objects in the plan's order and the
     * rules in the plan's order, so each takes its state from the item at the same place of its kind.
     */
    RuleChangeJobApi.WriteView write(RuleChangeJobRepository.Write order, EditPlan plan, List<String> openFacts,
            List<RuleChangeJobApi.RehearsalFact> rehearsalFacts, List<String> liveNotes,
            RuleChangeJobRepository.ValidationAnswer answer) {
        var header = order.header();
        var objectItems = order.items().stream().filter(i -> "OBJECT".equals(i.kind())).toList();
        var ruleItems = order.items().stream().filter(i -> "RULE".equals(i.kind())).toList();
        var labelItem = order.items().stream().filter(i -> "LABEL".equals(i.kind())).findFirst().orElse(null);

        Map<String, String> words = managerWords(liveNotes);
        List<RuleChangeJobApi.WriteRule> rules = new ArrayList<>();
        for (int i = 0; i < ruleItems.size(); i++) {
            var rule = plan.rules().get(i);
            var item = ruleItems.get(i);
            String action = names == null || rule.action() == null || ACTIONS.contains(rule.action()) ? rule.action()
                    : WITHHELD;
            rules.add(new RuleChangeJobApi.WriteRule(rule.name() == null ? null : ruleName(rule.name()),
                    withheld(rule.comment()), action, cell(rule.source()), cell(rule.destination()), cell(rule.service()),
                    item.state(), item.note(), said(words, item)));
        }
        List<RuleChangeJobApi.WriteObject> objects = new ArrayList<>();
        for (int i = 0; i < objectItems.size(); i++) {
            var object = plan.newObjects().get(i);
            var item = objectItems.get(i);
            objects.add(new RuleChangeJobApi.WriteObject(withheld(object.name()), object.type(), withheld(object.value()),
                    item.state(), item.note(), names == null || item.usedName() == null ? item.usedName()
                            : names.maskPolicyName("object", item.usedName()), said(words, item)));
        }
        RuleChangeJobApi.WriteLabel label = null;
        if (labelItem != null) {
            var planned = plan.labels().get(0);
            label = new RuleChangeJobApi.WriteLabel(withheld(planned.comment()), planned.changed(), labelItem.state(),
                    labelItem.note(), said(words, labelItem));
        }
        var anchor = plan.rules().get(0).place();
        return new RuleChangeJobApi.WriteView(order.rehearsal(), openFacts.isEmpty(), openFacts, withheld(header.requestNumber()),
                names == null || anchor.layer() == null ? anchor.layer() : names.maskPolicyName("section", anchor.layer()),
                anchor.number(), header.anchorName() == null || header.anchorName().isBlank() ? null
                        : ruleName(header.anchorName()),
                header.changeCount(), rules, objects, label, plan.warnings().stream()
                        .map(w -> new RuleChangeJobApi.WriteWarning(w.code(), withheld(w.text()))).toList(),
                rehearsalFacts, validationLines(liveNotes), answer == null ? null
                        : new RuleChangeJobApi.ValidationAnswer(answer.goOn(), withheld(answer.by()),
                                withheld(answer.reason()), answer.at()), null);
    }

    /**
     * The order of a merge job: the merged rule is its one rule, the old rules stand in the merge part. The items were stored
     * in run order: the merged rule, then the old rules in policy order.
     */
    RuleChangeJobApi.WriteView merge(RuleChangeJobRepository.Write order, MergePlan plan, List<String> openFacts,
            List<String> liveNotes) {
        var header = order.header();
        var item = order.items().stream().filter(i -> "RULE".equals(i.kind())).findFirst().orElseThrow();
        Map<String, String> words = managerWords(liveNotes);
        var merged = plan.rule();
        String action = names == null || ACTIONS.contains(merged.action()) ? merged.action() : WITHHELD;
        return new RuleChangeJobApi.WriteView(order.rehearsal(), openFacts.isEmpty(), openFacts, withheld(header.requestNumber()),
                section(plan.place().layer()), plan.place().number(), anchorName(header), header.changeCount(),
                List.of(new RuleChangeJobApi.WriteRule(ruleName(merged.name()), withheld(merged.comment()), action,
                        entries(merged.source()), entries(merged.destination()), entries(merged.service()), item.state(),
                        item.note(), said(words, item))),
                List.of(), null, plan.warnings().stream()
                        .map(w -> new RuleChangeJobApi.WriteWarning(w.code(), withheld(w.text()))).toList(),
                List.of(), List.of(), null, mergePart(order, plan,
                        RuleChangeWriteService.ordered(header.planJson()).orElseThrow().write().merge(), words, false));
    }

    /** The order of the take back of a merge. {@code plan}: the merge job's, or null when it cannot be read. */
    RuleChangeJobApi.TakeBackView takeBackMerge(RuleChangeJobRepository.Write order, RuleChangeDigest.TakeBack covered,
            MergePlan plan, List<String> liveNotes) {
        var header = order.header();
        return new RuleChangeJobApi.TakeBackView(covered.sourceJobId(), withheld(header.requestNumber()),
                plan == null ? null : section(plan.place().layer()), plan == null ? null : plan.place().number(),
                anchorName(header), order.items().stream().filter(i -> "RULE".equals(i.kind()))
                        .map(i -> new RuleChangeJobApi.TakeBackRule(ruleName(i.name()), i.state(), i.note())).toList(),
                null, List.of(), mergePart(order, plan, covered.merge(), managerWords(liveNotes), true));
    }

    private RuleChangeJobApi.MergeView mergePart(RuleChangeJobRepository.Write order, MergePlan plan,
            RuleChangeDigest.Merge merge, Map<String, String> words, boolean takeBack) {
        var items = order.items().stream().filter(i -> "OLD_RULE".equals(i.kind())).toList();
        List<RuleChangeJobApi.MergeOldRule> old = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) {
            var item = items.get(i);
            var ordered = merge.oldRules().get(i);
            var planned = plan == null ? null : plan.oldRules().get(i);
            String comment = takeBack
                    ? RuleChangeTakeBack.commentBefore(ordered.comment(), order.header().labelText()).orElse(null)
                    : ordered.comment();
            old.add(new RuleChangeJobApi.MergeOldRule(ordered.uid(), planned == null ? null : planned.number(),
                    ruleName(ordered.name()), withheld(comment), planned == null ? null : entries(planned.source()),
                    planned == null ? null : entries(planned.destination()),
                    planned == null ? null : entries(planned.service()), item.state(), item.note(), said(words, item)));
        }
        return new RuleChangeJobApi.MergeView(merge.unionCell(), merge.between().size(), old);
    }

    private RuleChangeJobApi.WriteCell entries(List<MergePlan.Entry> cell) {
        return new RuleChangeJobApi.WriteCell(cell.size(), names != null ? null : cell.stream()
                .map(entry -> new RuleChangeJobApi.WriteEntry(entry.name(), true)).toList());
    }

    private String section(String layer) {
        return names == null || layer == null ? layer : names.maskPolicyName("section", layer);
    }

    private String anchorName(RuleChangeJobRepository.WriteHeader header) {
        return header.anchorName() == null || header.anchorName().isBlank() ? null : ruleName(header.anchorName());
    }

    /**
     * The order of a take back. Its items are the write job's own: the label when it was proven, the objects it created
     * and the rules it created.
     *
     * @param plan     the write job's plan, or null when it cannot be read
     * @param restored the comment before the write, or null when not known
     */
    RuleChangeJobApi.TakeBackView takeBack(RuleChangeJobRepository.Write order, String sourceJobId, EditPlan plan,
            String restored) {
        var header = order.header();
        var rules = order.items().stream().filter(i -> "RULE".equals(i.kind()))
                .map(i -> new RuleChangeJobApi.TakeBackRule(i.name() == null ? null : ruleName(i.name()), i.state(), i.note()))
                .toList();
        var comment = order.items().stream().filter(i -> "LABEL".equals(i.kind())).findFirst()
                .map(i -> new RuleChangeJobApi.TakeBackComment(withheld(restored), i.state(), i.note())).orElse(null);
        var objects = order.items().stream().filter(i -> "OBJECT".equals(i.kind())).map(i -> {
            var planned = plan == null ? Optional.<EditPlan.NewObject>empty()
                    : plan.newObjects().stream().filter(o -> Objects.equals(o.name(), i.name())).findFirst();
            return new RuleChangeJobApi.WriteObject(withheld(i.name()), planned.map(EditPlan.NewObject::type).orElse("UNKNOWN"),
                    withheld(planned.map(EditPlan.NewObject::value).orElse(null)), i.state(), i.note(), null, null);
        }).toList();
        var anchor = plan == null || plan.rules().isEmpty() ? null : plan.rules().get(0).place();
        String layer = anchor == null ? null : anchor.layer();
        return new RuleChangeJobApi.TakeBackView(sourceJobId, withheld(header.requestNumber()),
                names == null || layer == null ? layer : names.maskPolicyName("section", layer),
                anchor == null ? null : anchor.number(),
                header.anchorName() == null || header.anchorName().isBlank() ? null : ruleName(header.anchorName()),
                rules, comment, objects, null);
    }

    /** What the manager said to each refused request, by its ledger subject; the last answer counts. */
    static Map<String, String> managerWords(List<String> notes) {
        Map<String, String> words = new LinkedHashMap<>();
        notes.stream().map(RuleChangeLiveLines::refusalOf).flatMap(Optional::stream)
                .forEach(refusal -> words.put(refusal.subject(), refusal.text()));
        return words;
    }

    private String said(Map<String, String> words, RuleChangeJobRepository.WriteItem item) {
        return "REFUSED".equals(item.state()) ? withheld(words.get("item-" + item.seq())) : null;
    }

    /** The validation job's lines as the run noted them in the job's live lines. */
    private List<RuleChangeJobApi.ValidationLine> validationLines(List<String> notes) {
        List<RuleChangeJobApi.ValidationLine> lines = new ArrayList<>();
        String about = null;
        for (String note : notes) {
            if (note.startsWith(RuleChangeLiveLines.VALIDATION_DETAIL)) {
                lines.add(new RuleChangeJobApi.ValidationLine("DETAIL", null,
                        withheld(note.substring(RuleChangeLiveLines.VALIDATION_DETAIL.length()))));
            } else if (note.startsWith(RuleChangeLiveLines.VALIDATION_WARNING_ABOUT)) {
                about = note.substring(note.indexOf(": ") + 2);
            } else if (about != null && note.startsWith(RuleChangeLiveLines.MANAGER_WARNING)) {
                lines.add(new RuleChangeJobApi.ValidationLine("WARNING", about,
                        withheld(note.substring(RuleChangeLiveLines.MANAGER_WARNING.length()))));
                about = null;
            }
        }
        return lines;
    }

    /** Who did something: withheld from the masked persona. */
    String person(String actor) {
        return withheld(actor);
    }

    private String withheld(String text) {
        return names == null || text == null || text.isEmpty() ? text : WITHHELD;
    }

    /** The old rule's own cell stands as its objects; the masked persona gets the number of entries only. */
    private RuleChangeJobApi.WriteCell cell(List<EditPlan.Entry> entries) {
        var shown = entries.stream().flatMap(entry -> entry.state() == EditPlan.EntryState.SAME
                ? entry.anchorObjects().stream().map(name -> new RuleChangeJobApi.WriteEntry(name, true))
                : java.util.stream.Stream.of(new RuleChangeJobApi.WriteEntry(
                        entry.name() == null ? entry.value() : entry.name(), entry.state() == EditPlan.EntryState.FOUND)))
                .toList();
        return new RuleChangeJobApi.WriteCell(shown.size(), names == null ? shown : null);
    }

    RuleChangeJobApi.CandidateView candidate(RuleChangeJobApi.CandidateView c) {
        return new RuleChangeJobApi.CandidateView(c.candidateId(), c.policyId(), c.vendor(), c.managerId(),
                manager(c.manager(), c.managerId()), container(c.target()), policy(c.policy()), c.lineCount(), c.complete(),
                c.delivery());
    }

    RuleChangeJobApi.Settings settings(RuleChangeJobRepository.Job job) {
        String description = names == null || job.description().isEmpty() ? job.description() : WITHHELD;
        return new RuleChangeJobApi.Settings(job.firstBatch(), job.rulesPerCommit(), description, job.afterBatch(),
                job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt());
    }

    String jobName(String name) {
        return names == null ? name : names.maskPolicyName("job", name);
    }

    static Map<String, Integer> zeroes(List<String> words) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        words.forEach(word -> counts.put(word, 0));
        return counts;
    }

    private String text(RuleChangeJobRepository.Item item) {
        if (names == null || "UID".equals(item.kind()) || "NUMBER".equals(item.kind())) return item.inputText();
        return item.name() == null ? null : ruleName(item.name());
    }

    private RuleChangeJobApi.Cell cell(RuleChangeCheck.Cell cell) {
        if (cell == null) return null;
        return new RuleChangeJobApi.Cell(cell.count(), names == null ? cell.names() : null, cell.negated());
    }

    private String manager(String stored, String managerId) {
        String name = ManagerName.of(hostnames, managerId, stored);
        return names == null || ManagerName.NOT_KNOWN.equals(name) ? name : names.maskDeviceName(name, null, managerId);
    }

    private String container(String name) {
        return names == null || name.isEmpty() || RuleListResolver.PAN_SHARED.equals(name) ? name : names.maskDomainName(name);
    }

    private String policy(String name) {
        return names == null || RuleListResolver.PAN_SHARED.equals(name) ? name : names.maskPolicyName("policy", name);
    }

    private String ruleName(String name) {
        return names == null ? name : names.maskPolicyName("rule", name);
    }
}
