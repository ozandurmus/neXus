package com.securityexpert.nexus.ui2.service.change;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService.Refusal;

/**
 * The take back of a finished write job on the service's side (RULE_CHANGE_JOBS_CONTRACT_V2 section 5): the job made from
 * the write job's records, and what the approver is warned of. No manager is contacted.
 */
final class RuleChangeTakeBack {

    static final String STAYS = "STAYS";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** What the new job holds; {@code managerUids} by item number. */
    record Made(RuleChangeJobRepository.Job job, RuleChangeJobRepository.Part part, RuleChangeJobRepository.Write write,
            Map<Integer, String> managerUids) {
    }

    private RuleChangeTakeBack() {
    }

    /**
     * A rule or an object this write job itself created, or an old rule it disabled: proven, with its UID on the manager.
     * An object of Panorama has a name and no UID.
     */
    static boolean created(RuleChangeRunRepository.WriteItem item) {
        return !"LABEL".equals(item.kind()) && "PROVEN".equals(item.state())
                && (item.managerUid() != null || "OBJECT".equals(item.kind()))
                && !"ALREADY_THERE".equals(item.note());
    }

    /**
     * @param source the finished write job
     * @param items  its items with their state
     */
    static Made make(RuleChangeJobRepository.Stored source, RuleChangeJobRepository.Write write,
            List<RuleChangeRunRepository.WriteItem> items, String name, Instant now) {
        var ordered = RuleChangeWriteService.ordered(write.header().planJson())
                .orElseThrow(() -> new Refusal(409, "CANNOT_BE_COMPARED", null));
        var old = source.job();
        var part = source.parts().get(0);
        var header = write.header();
        var rules = items.stream().filter(item -> "RULE".equals(item.kind()) && created(item)).toList();
        if (rules.isEmpty()) {
            throw new Refusal(409, "NO_CREATED_RULE", null,
                    "No rule this job created is left on the manager to take back.");
        }
        if (ordered.write().merge() != null) {
            return makeMerge(source, header, ordered.write().merge(), items, name, now);
        }
        String written = ordered.write().anchorComment();
        boolean label = written != null && items.stream()
                .anyMatch(item -> "LABEL".equals(item.kind()) && "PROVEN".equals(item.state()));
        var takeBack = new RuleChangeDigest.TakeBack(part.managerId(), part.target(), old.jobId(), old.digest(),
                header.anchorUid(), label ? written : null,
                rules.stream().map(item -> new RuleChangeDigest.CreatedRule(item.managerUid(), item.name())).toList());
        List<String> lines = "PAN".equals(part.vendor()) ? RuleChangeRequestLines.panTakeBack(label)
                : RuleChangeRequestLines.takeBack(label);

        List<RuleChangeJobRepository.WriteItem> own = new ArrayList<>();
        Map<Integer, String> uids = new LinkedHashMap<>();
        for (var item : items) {
            boolean comment = label && "LABEL".equals(item.kind());
            if (!comment && !created(item)) continue;
            boolean stays = "OBJECT".equals(item.kind());
            own.add(new RuleChangeJobRepository.WriteItem(item.seq(), item.kind(), item.name(), null, null,
                    stays ? "SKIPPED" : "PLANNED", stays ? STAYS : ""));
            if (item.managerUid() != null) uids.put(item.seq(), item.managerUid());
        }

        return made(source, header, takeBack, lines, rules.size() + (label ? 1 : 0), own, uids, name, now);
    }

    /**
     * The take back of a merge (RULE_MERGE_WRITE_CONTRACT section 5): the old rules are enabled again, then the merged rule
     * is deleted. All or nothing, so every rule of the merge has to be proven still.
     */
    private static Made makeMerge(RuleChangeJobRepository.Stored source, RuleChangeJobRepository.WriteHeader header,
            RuleChangeDigest.Merge merge, List<RuleChangeRunRepository.WriteItem> items, String name, Instant now) {
        if (!items.stream().allMatch(RuleChangeTakeBack::created)
                || items.stream().filter(item -> "OLD_RULE".equals(item.kind())).count() != merge.oldRules().size()) {
            throw new Refusal(409, "NO_CREATED_RULE", null,
                    "Not every rule of this merge is proven as the job wrote it, so it is not taken back from here.");
        }
        var part = source.parts().get(0);
        var takeBack = new RuleChangeDigest.TakeBack(part.managerId(), part.target(), source.job().jobId(),
                source.job().digest(), header.anchorUid(), null, items.stream().filter(item -> "RULE".equals(item.kind()))
                        .map(item -> new RuleChangeDigest.CreatedRule(item.managerUid(), item.name())).toList(), merge);
        List<RuleChangeJobRepository.WriteItem> own = new ArrayList<>();
        Map<Integer, String> uids = new LinkedHashMap<>();
        for (var item : items) {
            own.add(new RuleChangeJobRepository.WriteItem(item.seq(), item.kind(), item.name(), null, null, "PLANNED", ""));
            uids.put(item.seq(), item.managerUid());
        }
        return made(source, header, takeBack, RuleChangeRequestLines.mergeTakeBack(), takeBack.touchedRules(), own, uids,
                name, now);
    }

    private static Made made(RuleChangeJobRepository.Stored source, RuleChangeJobRepository.WriteHeader header,
            RuleChangeDigest.TakeBack takeBack, List<String> lines, int changes,
            List<RuleChangeJobRepository.WriteItem> own, Map<Integer, String> uids, String name, Instant now) {
        var old = source.job();
        String planJson;
        try {
            ObjectNode stored = JSON.valueToTree(takeBack);
            if (takeBack.merge() == null) stored.remove("merge");
            planJson = JSON.writeValueAsString(Map.of("takeBack", stored));
        } catch (JsonProcessingException failed) {
            throw new IllegalStateException("rule change order not writable", failed);
        }
        int rules = takeBack.touchedRules();
        String at = now.toString();
        var job = new RuleChangeJobRepository.Job(UUID.randomUUID().toString(), name, "DELETE", "CHECKED", 1, null, null,
                List.of(), old.firstBatch(), old.rulesPerCommit(), old.description(), old.afterBatch(),
                old.commitWaitMinutes(), old.stopAfterFailures(), null, RuleChangeDigest.takeBack(null, lines, takeBack),
                rules, rules, 1, old.candidatesJson(), at, at, at, null);
        return new Made(job, source.parts().get(0), new RuleChangeJobRepository.Write(false, new RuleChangeJobRepository.WriteHeader(
                header.requestNumber(), header.level(), header.layer(), header.anchorUid(), header.anchorName(),
                header.anchorDigest(), header.labelText(), changes, lines, planJson), own), uids);
    }

    /** What the digest of a stored take back covers; empty when the plan is not one. */
    static Optional<RuleChangeDigest.TakeBack> ordered(String planJson) {
        try {
            JsonNode stored = JSON.readTree(planJson).path("takeBack");
            return stored.isObject()
                    ? Optional.ofNullable(JSON.treeToValue(stored, RuleChangeDigest.TakeBack.class)) : Optional.empty();
        } catch (JsonProcessingException unreadable) {
            return Optional.empty();
        }
    }

    /**
     * What the stored policy says of the old rule. Each warning names the age of what it was read from; a policy that
     * cannot answer is said so and never read as fine. The run reads the rule on the manager again.
     *
     * @param written the comment the write job wrote, or null
     * @param ended   when the write job ended, or null
     */
    static List<RuleChangeJobApi.WriteWarning> warnings(Optional<PolicySnapshot> policy,
            RuleChangeJobRepository.WriteHeader header, String written, Instant ended) {
        String risk = " Removing the new rules may stop their traffic at the next installation.";
        if (policy.isEmpty()) {
            return List.of(warning("OLD_RULE_NOT_KNOWN", "The stored policy could not be read: whether the old rule is "
                    + "still there, enabled and unchanged is not known." + risk));
        }
        PolicySnapshot snapshot = policy.get();
        String at = snapshot.metadata().collectedAt();
        Instant collected = RuleChangeCheck.instant(at);
        List<RuleChangeJobApi.WriteWarning> warnings = new ArrayList<>();
        if (collected == null || ended == null || !collected.isAfter(ended)) {
            warnings.add(warning("OLD_RULE_NOT_SEEN_SINCE_THE_WRITE", "The stored policy was collected at "
                    + Objects.requireNonNullElse(at, "an unknown time")
                    + " and does not show the old rule after the write."));
        }
        var rule = snapshot.sections().stream()
                .filter(section -> !PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section))
                .flatMap(section -> section.rules().stream())
                .filter(found -> header.anchorUid().equals(found.uuid())).findFirst();
        String as = "In the policy collected at " + at + " the old rule ";
        if (rule.isEmpty()) {
            warnings.add(warning("OLD_RULE_GONE", as + "is not there." + risk));
            return warnings;
        }
        if (Boolean.FALSE.equals(rule.get().enabled())) {
            warnings.add(warning("OLD_RULE_DISABLED", as + "is disabled." + risk));
        }
        var content = StoredRuleContent.of(snapshot, rule.get());
        if (content.isEmpty()) {
            warnings.add(warning("OLD_RULE_NOT_KNOWN", as + "cannot be compared." + risk));
        } else if (!sameButComment(content.get(), header, written)) {
            warnings.add(warning("OLD_RULE_CHANGED", as + "differs from the rule that was narrowed." + risk));
        }
        return warnings;
    }

    /**
     * What the stored policy says of the old rules of a merge. Each has to stand as the job left it, disabled with the
     * comment the job wrote, or the run stops; the merged rule is deleted only after they are enabled.
     */
    static List<RuleChangeJobApi.WriteWarning> mergeWarnings(Optional<PolicySnapshot> policy, RuleChangeDigest.Merge merge,
            String label, Instant ended) {
        String stops = " The take back stops when this is so on the manager.";
        if (policy.isEmpty()) {
            return List.of(warning("OLD_RULE_NOT_KNOWN", "The stored policy could not be read: whether the old rules are "
                    + "still there and as the merge left them is not known." + stops));
        }
        PolicySnapshot snapshot = policy.get();
        String at = snapshot.metadata().collectedAt();
        Instant collected = RuleChangeCheck.instant(at);
        if (collected == null || ended == null || !collected.isAfter(ended)) {
            // What it holds is older than the merge, so it says nothing of what became of the old rules.
            return List.of(warning("OLD_RULE_NOT_SEEN_SINCE_THE_WRITE", "The stored policy was collected at "
                    + Objects.requireNonNullElse(at, "an unknown time")
                    + " and does not show the old rules after the merge."));
        }
        List<RuleChangeJobApi.WriteWarning> warnings = new ArrayList<>();
        for (var old : merge.oldRules()) {
            var rule = snapshot.sections().stream()
                    .filter(section -> !PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section))
                    .flatMap(section -> section.rules().stream()).filter(found -> old.uid().equals(found.uuid())).findFirst();
            String as = "In the policy collected at " + at + " the old rule " + old.name() + " ";
            if (rule.isEmpty()) {
                warnings.add(warning("OLD_RULE_GONE", as + "is not there, so it cannot be enabled again." + stops));
                continue;
            }
            var content = StoredRuleContent.of(snapshot, rule.get());
            if (content.isEmpty()) {
                warnings.add(warning("OLD_RULE_NOT_KNOWN", as + "cannot be compared." + stops));
            } else if (!Boolean.FALSE.equals(rule.get().enabled()) || !content.get().comment().equals(old.comment())
                    || commentBefore(old.comment(), label).map(before -> !digest(content.get(), before)
                            .equals(old.contentDigest())).orElse(true)) {
                warnings.add(warning("OLD_RULE_CHANGED", as + "is not as the merge left it." + stops));
            }
        }
        return warnings;
    }

    /** The digest of the rule as it was when it was enabled and had this comment. */
    private static String digest(RuleComparison.Content now, String comment) {
        return RuleComparison.digest(new RuleComparison.Content(now.uid(), now.name(), true, now.action(), now.source(),
                now.destination(), now.service(), now.application(), now.from(), now.to(), comment, now.log(),
                now.appliesTo(), now.time()));
    }

    /**
     * Equal to the narrowed rule, apart from the label the write job put into its comment and a disable, which has its
     * own warning.
     */
    private static boolean sameButComment(RuleComparison.Content now, RuleChangeJobRepository.WriteHeader header,
            String written) {
        List<String> comments = new ArrayList<>(List.of(now.comment()));
        if (written != null && now.comment().equals(written)) {
            commentBefore(written, header.labelText()).ifPresent(comments::add);
        }
        return comments.stream().anyMatch(comment -> digest(now, comment).equals(header.anchorDigest()));
    }

    /** The comment before the write job added its label to it; empty when {@code written} does not end with it. */
    static Optional<String> commentBefore(String written, String label) {
        if (written.equals(label)) return Optional.of("");
        return written.endsWith(" " + label)
                ? Optional.of(written.substring(0, written.length() - label.length() - 1)) : Optional.empty();
    }

    private static RuleChangeJobApi.WriteWarning warning(String code, String text) {
        return new RuleChangeJobApi.WriteWarning(code, text);
    }
}
