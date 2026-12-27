package com.securityexpert.nexus.ui2.service.change;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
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

    RuleChangeJobApi.JobSummary summary(RuleChangeJobRepository.Job job) {
        return new RuleChangeJobApi.JobSummary(job.jobId(), jobName(job.name()), job.action(), job.state(), job.lineCount(),
                job.selectedRules(), job.partCount(), job.digest(), job.createdAt(), job.updatedAt(), job.checkedAt());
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
                item.contentDigest(), item.warningClasses(), item.ticked());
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
