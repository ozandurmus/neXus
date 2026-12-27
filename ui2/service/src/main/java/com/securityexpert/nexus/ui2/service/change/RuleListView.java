package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Policy;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The JSON body of a resolved rule list. For the replay viewer every name is the same pseudonym the policy screens show
 * (manager, domain or device group, policy, section, rule); ids, UIDs, numbers, times and closed words pass. A pasted
 * line comes back only as a UID, a {@code #number} or the pseudonym of the rule name it matched; an unmatched text is
 * withheld, so the answer never echoes a name.
 */
final class RuleListView {

    static final int INCOMPLETE_SHOWN = 20;
    static final String WITHHELD = "Withheld in AIView";
    /** Palo Alto section names are given by our mapper; Check Point section names are typed by administrators. */
    private static final Set<String> PAN_SECTIONS = Set.of("Pre rules", "Post rules", "Local rules", "Pre NAT rules",
            "Post NAT rules", "Pre default rules", "Post default rules", "Local NAT rules", "Local default rules");
    private static final Set<String> ACTIONS = Set.of("", "Accept", "Drop", "Reject", "accept", "drop", "reject", "allow",
            "deny", "reset-client", "reset-server", "reset-both", "Apply Layer", "Ask", "Inform", "no-nat", "source-nat",
            "destination-nat", "source-and-destination-nat", "hide", "static");

    private final TopologyNamePseudonymizer names;

    private final Map<String, String> hostnames;

    /** {@code names}: null for an unmasked answer. {@code hostnames}: see {@link ManagerName#of}. */
    RuleListView(TopologyNamePseudonymizer names, Map<String, String> hostnames) {
        this.names = names;
        this.hostnames = hostnames;
    }

    Map<String, Object> render(RuleListResolver.Answer answer) {
        Map<String, Object> body = new LinkedHashMap<>();
        Map<RuleListResolver.Result, Integer> counts = new LinkedHashMap<>();
        for (var result : RuleListResolver.Result.values()) counts.put(result, 0);
        List<Map<String, Object>> lines = new ArrayList<>();
        for (var line : answer.lines()) {
            counts.merge(line.result(), 1, Integer::sum);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("line", line.line());
            row.put("kind", line.kind().name());
            row.put("text", text(line));
            row.put("result", line.result().name());
            row.put("duplicateOf", line.duplicateOf());
            row.put("matches", line.matches().stream().map(this::match).toList());
            lines.add(row);
        }
        Map<String, Object> countRow = new LinkedHashMap<>();
        countRow.put("lines", lines.size());
        counts.forEach((result, count) -> countRow.put(result.name(), count));
        body.put("counts", countRow);
        body.put("proposed", answer.proposed());
        body.put("chosen", answer.chosen());
        body.put("candidates", answer.candidates().stream().map(c -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("candidateId", c.candidateId());
            row.put("policyId", c.policyId());
            row.put("vendor", c.vendor());
            row.put("managerId", c.managerId());
            row.put("manager", manager(c.manager(), c.managerId()));
            row.put("container", container(c.container()));
            row.put("policy", policy(c.policy()));
            row.put("lineCount", c.lineCount());
            row.put("complete", c.complete());
            row.put("delivery", c.delivery());
            return row;
        }).toList());
        body.put("lines", lines);
        body.put("searched", searched(answer.searched()));
        return body;
    }

    private Map<String, Object> searched(RuleListResolver.Searched searched) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", searched.policies());
        out.put("rules", searched.rules());
        out.put("incompletePolicies", searched.incomplete().size());
        out.put("incomplete", searched.incomplete().stream().limit(INCOMPLETE_SHOWN).map((Policy p) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("policyId", p.policyId());
            row.put("manager", manager(p.sourceName(), p.sourceId()));
            row.put("container", container(p.containerName()));
            row.put("policy", policy(p.name()));
            row.put("collectedAt", p.collectedAt());
            return row;
        }).toList());
        out.put("incompleteMore", Math.max(0, searched.incomplete().size() - INCOMPLETE_SHOWN));
        out.put("notDeliveredPolicies", searched.notDelivered());
        out.put("oldestCollectedAt", searched.oldestCollectedAt());
        out.put("newestCollectedAt", searched.newestCollectedAt());
        return out;
    }

    private Map<String, Object> match(RuleListResolver.Match match) {
        var first = match.policies().get(0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("vendor", match.vendor());
        out.put("managerId", match.managerId());
        out.put("manager", manager(match.manager(), match.managerId()));
        out.put("container", container(match.container()));
        out.put("candidateId", first.candidateId());
        out.put("policy", policy(first.policy()));
        out.put("section", section(match.vendor(), first.section()));
        out.put("number", first.number());
        out.put("uid", match.uid());
        out.put("name", ruleName(match.name()));
        out.put("enabled", match.enabled());
        out.put("action", names == null || ACTIONS.contains(match.action()) ? match.action() : WITHHELD);
        out.put("rulebase", match.rulebase());
        out.put("collectedAt", first.collectedAt());
        out.put("policies", match.policies().stream().map(p -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("candidateId", p.candidateId());
            row.put("policyId", p.policyId());
            row.put("policy", policy(p.policy()));
            row.put("section", section(match.vendor(), p.section()));
            row.put("number", p.number());
            row.put("collectedAt", p.collectedAt());
            row.put("complete", p.complete());
            row.put("delivery", p.delivery());
            return row;
        }).toList());
        return out;
    }

    private String text(RuleListResolver.LineAnswer line) {
        if (names == null || line.kind() != RuleListResolver.Kind.NAME) return line.text();
        // A duplicate carries no match of its own; its first line shows what it was.
        return line.matches().isEmpty() ? null : ruleName(line.matches().get(0).name());
    }

    private String manager(String stored, String sourceId) {
        String name = ManagerName.of(hostnames, sourceId, stored);
        return names == null || ManagerName.NOT_KNOWN.equals(name) ? name : names.maskDeviceName(name, null, sourceId);
    }

    private String container(String name) {
        // "Shared" is the vendor's own word for the Panorama scope above every device group.
        return names == null || name.isEmpty() || RuleListResolver.PAN_SHARED.equals(name) ? name : names.maskDomainName(name);
    }

    private String policy(String name) {
        return names == null || RuleListResolver.PAN_SHARED.equals(name) ? name : names.maskPolicyName("policy", name);
    }

    private String section(String vendor, String name) {
        return names == null || "PAN".equals(vendor) && PAN_SECTIONS.contains(name) ? name : names.maskPolicyName("section", name);
    }

    private String ruleName(String name) {
        return names == null ? name : names.maskPolicyName("rule", name);
    }
}
