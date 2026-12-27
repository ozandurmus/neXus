package com.securityexpert.nexus.ui2.service.change;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * "Rule changes" part S0: answers which policy a pasted list of rule UIDs or names belongs to, from the stored policies.
 * Read-only: no manager or device is contacted, no command is built and nothing is written.
 */
public final class RuleListService {

    private final PolicyRuleIndexRepository index;
    private final Supplier<Map<String, String>> delivery;
    private final TopologyNamePseudonymizer names;
    private final Supplier<Map<String, String>> hostnames;

    /**
     * @param delivery by policy id, {@code DELIVERED}, {@code NOT_DELIVERED} or {@code NOT_KNOWN}
     * @param names    the pseudonyms of the masked answer; null refuses a masked request
     */
    public RuleListService(PolicyRuleIndexRepository index, Supplier<Map<String, String>> delivery,
            TopologyNamePseudonymizer names) {
        this(index, delivery, names, () -> null);
    }

    /** @param hostnames the manager names of an answer by device id, see {@link ManagerName#of} */
    public RuleListService(PolicyRuleIndexRepository index, Supplier<Map<String, String>> delivery,
            TopologyNamePseudonymizer names, Supplier<Map<String, String>> hostnames) {
        this.hostnames = Objects.requireNonNull(hostnames);
        this.index = Objects.requireNonNull(index);
        this.delivery = Objects.requireNonNull(delivery);
        this.names = names;
    }

    /** @throws RuleListResolver.Refusal for a list that cannot be read or an unknown chosen candidate */
    public Map<String, Object> resolve(List<String> raw, String candidateId, boolean masked) {
        if (masked && names == null) throw new IllegalStateException("rule list projection unavailable");
        List<RuleListResolver.Line> lines = RuleListResolver.parse(raw);
        String chosen = candidateId == null || candidateId.isBlank() || candidateId.indexOf(0) >= 0 ? null : candidateId;
        var found = index.search(RuleListResolver.keys(lines), chosen, RuleListResolver.numbers(lines));
        var answer = RuleListResolver.resolve(lines, chosen, found, new HashMap<>(delivery.get()));
        return new RuleListView(masked ? names : null, hostnames.get()).render(answer);
    }
}
