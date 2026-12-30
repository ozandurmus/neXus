package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleActivityRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** The "Rule activity" list: the rules whose comment contains a text, and their use since the last install. */
@Service
public class PolicyRuleActivityService {

    static final int LIMIT = 5_000;
    /** A rule whose comment says it was narrowed is never listed; only the number of such rules is told. */
    static final String EXCLUDED_WORD = "daraltilmis";

    static final String USED = "USED";
    static final String NO_HIT_SEEN = "NO_HIT_SEEN";
    static final String UNKNOWN = "UNKNOWN";

    record Usage(String usage, String reason) {
    }

    private final PolicyRuleActivityRepository rules;
    private final PolicyLastInstall installs;

    @Autowired
    public PolicyRuleActivityService(TransactionBoundary transactions, PolicyLastInstall installs) {
        this.rules = new PolicyRuleActivityRepository(transactions);
        this.installs = installs;
    }

    public Map<String, Object> search(String text) {
        var found = rules.search(text, EXCLUDED_WORD, LIMIT);
        var installed = installs.of(found.policies().stream().map(PolicyRuleActivityRepository.Policy::policyId)
                .collect(Collectors.toSet()));
        Map<String, String> collected = new LinkedHashMap<>();
        List<Map<String, Object>> policies = new ArrayList<>();
        for (var policy : found.policies()) {
            collected.put(policy.policyId(), policy.collectedAt());
            var install = installed.get(policy.policyId());
            Map<String, Object> installBody = new LinkedHashMap<>();
            installBody.put("lastInstall", install.lastInstall() == null ? null : install.lastInstall().toString());
            installBody.put("basis", install.basis());
            installBody.put("crossChecked", install.crossChecked());
            installBody.put("warning", install.warning());
            installBody.put("gateways", install.gateways());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("policyId", policy.policyId());
            body.put("name", policy.name());
            body.put("vendor", policy.vendor());
            body.put("containerName", policy.containerName());
            body.put("collectedAt", policy.collectedAt());
            body.put("install", installBody);
            policies.add(body);
        }
        List<Map<String, Object>> listed = new ArrayList<>();
        for (var rule : found.rules()) {
            var usage = usage(installed.get(rule.policyId()).lastInstall(), rule.hits(), rule.lastHit(),
                    rule.counterState(), instant(collected.get(rule.policyId())));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("policyId", rule.policyId());
            body.put("ruleId", rule.ruleId());
            body.put("uid", rule.uid());
            body.put("number", rule.number());
            body.put("name", rule.name());
            body.put("section", rule.section());
            body.put("action", rule.action());
            body.put("enabled", rule.enabled());
            body.put("comment", rule.comment());
            body.put("hits", rule.hits());
            body.put("lastHit", rule.lastHit());
            body.put("usage", usage.usage());
            body.put("usageReason", usage.reason());
            listed.add(body);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("text", text);
        body.put("excluded", found.excluded());
        body.put("capped", found.total() > found.rules().size());
        body.put("total", found.total());
        body.put("policies", policies);
        body.put("rules", listed);
        return body;
    }

    /** A missing counter is never "not used". */
    static Usage usage(Instant lastInstall, Long hits, String lastHit, String counterState, Instant collectedAt) {
        if (lastInstall == null) return new Usage(UNKNOWN, "The last install time of this policy is not known.");
        Instant hit = instant(lastHit);
        if (hit != null && !hit.isBefore(lastInstall)) return new Usage(USED, null);
        if (PolicySnapshot.HitCounts.NOT_ON_FIREWALL.equals(counterState)) {
            return new Usage(UNKNOWN, "No firewall lists this rule yet.");
        }
        if (hits == null) return new Usage(UNKNOWN, "No hit counter was read for this rule.");
        if (hits > 0 && hit == null) return new Usage(UNKNOWN, "The rule has hits, but the time of the last one is not known.");
        if (collectedAt == null || !collectedAt.isAfter(lastInstall)) {
            return new Usage(UNKNOWN, "The policy was not collected after its last install.");
        }
        return new Usage(NO_HIT_SEEN, null);
    }

    private static Instant instant(String text) {
        if (text == null) return null;
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }
}
