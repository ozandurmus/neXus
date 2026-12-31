package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;

/**
 * The AIView projection of the "Rule cleanup" report. Fail closed: a field that is not listed here is dropped. Names get the
 * pseudonyms of the policy screens and the Changes screen; comments are withheld.
 */
final class PolicyRuleCleanupPrivacy {
    private PolicyRuleCleanupPrivacy() {}

    private static final Set<String> SAME = Set.of("cleanupView", "from", "to", "total", "page", "pageSize", "policyId", "ruleId",
            "vendor", "disabled", "deleted", "enabledAgain", "rulesAtStart", "share", "disabledShare", "deletedShare", "differentRules",
            "policiesWithChanges", "policiesNotKnown", "lastReadAt", "historyFrom", "reason", "number", "kind", "at", "atSource",
            "previousReadAt", "disabledBefore", "disabledSince", "createdInPeriod", "counts", "DISABLED", "DELETED", "ENABLED_AGAIN", "more", "negated");

    static Map<String, Object> mask(Map<?, ?> body, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        var out = new LinkedHashMap<String, Object>();
        body.forEach((k, v) -> {
            String key = String.valueOf(k);
            Object value = switch (key) {
                case "totals" -> v instanceof Map<?, ?> map ? mask(map, names, ips) : null;
                // the count of policies in the totals, the list of them in the body
                case "policies", "rows" -> v instanceof List<?> list
                        ? list.stream().map(item -> item instanceof Map<?, ?> map ? mask(map, names, ips) : Map.of()).toList()
                        : v instanceof Number ? v : null;
                case "source", "destination", "service" -> v instanceof Map<?, ?> map ? mask(map, names, ips) : null;
                case "names" -> v instanceof List<?> list ? list.stream().map(n -> object(String.valueOf(n), names, ips)).toList() : List.of();
                case "policyName" -> policy(v, names);
                // "name" is a rule's name in a rule row (it has a rule id) and a policy's name in a policy row
                case "name" -> body.containsKey("ruleId") ? "UNKNOWN".equals(v) ? v : PolicyPrivacy.mask(Map.of("number", 0, "name", v), "", names, ips)
                        instanceof Map<?, ?> m ? m.get("name") : "UNKNOWN" : policy(v, names);
                case "containerName", "section", "uid", "by", "comment" -> v == null || "".equals(v) ? v
                        : PolicyPrivacy.mask(v, switch (key) {
                            case "section" -> "sectionName";
                            case "uid" -> "ruleUid";
                            case "by" -> "changedBy";
                            default -> key;
                        }, names, ips);
                default -> SAME.contains(key) ? v instanceof Map<?, ?> map ? mask(map, names, ips) : v : null;
            };
            out.put(key, value);
        });
        return out;
    }

    private static Object policy(Object value, TopologyNamePseudonymizer names) {
        return value instanceof String text ? names.maskPolicyName("policy", text) : null;
    }

    private static Object object(String name, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        if (name.equalsIgnoreCase("any")) return "ANY";
        return PolicyPrivacy.mask(Map.of("name", name), "source", names, ips) instanceof Map<?, ?> m ? m.get("name") : "UNKNOWN";
    }
}
