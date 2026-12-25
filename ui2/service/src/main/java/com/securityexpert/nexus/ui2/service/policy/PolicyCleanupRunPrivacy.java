package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The aiview projection of the cleanup run bodies and of the report block: a closed table. Numbers and booleans pass; a string
 * passes only when its key and its shape are known (ids, digests, times, closed words, Overwatch's own fixed sentences); rule,
 * object and scope names and principals become pseudonyms, a close reason reads "reason present", and anything else is withheld.
 */
final class PolicyCleanupRunPrivacy {
    static final String WITHHELD = "Withheld in AIView";

    private static final Pattern ID = Pattern.compile("[A-Za-z0-9._:|-]{1,200}");
    private static final Pattern SERVICE = Pattern.compile("(?:tcp|udp)/[0-9]{1,5}(?:-[0-9]{1,5})?");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern TIME = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9:.]{1,18}(Z|[+-][0-9:]{2,6})?)?");
    private static final Pattern WORD = Pattern.compile("[A-Z][A-Z0-9_]{0,63}");
    private static final Pattern LABEL = Pattern.compile("(Reprint of )?Report\\.[0-9]|Final report");
    private static final Set<String> ID_KEYS = Set.of("runId", "correlationId", "policyId", "ruleId", "itemId", "previousItemId",
            "proposalId", "reportRunId", "moveTargetRuleId", "groupId", "objectId", "clusterId", "canonicalId", "anchorPolicyId",
            "scopeRef", "memberId", "memberIds", "objectIds", "analysisId");
    private static final Set<String> TIME_KEYS = Set.of("snapshotCollectedAt", "countersCollectedAt", "createdAt", "closedAt",
            "occurredAt", "reportExpiresAt", "generatedAt", "evidenceCollectedAt", "collectedAt", "lastHit", "hitsCollectedAt", PolicyZeroHits.FIELD,
            "earliestNextStage", "observedDisabledSince", "modifiedAt", "referenceAt", "scheduleEnd", "windowFrom", "windowTo");
    private static final Set<String> WORD_KEYS = Set.of("vendor", "flow", "runState", "phase", "kind", "options", "defaultOption",
            "warnings", "logWord", "result", "reason", "note", "check", "disabledSinceState", "attributionState", "option",
            "observation", "scheduleSubKind", "scheduleBound", "category", "moveResult", "packageVerdict", "placement",
            "newRuleObservation", "grade", "scopeKind", "unusedBasis", "candidatesFilterScope", "narrowingSource", "choice",
            "operatorReasonState", "referenceKind", "recentMark", "changeHistory");
    private static final Set<String> OBJECT_NAME_KEYS = Set.of("objectName", "groupName", "canonicalName", "memberName",
            "objectNames");
    private static final Pattern OBJECT_TYPE = Pattern.compile("[a-z0-9-]{1,40}");
    /** The rule cells an object reference can sit in. */
    private static final Set<String> RULE_CELLS = Set.of("source", "destination", "service", "application", "time", "schedule",
            "install-on", "vpn", "content", "inline-layer", "translated-source", "translated-source-fallback",
            "translated-destination", "translated-destination-dynamic", "translated-service");
    /** The cells of a consolidation group by object name; {@code users} are identities. */
    private static final Set<String> OBJECT_KEYS = Set.of("source", "destination", "service", "application", "mergedSource",
            "mergedDestination", "mergedService", "mergedApplication");
    private static final Set<String> USER_KEYS = Set.of("users", "mergedUsers");
    private static final Set<String> TEXT_KEYS = Set.of("comment", "mergedComment", "mergedDescription");
    private static final Set<String> CELL_WORDS = Set.of("source", "destination", "service", "source-user");
    private static final Pattern PLAIN = Pattern.compile("[A-Za-z _-]{1,40}");
    private static final Set<String> ACTOR_KEYS = Set.of("createdBy", "closedBy", "actor");

    private PolicyCleanupRunPrivacy() {
    }

    static Object mask(Object value, String key, TopologyNamePseudonymizer names) {
        // The rules planned from an uploaded log hold observed addresses: only the position and plain port services pass.
        if (key.equals("plannedRules")) return value instanceof List<?> rules ? rules.stream().map(PolicyCleanupRunPrivacy::planned).toList() : List.of();
        // A report row of a planned rule (it has a position) holds observed addresses in the same way.
        if (key.equals("narrowRules") && value instanceof List<?> rows) {
            return rows.stream().map(row -> {
                Object masked = mask(row, "", names);
                if (row instanceof Map<?, ?> source && source.containsKey("position") && masked instanceof Map<?, ?> out) {
                    Map<Object, Object> merged = new LinkedHashMap<>(out);
                    merged.putAll(planned(source));
                    return merged;
                }
                return masked;
            }).toList();
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            // previousObservations is keyed by item id; its values are closed observation words.
            boolean observations = "previousObservations".equals(key);
            map.forEach((k, v) -> out.put(String.valueOf(k),
                    observations ? word(v) : mask(v, String.valueOf(k), names)));
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) out.add(mask(item, key, names));
            return out;
        }
        if (!(value instanceof String text)) return value;
        if (text.isEmpty()) return text;
        if (ID_KEYS.contains(key)) return ID.matcher(text).matches() ? text : WITHHELD;
        if (key.equals("sha256") || key.equals("reportSha256") || key.equals("choiceSha256")) return DIGEST.matcher(text).matches() ? text : WITHHELD;
        if (TIME_KEYS.contains(key)) return TIME.matcher(text).matches() ? text : WITHHELD;
        if (WORD_KEYS.contains(key)) return word(text);
        if (key.equals("hitSource")) return text.equals("device") || text.equals("mds") ? text : WITHHELD;
        if (key.equals("label")) return LABEL.matcher(text).matches() ? text : WITHHELD;
        if (key.equals("statement")) return PolicyCleanupRunService.W0_STATEMENT.equals(text) ? text : WITHHELD;
        if (key.equals("ruleName")) return "UNKNOWN".equals(text) ? text : names.maskPolicyName("rule", text);
        if (key.equals("lastModifier")) return names.maskPolicyName("last-modifier", text);
        if (OBJECT_NAME_KEYS.contains(key)) return "UNKNOWN".equals(text) ? text : names.maskPolicyName("object", text);
        if (key.equals("policyName")) return "UNKNOWN".equals(text) ? text : names.maskPolicyName("policy", text);
        if (key.equals("scopeName")) return "UNKNOWN".equals(text) || "Shared".equals(text) ? text : names.maskDomainName(text);
        if (key.equals("objectType")) return OBJECT_TYPE.matcher(text).matches() ? text : WITHHELD;
        if (key.equals("cell")) return RULE_CELLS.contains(text) ? text : WITHHELD;
        if (key.equals("uncounted")) return PolicyDomainIndex.REASONS.contains(text) ? text : WITHHELD;
        if (key.equals("manualCheck")) return PolicyCleanupObjectFlows.MANUAL_CHECK.equals(text) ? text : WITHHELD;
        if (key.equals("closeReason") || key.equals("operatorReason")) return "reason present";
        if (OBJECT_KEYS.contains(key) || USER_KEYS.contains(key)) {
            if (text.equals("UNKNOWN") || text.equalsIgnoreCase("any")) return text;
            return USER_KEYS.contains(key) ? names.identityTokens().user(text.strip()) : names.maskPolicyName("object", text);
        }
        if (TEXT_KEYS.contains(key)) return "text present";
        if (key.equals("mergedRuleName")) return names.maskPolicyName("rule", text);
        if (key.equals("differingCell")) return CELL_WORDS.contains(text) ? text : WITHHELD;
        if (key.equals("action") || key.equals("log")) return PLAIN.matcher(text).matches() ? text : WITHHELD;
        if (ACTOR_KEYS.contains(key)) {
            return text.startsWith("USR-") || text.startsWith("system:") ? text : names.identityTokens().user(text.strip());
        }
        return WITHHELD;
    }

    private static Map<String, Object> planned(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> rule)) return out;
        out.put("position", rule.get("position"));
        out.put("source", List.of(WITHHELD));
        out.put("destination", List.of(WITHHELD));
        out.put("service", rule.get("service") instanceof List<?> services ? services.stream()
                .map(s -> s instanceof String text && SERVICE.matcher(text).matches() ? text : WITHHELD).toList() : List.of());
        return out;
    }

    private static Object word(Object value) {
        if (!(value instanceof String text)) return value;
        return WORD.matcher(text).matches() ? text : WITHHELD;
    }
}
