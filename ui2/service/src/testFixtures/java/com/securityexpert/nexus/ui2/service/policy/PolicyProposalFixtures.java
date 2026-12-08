package com.securityexpert.nexus.ui2.service.policy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * Synthetic Check Point snapshots for the proposal tests (service unit tests and the PostgreSQL integration tests): one section of
 * four rules over a few synthetic objects. Names are pseudonym-shaped and addresses are documentation addresses.
 */
public final class PolicyProposalFixtures {
    public static final String POLICY_ID = "pol-proposal-01";
    public static final String COLLECTED_AT = "2026-12-07T10:00:00Z";
    public static final String PLANTED_RULE_NAME = "RULE-PLANTED-IDENTITY-77";

    private PolicyProposalFixtures() {
    }

    public static Map<String, PolicyObject> objects(String hostValue) {
        Map<String, PolicyObject> map = new LinkedHashMap<>();
        map.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        map.put("host-a", new PolicyObject("host-a", "OBJ-HOST-01", "host", List.of(), List.of("ipv4-address: " + hostValue), "RESOLVED"));
        map.put("net-a", new PolicyObject("net-a", "OBJ-NET-01", "network", List.of(), List.of("ip-netmask: 198.51.100.0/24"), "RESOLVED"));
        map.put("svc-https", new PolicyObject("svc-https", "OBJ-SVC-443", "service-tcp", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        return map;
    }

    public static Rule rule(int number, String name, boolean enabled, String sourceRef, String action) {
        return new Rule("rule-" + number, "00000000-0000-4000-8000-0000000000" + String.format("%02d", number), number, name, enabled,
                new Cell(List.of(sourceRef), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), action, "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
    }

    /** Four rules; {@code hostValue} is the address the object {@code host-a} (the source of rule 1) holds. */
    public static PolicySnapshot snapshot(String collectedAt, String hostValue, String ruleOneAction) {
        Metadata meta = new Metadata(POLICY_ID, "src-01", "MGR-BRAVO-01", "CP", "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01", collectedAt, null, List.of());
        Section section = new Section("sec-1", "Access Layer", "CP access layer", null, List.of(
                rule(1, "RULE-ALPHA-01", true, "host-a", ruleOneAction),
                rule(2, PLANTED_RULE_NAME, false, "net-a", "Accept"),
                rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                rule(4, "RULE-ALPHA-04", true, "any", "Drop")));
        return new PolicySnapshot(meta, List.of(section), objects(hostValue));
    }

    public static PolicySnapshot snapshot() {
        return snapshot(COLLECTED_AT, "192.0.2.10", "Accept");
    }

    /** A valid proposal body over {@link #snapshot()}: delete rule 2, disable rule 1, reorder rule 3 above rule 1. */
    public static Map<String, Object> body() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("title", "Quarterly cleanup of PKG-ALPHA-01");
        body.put("changeTicketRef", "CHG-2026-0042");
        body.put("summaryNote", "Disabled and expired rules of the access layer.");
        body.put("packageEquivalence", "CHANGES");
        body.put("items", List.of(
                item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null),
                item("rule-1", "expired", "I9", "SUPPORTED", "DISABLE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null),
                item("rule-3", "reorder", "I7", "PROVEN", "REORDER_RULE", "NO_BEHAVIOUR_CHANGE", "rule-1", null)));
        return body;
    }

    public static Map<String, Object> item(String ruleId, String queue, String type, String grade, String option, String effect,
            String targetRuleId, String reason) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("ruleId", ruleId);
        item.put("findingQueue", queue);
        item.put("insightType", type);
        item.put("evidenceGrade", grade);
        item.put("evidenceCodes", List.of("DISABLED_DAYS:120", "COLLECTION_COMPLETE"));
        item.put("optionKind", option);
        item.put("changeEffect", effect);
        item.put("policyWarnings", List.of("TOUCHES_PERMISSIVE_RULE"));
        if (targetRuleId != null) item.put("targetRuleId", targetRuleId);
        if (reason != null) item.put("decisionReason", reason);
        return item;
    }
}
