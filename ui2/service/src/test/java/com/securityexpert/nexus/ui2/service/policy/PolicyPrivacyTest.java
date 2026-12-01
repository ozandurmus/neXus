package com.securityexpert.nexus.ui2.service.policy;

import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;

class PolicyPrivacyTest {
    @Test void hitProjectionPreservesCountersDatesProvenanceAndMasksMemberContext() {
        var body = Map.of("hitCounts", Map.of("hits", 12, "source", "device", "lastHit", "2026-07-01T00:00:00Z", "level", "high",
                "firewalls", List.of(Map.of("deviceId", "device-1", "context", "Synthetic context", "createdAt", "2026-01-01T00:00:00Z"))));
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(body, "", names, ips)).path("hitCounts");
        assertEquals(12, masked.path("hits").asInt()); assertEquals("device", masked.path("source").asText());
        assertEquals("2026-07-01T00:00:00Z", masked.path("lastHit").asText());
        assertEquals("device-1", masked.path("firewalls").get(0).path("deviceId").asText());
        assertFalse(masked.toString().contains("Synthetic context"));
    }
    @Test void inventoryUsesRuleObjectAliasesMasksIpsAndRetainsOpaqueJoinsAndGaps() {
        var item = Map.of("id", "object-1", "uid", "uid-001", "name", "Synthetic address", "type", "host",
            "members", List.of("uid-002"), "values", List.of("ipv4-address: 192.0.2.8", "port: 443"),
            "policyInstallations", List.of(Map.of("policyName", "Synthetic policy", "installed", false)));
        var body = Map.of("objects", List.of(item), "types", List.of(Map.of("type", "hosts", "status", "COLLECTION_FAILED",
            "reason", "policy: TIMEOUT", "pages", 2, "seconds", 1.25)));
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        var object = masked.path("objects").get(0);
        assertEquals(names.maskPolicyName("address", "Synthetic address"), object.path("name").asText());
        assertEquals("uid-001", object.path("uid").asText()); assertEquals("uid-002", object.path("members").get(0).asText());
        assertEquals("ipv4-address: " + ips.mask("192.0.2.8"), object.path("values").get(0).asText());
        assertEquals("port: 443", object.path("values").get(1).asText());
        assertEquals(names.maskPolicyName("policy", "Synthetic policy"), object.path("policyInstallations").get(0).path("policyName").asText());
        assertEquals("COLLECTION_FAILED", masked.path("types").get(0).path("status").asText());
        assertEquals("hosts", masked.path("types").get(0).path("type").asText());
        assertFalse(masked.toString().contains("Synthetic")); assertFalse(masked.toString().contains("192.0.2.8"));
    }
    @Test void domainUsageDuplicatesAndInstallationMaskNestedNamesButKeepSafeFlagsAndJoinKeys() {
        var object = Map.of("uid", "uid-001", "name", "Synthetic address", "type", "host", "duplicateId", "duplicate-1", "emptyGroup", false,
            "values", List.of("ipv4-address: 192.0.2.8"));
        var body = Map.of("object", object, "duplicates", List.of(Map.of("id", "duplicate-1", "objects", List.of(object))),
            "rules", List.of(Map.of("policyId", "policy-1", "policyName", "Synthetic package", "layerName", "Synthetic layer", "number", 7)),
            "groups", List.of(Map.of("id", "group-1", "name", "Synthetic group", "type", "group")),
            "installations", List.of(Map.of("deviceId", "device-1", "name", "Synthetic gateway", "allTargets", true, "installed", false)));
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        assertFalse(masked.toString().contains("Synthetic")); assertFalse(masked.toString().contains("192.0.2.8"));
        assertEquals("duplicate-1", masked.path("object").path("duplicateId").asText());
        assertEquals(masked.path("object").path("name"), masked.path("duplicates").get(0).path("objects").get(0).path("name"));
        assertEquals("uid-001", masked.path("object").path("uid").asText());
        assertEquals(7, masked.path("rules").get(0).path("number").asInt());
        assertEquals(names.maskDeviceName("Synthetic gateway", null), masked.path("installations").get(0).path("name").asText());
        assertTrue(masked.path("installations").get(0).path("allTargets").asBoolean());
        assertFalse(masked.path("installations").get(0).path("installed").asBoolean());
    }
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    @Test void proposalMergesMaskBothRuleNamesAndKeepOnlyClosedVocabulary() {
        String survivorName = "Synthetic surviving rule";
        String mergedName = "Synthetic merged rule";
        String comment = "Synthetic free-text comment";
        String unknown = "Synthetic unknown word";
        var survivor = Map.of("ruleId", "rule-1", "ruleName", survivorName, "ruleNumber", 10, "comment", comment);
        var merged = Map.of("ruleId", "rule-2", "ruleName", mergedName, "ruleNumber", 20);
        var body = Map.of(
                "merges", List.of(
                        Map.of("surviving", survivor, "merged", merged, "differingCell", "source",
                                "result", PolicyMerge.MERGE_CANDIDATE, "accepted", true,
                                "equivalence", PolicyReorder.EQUIVALENT, "comment", comment),
                        Map.of("result", PolicyMerge.NOT_PROVEN, "reason", PolicyMerge.BUDGET,
                                "equivalence", PolicyMerge.NOT_PROVEN, "accepted", false),
                        Map.of("differingCell", unknown, "result", PolicyReorder.SAFE,
                                "equivalence", PolicyReorder.CHANGES, "reason", "COLLECTION_SKIPPED"),
                        Map.of("result", unknown, "equivalence", unknown, "reason", comment,
                                "differingCell", Map.of("ruleId", comment))),
                "steps", List.of(Map.of("result", PolicyMerge.MERGE_CANDIDATE)),
                "mergesRefused", Map.of(PolicyMerge.NOT_PROVEN, 1, unknown, 3),
                "mergesNote", "+2 more", "mergesEmptyReason", PolicyProposalMerges.NO_CANDIDATE);
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        var rows = masked.path("merges");
        for (String planted : List.of(survivorName, mergedName, comment, unknown)) {
            assertFalse(masked.toString().contains(planted));
        }
        var accepted = rows.get(0);
        assertEquals(names.maskPolicyName("rule", survivorName), accepted.path("surviving").path("ruleName").asText());
        assertEquals(names.maskPolicyName("rule", mergedName), accepted.path("merged").path("ruleName").asText());
        assertEquals("rule-1", accepted.path("surviving").path("ruleId").asText());
        assertEquals(20, accepted.path("merged").path("ruleNumber").asInt());
        assertFalse(accepted.has("comment"));
        assertFalse(accepted.path("surviving").has("comment"));
        assertTrue(accepted.path("accepted").asBoolean());
        assertEquals("source", accepted.path("differingCell").asText());
        assertEquals(PolicyMerge.MERGE_CANDIDATE, accepted.path("result").asText());
        assertEquals(PolicyReorder.EQUIVALENT, accepted.path("equivalence").asText());
        assertEquals(PolicyMerge.BUDGET, rows.get(1).path("reason").asText());
        assertEquals(PolicyMerge.NOT_PROVEN, rows.get(1).path("result").asText());
        assertEquals(PolicyMerge.NOT_PROVEN, rows.get(1).path("equivalence").asText());
        for (String field : List.of("differingCell", "result", "reason", "equivalence")) {
            assertEquals("UNKNOWN", rows.get(2).path(field).asText(), field);
            assertEquals("UNKNOWN", rows.get(3).path(field).asText(), field);
        }
        assertEquals("UNKNOWN", masked.path("steps").get(0).path("result").asText());
        assertEquals("+2 more", masked.path("mergesNote").asText());
        assertEquals(PolicyProposalMerges.NO_CANDIDATE, masked.path("mergesEmptyReason").asText());
        assertEquals("UNKNOWN", PolicyPrivacy.mask("+2 more " + comment, "mergesNote", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask(unknown, "mergesEmptyReason", names, ips));

        var refused = masked.path("mergesRefused");
        List<String> keys = new ArrayList<>();
        refused.fieldNames().forEachRemaining(keys::add);
        assertEquals(PolicyProposalMerges.REFUSALS, keys);
        for (String key : keys) assertEquals(key.equals(PolicyMerge.NOT_PROVEN) ? 1 : 0, refused.path(key).intValue(), key);
    }

    @Test void typedNamesAreStableCaseSensitiveAndUniqueBeyondTheTopologyDictionary() {
        for (String type : List.of("policy", "rule", "address", "group", "service", "application", "profile-setting/group", "tag")) {
            String label = names.maskPolicyName(type, "Synthetic label");
            assertTrue(label.matches("(?:POL|RULE|ADDR|GRP|SVC|APP|PROF|TAG)-[A-Z]+-[0-9]{2,4}"));
            assertEquals(label, names.maskPolicyName(type, "Synthetic label"));
            assertNotEquals(label, names.maskPolicyName(type, "synthetic label"));
        }
        Set<String> labels = new HashSet<>();
        for (int i = 0; i < 10000; i++) assertTrue(labels.add(names.maskPolicyName("rule", "Synthetic rule " + i)));
    }

    @Test void policyRuleObjectsAndHistoryShareTheirTypedAliasesWithoutChangingKeys() {
        var policy = Map.of("id", "policy-1", "sourceId", "source-1", "name", "Synthetic policy");
        var rule = Map.of("id", "rule-1", "number", 1, "name", "Synthetic rule");
        var object = Map.of("id", "object-1", "type", "address", "name", "Synthetic address");
        var body = Map.of("metadata", policy, "rules", List.of(rule), "object", object,
                "changes", List.of(Map.of("field", "name", "before", "Synthetic rule", "after", "Synthetic renamed rule")));
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        assertEquals(names.maskPolicyName("policy", "Synthetic policy"), masked.path("metadata").path("name").asText());
        assertEquals(names.maskPolicyName("address", "Synthetic address"), masked.path("object").path("name").asText());
        assertEquals(masked.path("rules").get(0).path("name"), masked.path("changes").get(0).path("before"));
        assertEquals("object-1", masked.path("object").path("id").asText());
        assertFalse(masked.toString().contains("Synthetic"));
        assertFalse(masked.toString().matches(".*[a-f0-9]{32}.*"));
    }

    @Test void eachSourceJobRetainsItsOwnStateAndCollectionTime() {
        var sources = List.of(
            Map.of("sourceId", "source-1", "collection", Map.of("state", "COMPLETED", "collectedAt", "2026-10-02T06:06:00Z")),
            Map.of("sourceId", "source-2", "collection", Map.of("state", "EXECUTING", "step", 3)));
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(Map.of("sources", sources), "", names, ips));
        assertEquals("COMPLETED", masked.path("sources").get(0).path("collection").path("state").asText());
        assertEquals("EXECUTING", masked.path("sources").get(1).path("collection").path("state").asText());
        assertEquals("2026-10-02T06:06:00Z", masked.path("sources").get(0).path("collection").path("collectedAt").asText());
    }
    @Test void permissivenessKeepsOneFixedKeyOrderInTheAiviewProjection() {
        // 2026-11-06 M9: Map.of key order changed with every JVM start; the metric is now level, reasons, score.
        var metric = PolicyRuleMetrics.permissiveness("High", List.of("Any source"), 5);
        assertEquals(List.of("level", "reasons", "score"), new ArrayList<>(metric.keySet()));
        @SuppressWarnings("unchecked")
        var masked = (Map<String, Object>) PolicyPrivacy.mask(Map.of("permissiveness", metric), "", names, ips);
        @SuppressWarnings("unchecked")
        var projected = (Map<String, Object>) masked.get("permissiveness");
        assertEquals(List.of("level", "reasons", "score"), new ArrayList<>(projected.keySet()));
        assertEquals("High", projected.get("level")); assertEquals(5, projected.get("score"));
    }

    /** PANINV-10: the Palo Alto inventory scopes. scopeRef is opaque, scopeKind a closed word, scopeName a masked group name. */
    @Test void paloAltoInventoryScopesPassOnlyTheirOpaqueClosedAndMaskedFields() {
        String group = "DG-ALPHA-CHILD";
        var scopes = List.of(
            new LinkedHashMap<String, Object>(Map.of("scopeRef", "opaque-scope-1", "scopeKind", "SHARED", "scopeName", "Shared", "depth", 0,
                "collectedAt", "2026-11-30T09:00:00Z", "attemptedAt", "2026-11-30T09:00:00Z", "attemptStatus", "RESOLVED", "objectCount", 12)),
            new LinkedHashMap<String, Object>(Map.of("scopeRef", "opaque-scope-2", "scopeKind", "DEVICE_GROUP", "scopeName", group, "depth", 1,
                "collectedAt", "2026-11-30T10:00:00Z", "attemptedAt", "2026-11-30T12:00:00Z", "attemptStatus", "COLLECTION_FAILED", "objectCount", 3)));
        var inventory = new LinkedHashMap<String, Object>();
        inventory.put("inventoryStatus", "COLLECTION_FAILED"); inventory.put("inventoryReason", PolicyQueryService.PAN_INVENTORY_REASONS.iterator().next());
        inventory.put("scopes", scopes); inventory.put("oldestCollectedAt", "2026-11-30T09:00:00Z"); inventory.put("inventoryNote", PolicyQueryService.PAN_INVENTORY_NOTE);
        var masked = new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(PolicyPrivacy.mask(Map.of("inventory", inventory), "", names, ips)).path("inventory");
        assertEquals("opaque-scope-2", masked.path("scopes").get(1).path("scopeRef").asText());
        assertEquals("SHARED", masked.path("scopes").get(0).path("scopeKind").asText());
        assertEquals("Shared", masked.path("scopes").get(0).path("scopeName").asText());
        assertEquals(names.maskDomainName(group), masked.path("scopes").get(1).path("scopeName").asText());
        assertEquals("COLLECTION_FAILED", masked.path("scopes").get(1).path("attemptStatus").asText());
        assertEquals("2026-11-30T09:00:00Z", masked.path("oldestCollectedAt").asText());
        assertEquals(PolicyQueryService.PAN_INVENTORY_NOTE, masked.path("inventoryNote").asText());
        assertFalse(masked.toString().contains(group), "no synthetic group name appears in the masked output");
        // Anything outside the closed vocabularies reads UNKNOWN, never the value.
        assertEquals("UNKNOWN", PolicyPrivacy.mask("SOMETHING-ELSE", "scopeKind", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask(group, "inventoryReason", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask(group, "inventoryNote", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask(group, "attemptStatus", names, ips));
        assertNotEquals(group, PolicyPrivacy.mask(group, "scopeName", names, ips));
        // The fixed word is the only name that passes; a group named like it still reads as that word, not as a group.
        assertEquals("Shared", PolicyPrivacy.mask("Shared", "scopeName", names, ips));
    }
}
