package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Principals;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.View;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * PO amendment 2026-12-09, section 9 item 4: the Zone matrix policy rows carry the rule counts by rulebase next to the
 * mixed {@code rule_count}. A policy the catalog did not count by rulebase gives null (UNKNOWN), never 0; the mixed
 * {@code rule_count} and every other key stay as they were.
 */
class ZoneMatrixRuleCountsByRulebaseTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-12-10T08:00:00Z");

    private static Map<String, Object> item(String id, Map<String, Object> counts) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("vendor", "CP");
        m.put("name", "planted-policy-" + id);
        m.put("sourceId", "src-" + id);
        m.put("sourceName", "fw-tango-04.planted.example");
        m.put("containerId", "ctr-" + id);
        m.put("containerName", "planted-domain-juliet");
        m.put("collectedAt", NOW.toString());
        m.put("ruleCount", 12);
        m.putAll(counts);
        return m;
    }

    @Test
    void theSplitIsReadFromTheThreeCatalogKeys() {
        var split = ZoneMatrixRuleCountSplit.of(item("P-1", Map.of("accessRuleCount", 3000, "natRuleCount", 200, "otherRuleCount", 5)));
        assertEquals(3000, split.access());
        assertEquals(200, split.nat());
        assertEquals(5, split.other());
        Map<String, Object> row = new LinkedHashMap<>();
        split.putInto(row);
        assertEquals(List.of("access_rule_count", "nat_rule_count", "other_rule_count"), List.copyOf(row.keySet()));
    }

    @Test
    void aZeroCountIsZeroNotUnknown() {
        var split = ZoneMatrixRuleCountSplit.of(item("P-1", Map.of("accessRuleCount", 0, "natRuleCount", 0, "otherRuleCount", 0)));
        assertEquals(0, split.access());
        assertEquals(0, split.nat());
        assertEquals(0, split.other());
    }

    @Test
    void aMissingKeyIsNullNeverZero() {
        var none = ZoneMatrixRuleCountSplit.of(item("P-1", Map.of()));
        assertNull(none.access());
        assertNull(none.nat());
        assertNull(none.other());
        var partial = ZoneMatrixRuleCountSplit.of(item("P-1", Map.of("natRuleCount", 4)));
        assertNull(partial.access());
        assertEquals(4, partial.nat());
        assertNull(partial.other());
        assertSame(ZoneMatrixRuleCountSplit.UNKNOWN, ZoneMatrixRuleCountSplit.of(null));
    }

    @Test
    void aNonNumericOrNegativeOrFractionalValueIsNull() {
        Map<String, Object> bad = new LinkedHashMap<>();
        bad.put("accessRuleCount", "3000");
        bad.put("natRuleCount", -1);
        bad.put("otherRuleCount", 1.5d);
        var split = ZoneMatrixRuleCountSplit.of(item("P-1", bad));
        assertNull(split.access());
        assertNull(split.nat());
        assertNull(split.other());
        Map<String, Object> nulls = new LinkedHashMap<>();
        nulls.put("accessRuleCount", null);
        assertNull(ZoneMatrixRuleCountSplit.of(item("P-1", nulls)).access());
    }

    @Test
    void thePolicyListCarriesTheSplitAndKeepsRuleCount() {
        List<Map<String, Object>> catalogItems = new ArrayList<>();
        catalogItems.add(item("P-SPLIT", Map.of("accessRuleCount", 3000, "natRuleCount", 200, "otherRuleCount", 5)));
        catalogItems.add(item("P-NONE", Map.of()));
        Map<String, Object> bad = new LinkedHashMap<>();
        bad.put("accessRuleCount", "many");
        bad.put("natRuleCount", 9);
        catalogItems.add(item("P-BAD", bad));
        PolicyCatalog catalog = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.copyOf(catalogItems); }
            @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.empty(); }
        };
        byte[] key = "synthetic-zone-matrix-split-key!".getBytes(StandardCharsets.UTF_8);
        var service = new ZoneMatrixService(new ZoneMatrixServiceTest.Memory(), new Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return false; }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC), catalog, null,
                new TopologyNamePseudonymizer(key), new SubnetPreservingIpMasker(key));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) service.policies(View.NAMES, true).get("policies");
        assertEquals(3, rows.size());
        Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
        rows.forEach(r -> byId.put((String) r.get("id"), r));

        var split = byId.get("P-SPLIT");
        assertEquals(12, split.get("rule_count"), "the mixed number stays in the answer");
        assertEquals(3000, split.get("access_rule_count"));
        assertEquals(200, split.get("nat_rule_count"));
        assertEquals(5, split.get("other_rule_count"));

        var none = byId.get("P-NONE");
        assertEquals(12, none.get("rule_count"));
        assertTrue(none.containsKey("access_rule_count"), "the key is present, with null");
        assertNull(none.get("access_rule_count"));
        assertNull(none.get("nat_rule_count"));
        assertNull(none.get("other_rule_count"));

        var badRow = byId.get("P-BAD");
        assertNull(badRow.get("access_rule_count"));
        assertEquals(9, badRow.get("nat_rule_count"));
        assertNull(badRow.get("other_rule_count"));
    }
}
