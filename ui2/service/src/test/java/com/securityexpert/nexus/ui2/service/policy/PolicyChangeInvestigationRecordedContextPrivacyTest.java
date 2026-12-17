package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Contract section 8 for the slice 2 part 2 keys (sections 10.2 and 10.4): the new grade word and the new row keys are closed, an
 * unregistered key is still withheld, the layer id stays opaque and the last modifier is shown as stored (PCI-Q2). Synthetic values only.
 */
class PolicyChangeInvestigationRecordedContextPrivacyTest {
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    @SuppressWarnings("unchecked")
    private Map<String, Object> maskedRow(Map<String, Object> row) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", List.of(row));
        return ((List<Map<String, Object>>) PolicyChangeInvestigationPrivacy.mask(body, names, ips).get("rows")).get(0);
    }

    @Test void theNewKeysAndTheNewGradeWordAreRegistered() {
        assertTrue(PolicyChangeInvestigationPrivacy.rowKeys().containsAll(Set.of("layerId", "layerIdStatus", "parentRuleId", "contextSource", "contextStatus")));
        assertTrue(PolicyChangeInvestigation.GRADES.contains(PolicyChangeInvestigation.LAST_MODIFIER_BEFORE_REMOVAL));
        assertTrue(PolicyChangeInvestigation.CONTEXT_STATUSES.contains(PolicyChangeInvestigation.RECORDED));
    }

    @Test void theGradeWordAndTheContextWordsAreClosed() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("grade", PolicyChangeInvestigation.LAST_MODIFIER_BEFORE_REMOVAL);
        row.put("contextStatus", "RECORDED");
        row.put("contextSource", "RECORDED");
        row.put("layerIdStatus", "RECORDED");
        var out = maskedRow(row);
        assertEquals("LAST_MODIFIER_BEFORE_REMOVAL", out.get("grade"));
        assertEquals("RECORDED", out.get("contextStatus"));
        assertEquals("RECORDED", out.get("contextSource"));
        assertEquals("RECORDED", out.get("layerIdStatus"));

        Map<String, Object> unknown = new LinkedHashMap<>();
        unknown.put("grade", "REMOVED_BY_ADMIN_X");
        unknown.put("contextStatus", "FROM_SOMEWHERE");
        unknown.put("contextSource", "FROM_SOMEWHERE");
        unknown.put("layerIdStatus", "FROM_SOMEWHERE");
        var closed = maskedRow(unknown);
        assertEquals("UNKNOWN", closed.get("grade"), "a grade word that is not registered never passes");
        assertNotEquals("REMOVED_BY_ADMIN_X", closed.get("grade"));
        assertFalse("FROM_SOMEWHERE".equals(closed.get("contextStatus")) || "FROM_SOMEWHERE".equals(closed.get("contextSource"))
            || "FROM_SOMEWHERE".equals(closed.get("layerIdStatus")));
    }

    @Test void theLayerIdAndTheParentRuleAreOpaqueAndTheLastModifierIsShownAsStored() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("layerId", "layer-ref-syn-1");
        row.put("parentRuleId", "parent-rule-syn-1");
        row.put("actor", "ADMIN-X");
        row.put("grade", PolicyChangeInvestigation.LAST_MODIFIER_BEFORE_REMOVAL);
        var out = maskedRow(row);
        assertEquals("layer-ref-syn-1", out.get("layerId"));
        assertEquals("parent-rule-syn-1", out.get("parentRuleId"));
        assertEquals("ADMIN-X", out.get("actor"), "PCI-Q2: administrator names are shown to aiview");
        Map<String, Object> notText = new LinkedHashMap<>();
        notText.put("layerId", 42);
        assertFalse(maskedRow(notText).containsKey("layerId") && maskedRow(notText).get("layerId") != null, "an opaque id is text or nothing");
    }

    @Test void anUnregisteredKeyIsStillWithheldBesideTheNewOnes() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("layerId", "layer-ref-syn-1");
        row.put("beforeChangedBy", "ADMIN-X");
        row.put("beforeChangedOn", "2026-06-01T09:00:00Z");
        row.put("layerRef", "layer-ref-syn-1");
        row.put("debugNote", "192.0.2.44");
        var out = maskedRow(row);
        assertEquals("layer-ref-syn-1", out.get("layerId"));
        for (String key : List.of("beforeChangedBy", "beforeChangedOn", "layerRef", "debugNote")) {
            assertFalse(out.containsKey(key), key + " is not a registered response key");
        }
        assertFalse(out.toString().contains("192.0.2.44"));
    }
}
