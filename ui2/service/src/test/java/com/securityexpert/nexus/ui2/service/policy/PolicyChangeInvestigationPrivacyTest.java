package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import org.junit.jupiter.api.Test;

/** The masked projection of the slice 3 {@code hypotheses} key (contract sections 8 and 12): registered field by field. */
class PolicyChangeInvestigationPrivacyTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private static Map<String, Object> item() {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("kind", "SPLIT"); item.put("confidence", "HIGH");
        item.put("policyId", "policy-a-id"); item.put("batchObservedAt", "2026-06-01T11:00:00Z");
        item.put("fromRevisionIds", List.of("1")); item.put("toRevisionIds", List.of("2", "3"));
        item.put("cells", List.of(Map.of("cell", "service", "state", "EXACT"), Map.of("cell", "source", "state", "REFS_DROPPED")));
        item.put("competingHypotheses", 2L); item.put("nameDerivedIdentity", true); item.put("reason", null);
        return item;
    }

    private static Map<String, Object> hypotheses(Map<String, Object> item) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("status", "EVALUATED"); h.put("label", PolicyChangeInvestigationHypotheses.LABEL);
        h.put("items", List.of(item));
        h.put("counts", new LinkedHashMap<>(Map.of("candidateRows", 3L, "hypotheses", 1L, "notEvaluable", 0L, "rowsNotEvaluated", 0L)));
        return h;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> maskedHypotheses(Map<String, Object> hypotheses, Map<String, Object> extraTop) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("projection", "MASKED"); body.put("hypotheses", hypotheses);
        body.putAll(extraTop);
        return (Map<String, Object>) PolicyChangeInvestigationPrivacy.mask(body, names, ips).get("hypotheses");
    }

    @SuppressWarnings("unchecked")
    @Test void theRegisteredKeysPassAsTheyAre() {
        assertTrue(PolicyChangeInvestigationPrivacy.topLevelKeys().contains("hypotheses"));
        var masked = maskedHypotheses(hypotheses(item()), Map.of());
        assertEquals("EVALUATED", masked.get("status"));
        assertEquals(PolicyChangeInvestigationHypotheses.LABEL, masked.get("label"));
        assertEquals(Map.of("candidateRows", 3L, "hypotheses", 1L, "notEvaluable", 0L, "rowsNotEvaluated", 0L), masked.get("counts"));
        var item = ((List<Map<String, Object>>) masked.get("items")).get(0);
        assertEquals(item(), item, "enums, numbers, opaque ids and the instant pass unchanged");
    }

    @SuppressWarnings("unchecked")
    @Test void anUnregisteredKeyIsWithheldAndNoNameAppears() throws Exception {
        Map<String, Object> item = item();
        item.put("ruleName", "RULE-SYN-1"); item.put("serviceName", "svc_syn_a"); item.put("actor", "ADMIN-X");
        Map<String, Object> h = hypotheses(item);
        h.put("note", "NET-SYN-10");
        ((Map<String, Object>) h.get("counts")).put("sideCount", 9L);
        var masked = maskedHypotheses(h, Map.of("hypothesesExtra", "POLICY-A"));
        String text = JSON.writeValueAsString(masked);
        for (String planted : List.of("RULE-SYN-1", "svc_syn_a", "ADMIN-X", "NET-SYN-10", "sideCount")) assertFalse(text.contains(planted), planted);
        assertFalse(masked.containsKey("note"));
        var projectedItem = ((List<Map<String, Object>>) masked.get("items")).get(0);
        assertEquals(item(), projectedItem);
    }

    @SuppressWarnings("unchecked")
    @Test void aWordOutsideItsVocabularyReadsUnknownAndAChangedLabelIsDropped() {
        Map<String, Object> item = item();
        item.put("kind", "RULE-SYN-1"); item.put("confidence", "svc_syn_a"); item.put("reason", "NET-SYN-10");
        Map<String, Object> h = hypotheses(item);
        h.put("label", "A free text label naming POLICY-A");
        var masked = maskedHypotheses(h, Map.of());
        assertNull(masked.get("label"));
        var projected = ((List<Map<String, Object>>) masked.get("items")).get(0);
        assertEquals("UNKNOWN", projected.get("kind"));
        assertEquals("UNKNOWN", projected.get("confidence"));
        assertEquals("UNKNOWN", projected.get("reason"));
    }

    @Test void aNotEvaluableItemKeepsItsNullConfidenceAndClosedReason() {
        Map<String, Object> item = item();
        item.put("kind", "NOT_EVALUABLE"); item.put("confidence", null); item.put("reason", "ANY_CELL"); item.put("cells", List.of());
        @SuppressWarnings("unchecked") var projected = ((List<Map<String, Object>>) maskedHypotheses(hypotheses(item), Map.of()).get("items")).get(0);
        assertNull(projected.get("confidence"));
        assertEquals("ANY_CELL", projected.get("reason"));
        assertEquals(List.of(), projected.get("cells"));
    }
}
